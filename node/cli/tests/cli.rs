//! The `vos` command end to end: a node, an operator and a client, as
//! separate processes.

use std::ffi::OsStr;
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::Duration;

use vos_api::{Framing, Kind, frame};
use vos_node_testkit::processes::{Running, Started, read_log, run, run_with};
use vos_node_testkit::waits::wait_until;
use vos_testkit::programs::{agent, chip_elf, program_elf};

const VOS: &str = env!("CARGO_BIN_EXE_vos");

/// `vos` with `args`, and the arguments as it was given them.
fn vos_run(args: impl IntoIterator<Item: AsRef<OsStr>>) -> (Output, Vec<String>) {
    let args: Vec<String> = args
        .into_iter()
        .map(|arg| arg.as_ref().to_string_lossy().into_owned())
        .collect();
    let output = Command::new(VOS).args(&args).output().expect("vos runs");
    (output, args)
}

/// `vos` that should succeed: what it printed.
fn vos(args: impl IntoIterator<Item: AsRef<OsStr>>) -> String {
    let (output, args) = vos_run(args);
    assert!(
        output.status.success(),
        "vos {args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap().trim().to_string()
}

/// `vos` that should fail: its error.
fn vos_fails(args: impl IntoIterator<Item: AsRef<OsStr>>) -> String {
    let (output, args) = vos_run(args);
    assert!(!output.status.success(), "vos {args:?} succeeded");
    String::from_utf8_lossy(&output.stderr).to_string()
}

/// `vos install` of `elf` as `agent`'s `instance`, at the node at `url`
/// (its API's socket, `unix:PATH`) whose data directory is `data`.
fn install(url: &str, data: &str, agent: &str, instance: &str, elf: &Path) -> Vec<String> {
    let elf = elf.to_str().unwrap();
    [
        "install",
        "--node",
        url,
        "--data",
        data,
        "--agent",
        agent,
        "--instance",
        instance,
        "--elf",
        elf,
    ]
    .map(str::to_string)
    .to_vec()
}

/// A client of `agent` at `url`, by the key whose seed is at `key`.
struct Client<'a> {
    url: &'a str,
    key: &'a str,
    agent: &'a str,
}

impl Client<'_> {
    /// `vos command` of `instance`'s `method`, with `args` in hex.
    fn invoke(&self, command: &str, instance: &str, method: &str, args: &str) -> Vec<String> {
        [
            command,
            "--node",
            self.url,
            "--key",
            self.key,
            "--agent",
            self.agent,
            "--instance",
            instance,
            "--method",
            method,
            "--args",
            args,
        ]
        .map(str::to_string)
        .to_vec()
    }
}

/// A node `vos node run` started, killed when dropped; a failing test
/// prints its log.
struct Node {
    running: Running,
    key: String,
    socket: PathBuf,
    log: PathBuf,
}

impl Drop for Node {
    fn drop(&mut self) {
        if std::thread::panicking() {
            self.running.kill();
            eprintln!("the node's log:\n{}", read_log(&self.log));
        }
    }
}

/// `vos node run` with `args`, its log in `dir`: once it serves its API.
fn node_run(dir: &Path, args: &[&str]) -> Node {
    let log = dir.join("node.log");
    let started = run(Path::new(VOS), args, &log, None, None);
    node_of(started, log)
}

/// The node `started`, whose log is `log`.
fn node_of(started: Option<Started>, log: PathBuf) -> Node {
    let Started {
        running,
        key,
        socket,
    } = started.unwrap_or_else(|| panic!("the node starts: {}", read_log(&log)));
    Node {
        running,
        key,
        socket,
        log,
    }
}

impl Node {
    /// Its API's socket, as `--node` names it.
    fn url(&self) -> String {
        format!("unix:{}", self.socket.display())
    }
}

/// A node of its own in `dir`, its data directory `dir/node`: the node,
/// its data directory and its API's address.
fn single_node(dir: &Path) -> (Node, String, String) {
    let data = dir.join("node").to_str().unwrap().to_string();
    let node = node_run(dir, &["--data", &data]);
    let url = node.url();
    (node, data, url)
}

/// A new client key at `dir/name`: its path.
fn new_key(dir: &Path, name: &str) -> String {
    let path = dir.join(name).to_str().unwrap().to_string();
    vos(["key", "new", "--out", &path]);
    path
}

/// `vos space up` founds a space once: its genesis, of the nodes the space
/// file lists, beside it, the id printed its hash; a second founding, a
/// window a venue would not register, or a founding node that holds an
/// agent already, is refused.
#[test]
fn a_space_is_founded_once() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("space");
    let file = path.to_str().unwrap();
    let data = dir.path().join("node");
    let data = data.to_str().unwrap();
    std::fs::write(
        &path,
        format!(
            "1 {} 127.0.0.1:7800 http://127.0.0.1:7700\n2 {} 127.0.0.1:7801 http://127.0.0.1:7701\n",
            "11".repeat(32),
            "22".repeat(32)
        ),
    )
    .unwrap();
    let up = |more: &[&str]| -> Vec<String> {
        ["space", "up", "--space", file, "--data", data]
            .iter()
            .chain(more)
            .map(|arg| arg.to_string())
            .collect()
    };
    let refused = vos_fails(up(&["--window-ms", "60000"]));
    assert!(refused.contains("120000"), "{refused}");
    assert!(!dir.path().join("space.genesis").exists());

    let id = vos(up(&["--window-ms", "120000", "--origin-ms", "5000"]));
    let space = vos_node::Space::read(&path).unwrap();
    let genesis = space.genesis().expect("the genesis beside the space file");
    assert_eq!(id, hex::encode(space.id().0));
    assert_eq!(genesis.nodes, [(1, [0x11; 32]), (2, [0x22; 32])]);
    assert_eq!(
        space.clock(),
        vos_agent_abi::WindowClock {
            origin_ms: 5_000,
            length_ms: 120_000
        }
    );
    let refused = vos_fails(up(&[]));
    assert!(refused.contains("never changes"), "{refused}");
    assert_eq!(vos_node::Space::read(&path).unwrap().id(), space.id());
}

/// A node that holds an agent founds no space: its agent recorded no space
/// at its first install, for good.
#[test]
fn a_node_holding_agents_founds_no_space() {
    let dir = tempfile::tempdir().unwrap();
    let (mut node, data, url) = single_node(dir.path());
    vos(["agent", "create", "--node", &url, "--data", &data]);
    node.running.kill();
    let path = dir.path().join("space");
    std::fs::write(
        &path,
        format!("1 {} 127.0.0.1:7800 http://127.0.0.1:7700\n", node.key),
    )
    .unwrap();
    let refused = vos_fails([
        "space",
        "up",
        "--space",
        path.to_str().unwrap(),
        "--data",
        &data,
    ]);
    assert!(refused.contains("before creating any agent"), "{refused}");
    assert!(!dir.path().join("space.genesis").exists());
}

/// A node runs with the settings its `--config` file gives, and refuses a
/// file naming a setting it does not know; the space's first founding node
/// creates the representative once, by `vos space representative`.
#[test]
fn the_founding_node_creates_the_representative_once() {
    let dir = tempfile::tempdir().unwrap();
    let (mut first, data, url) = single_node(dir.path());
    first.running.kill();
    let peer = vos_node_testkit::spaces::free_udp_port();
    let space = dir.path().join("space");
    let space = space.to_str().unwrap();
    std::fs::write(
        space,
        format!("1 {} 127.0.0.1:{peer} http://node-1\n", first.key),
    )
    .unwrap();
    vos(["space", "up", "--space", space, "--data", &data]);
    let config = dir.path().join("node.toml");
    let config = config.to_str().unwrap();
    std::fs::write(config, "executor = 2\n").unwrap();
    let agent = program_elf("vos-agent");
    let run = [
        "node", "run", "--data", &data, "--space", space, "--config", config,
    ];
    let refused = vos_fails(
        run.iter()
            .copied()
            .chain(["--agent", agent.to_str().unwrap()]),
    );
    assert!(refused.contains("executor"), "{refused}");
    std::fs::write(config, "executors = 2\nlinger_ms = 3\nheartbeat_ms = 400\n").unwrap();
    let _node = node_run(dir.path(), &run[2..]);
    let representative = ["space", "representative", "--node", &url, "--data", &data];
    let id: u32 = vos(representative)
        .parse()
        .expect("the representative's id");
    let refused = vos_fails(representative);
    assert!(refused.contains("representative exists"), "{refused}");
    // On the node's host, an operator's command reaches the socket in its
    // data directory unless told otherwise.
    let created = vos(["agent", "create", "--data", &data]);
    assert_ne!(created.parse::<u32>().unwrap(), id);
}

#[test]
fn a_client_calls_an_agent_the_operator_installed() {
    let dir = tempfile::tempdir().unwrap();
    let (node, data, url) = single_node(dir.path());
    assert_eq!(vos(["node", "info", "--node", &url]), node.key);

    let key = dir.path().join("client.key").to_str().unwrap().to_string();
    let public = vos(["key", "new", "--out", &key]);
    assert_eq!(public.len(), 64);
    let agent = vos(["agent", "create", "--node", &url, "--data", &data]);
    let installed = vos(install(&url, &data, &agent, "1", &chip_elf("counter")));
    assert!(installed.starts_with("done"), "{installed}");
    let client = Client {
        url: &url,
        key: &key,
        agent: &agent,
    };
    let invoke =
        |command: &str, method: &str, args: &str| vos(client.invoke(command, "1", method, args));
    assert_eq!(
        invoke("call", "increment", "0500000000000000"),
        "done 0500000000000000"
    );
    let kept = std::fs::read_to_string(dir.path().join("client.key.session")).unwrap();
    assert_eq!(
        invoke("call", "increment", "0200000000000000"),
        "done 0700000000000000"
    );
    assert_eq!(invoke("query", "value", ""), "done 0700000000000000");
    let mut linearizable = client.invoke("query", "1", "value", "");
    linearizable.push("--linearizable".into());
    assert_eq!(vos(linearizable), "done 0700000000000000");
    // One session for the agent, kept next to the key, whose sequence
    // went on; and the agent's identity, fetched once.
    let session = |text: &str| -> Vec<String> {
        let line = text
            .lines()
            .find(|line| line.starts_with(&format!("session {agent} ")))
            .expect("the agent's session");
        line.split_whitespace().map(str::to_string).collect()
    };
    let after = std::fs::read_to_string(dir.path().join("client.key.session")).unwrap();
    let (before, after_session) = (session(&kept), session(&after));
    assert_eq!(before[..4], after_session[..4], "the same session");
    assert_eq!((&*before[4], &*after_session[4]), ("2", "3"));
    assert!(after.contains(&format!("identity {agent} ")), "{after}");
    // The floor the answers gave, so the next command reads its writes.
    assert!(after.contains(&format!("at {agent} ")), "{after}");
}

/// An agent is deleted once, and only with `--yes`, and takes no call after.
#[test]
fn an_operator_deletes_an_agent() {
    let dir = tempfile::tempdir().unwrap();
    let (_node, data, url) = single_node(dir.path());
    let key = new_key(dir.path(), "client.key");
    let agent = vos(["agent", "create", "--node", &url, "--data", &data]);
    vos(install(&url, &data, &agent, "1", &chip_elf("counter")));
    let client = Client {
        url: &url,
        key: &key,
        agent: &agent,
    };
    let added = vos(client.invoke("call", "1", "increment", "0500000000000000"));
    assert_eq!(added, "done 0500000000000000");
    let delete = [
        "agent", "delete", "--node", &url, "--data", &data, "--agent", &agent,
    ];
    let asked = vos_fails(delete);
    assert!(asked.contains(&format!("agent {agent} ")), "{asked}");
    assert!(asked.contains("--yes"), "{asked}");
    let kept = vos(client.invoke("query", "1", "value", ""));
    assert_eq!(kept, "done 0500000000000000");
    let delete = [&delete[..], &["--yes"]].concat();
    assert_eq!(vos(&delete), "");
    let refused = vos_fails(&delete);
    assert!(refused.contains("NoAgent"), "{refused}");
    vos_fails(client.invoke("call", "1", "increment", "0200000000000000"));
}

/// An operator installs a package, the ELF its chip's crate built: the
/// node derives its programs, the chip's and a kernel per attestable
/// method, and the install prints their hashes, as the derivation here
/// gives them. An ELF that is no package is refused before anything is
/// sent, as is one whose state only merge handlers write, and the agent refuses an install whose roles leave one unmapped.
#[test]
fn an_operator_installs_a_package() {
    let dir = tempfile::tempdir().unwrap();
    let (_node, data, url) = single_node(dir.path());
    let key = new_key(dir.path(), "client.key");
    let agent = vos(["agent", "create", "--node", &url, "--data", &data]);
    let ledger = chip_elf("ledger");
    let instance_2 = |elf: &Path| install(&url, &data, &agent, "2", elf);

    let refused = vos_fails(instance_2(&program_elf("vos-agent")));
    assert!(refused.contains("vos_schema"), "{refused}");
    let merges = vos_fails(instance_2(&chip_elf("notes")));
    assert!(merges.contains("only merge handlers"), "{merges}");
    let unmapped = vos(instance_2(&ledger));
    assert!(unmapped.starts_with("failed 6"), "unknown: {unmapped}");
    let installed = vos([
        instance_2(&ledger),
        vec!["--role".into(), "minter=1".into()],
    ]
    .concat());
    // The node's derivation is the one a JAM builder makes of the same ELF.
    let elf = std::fs::read(&ledger).unwrap();
    let jam = vos_jam::programs::derive(&elf).unwrap().derivation;
    assert_eq!(
        installed,
        format!(
            "done\nprogram {}\nkernel checksum {}\nelf {}\ntranspiler {}",
            hex::encode(jam.program.0),
            hex::encode(jam.kernels[0].program.0),
            hex::encode(jam.elf),
            vos_pvm_compiler::TRANSPILER_VERSION,
        )
    );
    // The attestable runs as the kernel derived from the ledger's ELF: the
    // checksum of no values is its offset basis.
    let client = Client {
        url: &url,
        key: &key,
        agent: &agent,
    };
    let audited = vos(client.invoke("call", "2", "audit", "00000000"));
    assert_eq!(audited, "done 25232284e49cf2cb");
}

/// `VOS_LOG=chip=debug` writes what chips log and no debug line of the
/// node's own, `VOS_LOG=debug,chip=off` the reverse, `VOS_LOG=debug` both,
/// and an unset one neither, nor one that is not understood, which the node
/// says once at `warn`. Its one executor writes a call's lines before it
/// runs a later call, so once that is answered, a line not in the log is
/// not to come.
#[test]
fn the_chips_lines_are_written_alone() {
    for (asked, chips, nodes, understood) in [
        (None, false, false, true),
        (Some("chip=debug"), true, false, true),
        (Some("info,chip=debug"), true, false, true),
        (Some("debug"), true, true, true),
        (Some("debug,chip=off"), false, true, true),
        (Some("chip"), false, false, false),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path().join("node").to_str().unwrap().to_string();
        let config = dir.path().join("node.toml");
        std::fs::write(&config, "executors = 1\n").unwrap();
        let args = ["--data", &data, "--config", config.to_str().unwrap()];
        let log = dir.path().join("node.log");
        let env = asked.map(|asked| ("VOS_LOG", OsStr::new(asked)));
        let node = node_of(run_with(Path::new(VOS), &args, &log, env, None), log);
        let url = node.url();
        let key = new_key(dir.path(), "client.key");
        let agent = vos(["agent", "create", "--node", &url, "--data", &data]);
        let installed = vos(install(&url, &data, &agent, "1", &chip_elf("caller")));
        assert!(installed.starts_with("done"), "{installed}");
        let client = Client {
            url: &url,
            key: &key,
            agent: &agent,
        };
        // The node logs a client that hangs up on its answer, at debug.
        let mut gone = UnixStream::connect(&node.socket).unwrap();
        let asked_key = frame(Framing::Stream, Kind::NodeKey as u16, 1, &[]);
        gone.write_all(&asked_key).unwrap();
        gone.read_exact(&mut [0]).unwrap();
        drop(gone);
        // `say` at level 0 the line "sold", then no line.
        for (said, count) in [
            ("000100000004000000736f6c64", "done 01000000"),
            ("0000000000", "done 00000000"),
        ] {
            assert_eq!(vos(client.invoke("call", "1", "say", said)), count);
        }
        let is_nodes = |line: &str| line.contains("DEBUG vos_node::");
        if nodes {
            wait_until(
                "the node's line is written",
                Duration::from_secs(30),
                || read_log(&node.log).lines().any(is_nodes),
            );
        }
        let log = read_log(&node.log);
        let debug: Vec<&str> = log.lines().filter(|line| line.contains("DEBUG")).collect();
        let (own, others): (Vec<&str>, Vec<&str>) = debug
            .into_iter()
            .partition(|line| line.contains("DEBUG chip: a chip logged"));
        assert_eq!(own.len(), usize::from(chips), "{asked:?}: {log}");
        assert!(own.iter().all(|line| line.contains(r#"line="sold""#)));
        assert_eq!(others.iter().any(|line| is_nodes(line)), nodes, "{log}");
        assert!(nodes || others.is_empty(), "{asked:?}: {log}");
        assert!(log.contains(" INFO "), "{asked:?}: {log}");
        let told = log.lines().filter(|line| line.contains("not understood"));
        let told: Vec<&str> = told.collect();
        assert_eq!(told.len(), usize::from(!understood), "{asked:?}: {log}");
        assert!(told.iter().all(|line| line.contains(" WARN ")), "{log}");
    }
}

/// Arguments that do not parse end `vos` before it reaches any node, with
/// code 2: a call's arguments that are not hex, an install's role that is
/// not `NAME=BYTE` or whose byte is none, and a grant's role byte that is
/// none.
#[test]
fn malformed_arguments_exit_with_code_2() {
    let url = "unix:/nowhere/api.sock";
    let client = Client {
        url,
        key: "client.key",
        agent: "1",
    };
    let installing = |role: &str| {
        [
            install(url, "data", "1", "2", Path::new("chip.elf")),
            vec!["--role".into(), role.into()],
        ]
        .concat()
    };
    let granting = [
        "role",
        "--node",
        url,
        "--data",
        "data",
        "--agent",
        "1",
        "--principal",
        "00",
        "--role",
        "minter",
    ]
    .map(str::to_string)
    .to_vec();
    for args in [
        client.invoke("call", "2", "increment", "zz"),
        installing("minter"),
        installing("minter=x"),
        granting,
    ] {
        let (output, args) = vos_run(args);
        let error = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(2), "vos {args:?}: {error}");
        assert!(error.contains("invalid value"), "vos {args:?}: {error}");
    }
}

/// `vos chip describe` prints a package's name and release, its methods and
/// the types they name, a line each, and fails on a program that describes none.
#[test]
fn a_package_is_described() {
    let elf = vos_testkit::programs::chip_elf("ledger");
    let described = vos(["chip".as_ref(), "describe".as_ref(), elf.as_os_str()]);
    let lines: Vec<&str> = described.lines().collect();
    assert_eq!(lines.first(), Some(&"chip ledger, release 1"));
    assert!(
        lines.contains(&"transfer(from: u64, to: u64, amount: u64) -> Result<(), LedgerError>"),
        "{described}"
    );
    assert_eq!(
        lines.last(),
        Some(&"enum LedgerError { 0 InsufficientFunds }")
    );
    let agent = vos_testkit::programs::program_elf("vos-agent");
    let error = vos_fails(["chip".as_ref(), "describe".as_ref(), agent.as_os_str()]);
    assert!(error.contains("does not describe"), "{error}");
}

/// A call that starts a workflow prints its id; the key that started it
/// reads its result by the id, waiting for it to end, and another key
/// reads nothing.
#[test]
fn a_client_reads_the_workflow_it_started() {
    let dir = tempfile::tempdir().unwrap();
    let (_node, data, url) = single_node(dir.path());
    let agent = vos(["agent", "create", "--node", &url, "--data", &data]);
    let ledger = install(&url, &data, &agent, "2", &chip_elf("ledger"));
    let installed = vos([ledger, vec!["--role".into(), "minter=1".into()]].concat());
    assert!(installed.starts_with("done"), "{installed}");
    let (owner, stranger) = (
        new_key(dir.path(), "owner.key"),
        new_key(dir.path(), "stranger.key"),
    );
    // The amounts 1 and 2.
    let amounts = "0200000001000000000000000200000000000000";
    let client = Client {
        url: &url,
        key: &owner,
        agent: &agent,
    };
    let started = vos(client.invoke("call", "2", "tally", amounts));
    let id = started
        .strip_prefix("started ")
        .unwrap_or_else(|| panic!("{started}"));
    let read = |key: &str| {
        [
            "workflow", "--node", &url, "--key", key, "--agent", &agent, "--id", id, "--wait", "10",
        ]
        .map(str::to_string)
    };
    assert_eq!(vos(read(&owner)), "done 0300000000000000");
    let unknown = vos_fails(read(&stranger));
    assert!(
        unknown.contains(&format!("holds no workflow {id} this key started")),
        "{unknown}"
    );
}

/// A client and an operator through a gateway in front of a node's socket:
/// the operator's command carries its signed envelope in a header.
#[test]
fn a_client_and_an_operator_reach_a_node_through_a_gateway() {
    let dir = tempfile::tempdir().unwrap();
    let (node, data, _) = single_node(dir.path());
    let mut key = [0u8; 32];
    hex::decode_to_slice(&node.key, &mut key).unwrap();
    let front = vos_node_testkit::processes::Front::serve(vec![(key, node.url())], [0x9a; 32]);
    let url = format!("http://{}", front.target().authority());
    assert_eq!(vos(["node", "info", "--node", &url]), node.key);
    let created = vos(["agent", "create", "--node", &url, "--data", &data]);
    assert!(created.parse::<u32>().is_ok(), "{created}");
}

/// A node's API over QUIC, to a client key it lists in `gateways`: the
/// client pins the node's key, or, an operator on the node's host, the key
/// its data directory holds; another key, no key, or an unlisted client is
/// refused.
#[test]
fn an_operator_reaches_a_node_over_quic_by_its_key() {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("node");
    let data = data.to_str().unwrap();
    let api_key = dir.path().join("api.key").to_str().unwrap().to_string();
    let listed = vos(["key", "new", "--out", &api_key]);
    let port = vos_node_testkit::spaces::free_udp_port();
    let config = dir.path().join("node.toml");
    std::fs::write(
        &config,
        format!("api_listen = \"127.0.0.1:{port}\"\ngateways = [\"{listed}\"]\n"),
    )
    .unwrap();
    let node = node_run(
        dir.path(),
        &["--data", data, "--config", config.to_str().unwrap()],
    );
    let key = node.key.clone();
    let url = format!("quic://127.0.0.1:{port}");
    let quic = |more: &[&str]| -> Vec<String> {
        ["--node", &url, "--api-key", &api_key]
            .iter()
            .chain(more)
            .map(|arg| arg.to_string())
            .collect()
    };
    let info = |more: &[&str]| [vec!["node".into(), "info".into()], quic(more)].concat();
    assert_eq!(vos(info(&["--node-key", &key])), key);
    let created = vos([
        vec!["agent".into(), "create".into()],
        quic(&["--node-key", &key, "--data", data]),
    ]
    .concat());
    assert!(created.parse::<u32>().is_ok(), "{created}");
    // On the node's host, operator commands pin the key the node keeps in
    // its data directory.
    let created = vos([
        vec!["agent".into(), "create".into()],
        quic(&["--data", data]),
    ]
    .concat());
    assert!(created.parse::<u32>().is_ok(), "{created}");
    // Another key, no key, or a client the node does not list: refused.
    vos_fails(info(&["--node-key", &"11".repeat(32)]));
    vos_fails(info(&[]));
    let stranger = new_key(dir.path(), "stranger.key");
    vos_fails([
        "node",
        "info",
        "--node",
        &url,
        "--api-key",
        &stranger,
        "--node-key",
        &key,
    ]);
}

/// Stops the leader loop once, after the commit it is armed for and before
/// its answers, and says so: that call ran, and the node stopping then
/// loses its answer.
#[derive(Default)]
struct LoseAnswer {
    armed: std::sync::atomic::AtomicBool,
    tripped: std::sync::atomic::AtomicBool,
}

impl vos_node::Hooks for LoseAnswer {
    fn after_commit(&self, _: vos_agent_abi::ids::AgentId, _: u64) -> bool {
        use std::sync::atomic::Ordering;
        if self.armed.swap(false, Ordering::SeqCst) {
            self.tripped.store(true, Ordering::SeqCst);
            return false;
        }
        true
    }
}

/// A call left unanswered stays pending however long it waits. Called
/// again once the agent has collected its session, nothing can say whether
/// it ran: `vos` says so, forgets it, and never runs it again.
#[test]
fn a_pending_call_whose_session_was_collected_is_lost() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};
    use vos_agent_abi::keys;
    use vos_wire::{defaults, expiry};

    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("node");
    let bucket = defaults::SESSION_BUCKET_MS;
    let start = (vos_node::wall_clock() / bucket + 1) * bucket;
    let clock = Arc::new(AtomicU64::new(start));
    let lose = Arc::new(LoseAnswer::default());
    let open = || {
        let mut config = vos_node::Config::new(agent());
        config.hooks = lose.clone();
        config.clock = {
            let clock = Arc::clone(&clock);
            Arc::new(move || clock.load(Ordering::SeqCst))
        };
        let node = vos_node::Node::open(&data, config).unwrap();
        let socket = data.join("api.sock");
        node.serve_socket(&socket, 0o600).unwrap();
        (node, format!("unix:{}", socket.display()))
    };
    let (node, url) = open();
    let data = data.to_str().unwrap();
    let key = new_key(dir.path(), "client.key");
    let agent = vos(["agent", "create", "--node", &url, "--data", data]);
    let installed = vos(install(&url, data, &agent, "1", &chip_elf("counter")));
    assert!(installed.starts_with("done"), "{installed}");
    let client = |url: &str, command: &str, method: &str, args: &str| {
        let client = Client {
            url,
            key: &key,
            agent: &agent,
        };
        client.invoke(command, "1", method, args)
    };
    assert_eq!(
        vos(client(&url, "call", "increment", "0100000000000000")),
        "done 0100000000000000"
    );
    lose.armed.store(true, Ordering::SeqCst);
    let unanswered = std::thread::scope(|scope| {
        let call = scope.spawn(|| vos_fails(client(&url, "call", "increment", "0200000000000000")));
        wait_until("the call commits", Duration::from_secs(20), || {
            lose.tripped.load(Ordering::SeqCst)
        });
        node.shutdown();
        call.join().unwrap()
    });
    assert!(unanswered.contains("may have run"), "{unanswered}");
    let session_file = dir.path().join("client.key.session");
    assert!(
        std::fs::read_to_string(&session_file)
            .unwrap()
            .contains(&format!("pending {agent} ")),
        "kept pending"
    );
    // A line it does not know: the file is refused, and kept as it is.
    let kept = std::fs::read_to_string(&session_file).unwrap();
    std::fs::write(&session_file, format!("{kept}something else\n")).unwrap();
    let refused = vos_fails(client(&url, "call", "increment", "0200000000000000"));
    assert!(refused.contains("cannot read"), "{refused}");
    assert!(
        std::fs::read_to_string(&session_file)
            .unwrap()
            .contains("something else")
    );
    std::fs::write(&session_file, &kept).unwrap();

    // Back after its session's row came due: the idle leader collects it.
    clock.store(expiry::due(expiry::bucket(start)), Ordering::SeqCst);
    let (node, url) = open();
    let id = vos_agent_abi::ids::AgentId(agent.parse().unwrap());
    wait_until("the session is collected", Duration::from_secs(20), || {
        vos_node_testkit::rows::applied::<u64>(node.probes().store(), id, &keys::live_sessions())
            == Some(0)
    });
    let lost = vos_fails(client(&url, "call", "increment", "0200000000000000"));
    assert!(lost.contains("lost"), "{lost}");
    assert!(
        !std::fs::read_to_string(&session_file)
            .unwrap()
            .contains("pending"),
        "forgotten"
    );
    assert_eq!(
        vos(client(&url, "query", "value", "")),
        "done 0300000000000000",
        "the lost call ran once"
    );
    node.shutdown();
}
