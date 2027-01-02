//! A device as an app holds one: the agent kernel and the test chips run in
//! this process, over a directory of the test's own.

use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use counter::CounterError;
use vos_embed::{
    Agent, AgentId, Chip, Device, Error, Failure, InstanceId, Kind, WorkflowId, describe,
};
use vos_testkit::programs;

/// Past what any workflow a test waits for takes.
const LONG: Duration = Duration::from_secs(30);

fn kernel() -> &'static [u8] {
    static KERNEL: OnceLock<Vec<u8>> = OnceLock::new();
    KERNEL.get_or_init(|| programs::program_package("vos-agent"))
}

fn open(dir: &Path) -> Device {
    Device::open(dir, kernel()).unwrap()
}

/// An agent of `device` with the counter in it.
fn counting(device: &Device) -> (Agent, Chip) {
    let agent = device.create().unwrap();
    let chip = agent.install(&programs::package("counter")).unwrap();
    (agent, chip)
}

/// Every file under `dir`.
fn files(dir: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            found.extend(files(&path));
        } else {
            found.push(path);
        }
    }
    found
}

#[test]
fn a_chip_is_installed_called_and_queried() {
    let dir = tempfile::tempdir().unwrap();
    let device = open(dir.path());
    assert!(device.agents().unwrap().is_empty());
    let (agent, chip) = counting(&device);
    assert_eq!(chip.call::<_, u64>("increment", &5u64), Ok(5));
    assert_eq!(chip.call::<_, u64>("increment", &2u64), Ok(7));
    assert_eq!(chip.query::<_, u64>("value", &()), Ok(7));
    assert_eq!(chip.call::<_, u64>("value", &()), Ok(7), "a call may ask");
    assert_eq!(
        chip.query_bytes("value", &[]),
        Ok(7u64.to_le_bytes().into())
    );
    let schema = chip.schema().unwrap();
    assert!(schema.method_id("increment").is_some());
    let ids: Vec<InstanceId> = agent.chips().unwrap().iter().map(Chip::id).collect();
    assert_eq!(ids, [chip.id()]);
}

#[test]
fn state_and_the_app_persist_across_a_reopen() {
    let dir = tempfile::tempdir().unwrap();
    let (agent, chip, ledger) = {
        let device = open(dir.path());
        let (agent, chip) = counting(&device);
        let ledger = agent.install(&programs::package("ledger")).unwrap();
        assert_eq!(chip.call::<_, u64>("increment", &5u64), Ok(5));
        (agent.id(), chip.id(), ledger.id())
    };
    let device = open(dir.path());
    let ids: Vec<AgentId> = device.agents().unwrap().iter().map(Agent::id).collect();
    assert_eq!(ids, [agent]);
    let agent = device.agent(agent).unwrap().expect("the agent");
    let chips = agent.chips().unwrap();
    let ids: Vec<InstanceId> = chips.iter().map(Chip::id).collect();
    assert_eq!(ids, [chip, ledger]);
    assert_eq!(chips[0].query::<_, u64>("value", &()), Ok(5));
    assert_eq!(chips[0].call::<_, u64>("increment", &1u64), Ok(6));
    // The same principal as before, its role with it.
    assert!(chips[1].call::<_, u64>("mint", &(1u64, 10u64)).is_ok());
    assert!(device.agent(AgentId(u32::MAX)).unwrap().is_none());
}

#[test]
fn two_agents_share_no_state() {
    let dir = tempfile::tempdir().unwrap();
    let device = open(dir.path());
    let ((one, first), (two, second)) = (counting(&device), counting(&device));
    assert_ne!(one.id(), two.id());
    assert_eq!(first.id(), second.id(), "each agent numbers its own chips");
    assert_eq!(first.call::<_, u64>("increment", &5u64), Ok(5));
    assert_eq!(second.query::<_, u64>("value", &()), Ok(0));
    assert_eq!(second.call::<_, u64>("increment", &1u64), Ok(1));
    assert_eq!(first.query::<_, u64>("value", &()), Ok(5));
}

#[test]
fn the_app_holds_every_role_of_every_chip_of_an_agent() {
    let dir = tempfile::tempdir().unwrap();
    let device = open(dir.path());
    let (agent, counter) = counting(&device);
    for _ in 0..2 {
        let ledger = agent.install(&programs::package("ledger")).unwrap();
        assert!(ledger.call::<_, u64>("mint", &(1u64, 10u64)).is_ok());
        assert_eq!(ledger.query::<_, u64>("balance", &1u64), Ok(10));
    }
    assert_eq!(counter.call::<_, u64>("increment", &1u64), Ok(1));
}

#[test]
fn an_upgrade_keeps_the_rows() {
    let dir = tempfile::tempdir().unwrap();
    let device = open(dir.path());
    let (agent, chip) = counting(&device);
    assert_eq!(chip.call::<_, u64>("increment", &5u64), Ok(5));
    let other = programs::panic_lines_package("counter");
    assert_ne!(other, programs::package("counter"));
    chip.upgrade(&other).unwrap();
    assert_eq!(chip.query::<_, u64>("value", &()), Ok(5));
    assert_eq!(chip.call::<_, u64>("increment", &1u64), Ok(6));
    assert_eq!(agent.chips().unwrap().len(), 1);
}

#[test]
fn a_wrong_request_is_an_error_that_says_what_was_wrong() {
    let dir = tempfile::tempdir().unwrap();
    let device = open(dir.path());
    let (agent, chip) = counting(&device);
    let says = |error: Error, words: &[&str]| {
        let said = error.to_string();
        for word in words {
            assert!(said.contains(word), "{said}");
        }
    };
    let unknown = chip.call::<_, u64>("incremet", &5u64).unwrap_err();
    assert!(matches!(&unknown, Error::NoMethod { method, .. } if method == "incremet"));
    says(unknown, &["incremet", "increment", "value"]);
    let undecoded = chip.call::<_, u64>("increment", &5u8).unwrap_err();
    assert_eq!(
        undecoded,
        Error::Failed("increment".into(), Failure::Trapped)
    );
    says(undecoded, &["increment", "arguments do not decode"]);
    let changes = chip.query::<_, u64>("increment", &5u64).unwrap_err();
    assert_eq!(
        changes,
        Error::AnotherKind("increment".into(), Kind::Command)
    );
    let reply = chip.query::<_, u8>("value", &()).unwrap_err();
    assert_eq!(reply, Error::Reply("value".into()));
    let reply = chip.call::<_, u8>("increment", &5u64).unwrap_err();
    assert_eq!(reply, Error::Reply("increment".into()));
    says(reply, &["`increment` ran"]);
    let long = chip.call_bytes("increment", &vec![0; 1 << 20]).unwrap_err();
    assert_eq!(long, Error::TooLong(1 << 20));
    // The chip's own refusal carries its error.
    let refused = chip.call::<_, u64>("increment", &u64::MAX).unwrap_err();
    assert!(matches!(refused, Error::Refused(_)));
    assert_eq!(refused.refusal(), Some(CounterError::Overflow));
    // None of them changed the state, but the call that ran.
    assert_eq!(chip.query::<_, u64>("value", &()), Ok(5));

    let ledger = agent.install(&programs::package("ledger")).unwrap();
    let workflow = ledger.call::<_, u64>("tally", &vec![1u64]).unwrap_err();
    assert_eq!(workflow, Error::AnotherKind("tally".into(), Kind::Workflow));
    let package = agent.install(b"no ELF").unwrap_err();
    assert!(matches!(package, Error::Package(_)), "{package}");
    assert_eq!(agent.chips().unwrap().len(), 2);
}

#[test]
fn the_version_moves_with_a_call_and_not_with_a_query() {
    let dir = tempfile::tempdir().unwrap();
    let device = open(dir.path());
    let (agent, chip) = counting(&device);
    let before = agent.version().unwrap();
    assert_eq!(chip.query::<_, u64>("value", &()), Ok(0));
    assert_eq!(agent.version(), Ok(before));
    assert_eq!(chip.call::<_, u64>("increment", &5u64), Ok(5));
    let after = agent.version().unwrap();
    assert!(after > before);
    drop(device);
    let device = open(dir.path());
    let agent = device.agent(agent.id()).unwrap().unwrap();
    assert_eq!(agent.version(), Ok(after), "a reopen changes nothing");
}

/// No listener: no socket anywhere, nor the lock a served one keeps; and
/// the app's key is its owner's alone.
#[test]
fn the_directory_holds_no_socket_and_a_private_key() {
    let dir = tempfile::tempdir().unwrap();
    let device = open(dir.path());
    let (_, chip) = counting(&device);
    assert_eq!(chip.call::<_, u64>("increment", &5u64), Ok(5));
    for file in files(dir.path()) {
        let kind = std::fs::symlink_metadata(&file).unwrap().file_type();
        assert!(!kind.is_socket(), "{}", file.display());
    }
    let mut top: Vec<String> = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    top.sort();
    assert_eq!(top, ["app.key", "blobs", "node.key", "store"]);
    let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&dir.path().join("app.key")), 0o600);
    assert_eq!(mode(dir.path()), 0o700);
}

#[test]
fn a_directory_is_open_once_at_a_time() {
    let dir = tempfile::tempdir().unwrap();
    let device = open(dir.path());
    let (agent, chip) = counting(&device);
    let second = Device::open(dir.path(), kernel()).unwrap_err();
    assert_eq!(second, Error::InUse);
    assert_eq!(chip.call::<_, u64>("increment", &5u64), Ok(5));
    drop(device);
    assert_eq!(chip.query::<_, u64>("value", &()), Err(Error::Closed));
    assert_eq!(agent.version(), Err(Error::Closed));
    // Handles kept do not keep the directory.
    let device = open(dir.path());
    assert_eq!(device.agents().unwrap().len(), 1);
}

/// Another agent kernel opens the directory, and runs none of its agents:
/// each says so.
#[test]
fn an_agent_of_another_kernel_says_so() {
    let dir = tempfile::tempdir().unwrap();
    let (agent, chip) = {
        let device = open(dir.path());
        let (agent, chip) = counting(&device);
        (agent.id(), chip.id())
    };
    let device = Device::open(dir.path(), &programs::package("counter")).unwrap();
    let old = device.agent(agent).unwrap().expect("listed still");
    assert_eq!(old.version(), Err(Error::OtherKernel(agent)));
    let installed = old.install(&programs::package("counter"));
    assert_eq!(installed.unwrap_err(), Error::OtherKernel(agent));
    drop(device);
    let device = open(dir.path());
    let agent = device.agent(agent).unwrap().unwrap();
    assert_eq!(
        agent.chips().unwrap()[0].id(),
        chip,
        "its own kernel runs it"
    );
}

#[test]
fn a_lost_key_is_refused_and_not_replaced() {
    let dir = tempfile::tempdir().unwrap();
    counting(&open(dir.path()));
    let key = dir.path().join("app.key");
    let kept = std::fs::read(&key).unwrap();
    std::fs::remove_file(&key).unwrap();
    let lost = Device::open(dir.path(), kernel()).unwrap_err();
    assert_eq!(lost, Error::KeyLost);
    assert!(!key.exists());
    std::fs::write(&key, kept).unwrap();
    assert_eq!(open(dir.path()).agents().unwrap().len(), 1);
}

/// Asked to, a device takes a new key for a lost one: every agent and its
/// state stay, and the app has its roles again. Never while the key is
/// there, nor when an agent cannot be told.
#[test]
fn a_lost_key_is_replaced_when_asked() {
    let dir = tempfile::tempdir().unwrap();
    let key = dir.path().join("app.key");
    let mints = |device: &Device, balance: u64| {
        for agent in device.agents().unwrap() {
            let ledger = &agent.chips().unwrap()[0];
            assert_eq!(ledger.call("mint", &(1u64, 10u64)), Ok(balance));
        }
    };
    {
        let device = open(dir.path());
        for _ in 0..2 {
            let agent = device.create().unwrap();
            agent.install(&programs::package("ledger")).unwrap();
        }
        mints(&device, 10);
    }
    let kept = std::fs::read(&key).unwrap();
    let there = Device::replace_lost_key(dir.path(), kernel()).unwrap_err();
    assert!(matches!(there, Error::Directory(_)), "{there}");
    assert_eq!(std::fs::read(&key).unwrap(), kept);

    std::fs::remove_file(&key).unwrap();
    let other = Device::replace_lost_key(dir.path(), &programs::package("counter"));
    assert!(matches!(other, Err(Error::OtherKernel(_))), "{other:?}");
    assert!(!key.exists(), "no key until every agent has it");

    let device = Device::replace_lost_key(dir.path(), kernel()).unwrap();
    mints(&device, 20);
    drop(device);
    assert_ne!(std::fs::read(&key).unwrap(), kept);
    mints(&open(dir.path()), 30);
}

/// A workflow gives its result once it ends, and its failure as a call's.
#[test]
fn a_workflow_runs_to_its_result() {
    let dir = tempfile::tempdir().unwrap();
    let device = open(dir.path());
    let (agent, counter) = counting(&device);
    let ledger = agent.install(&programs::package("ledger")).unwrap();
    let tally = ledger.start("tally", &vec![1u64, 2, 3]).unwrap();
    assert_eq!(tally.result::<u64>(LONG), Ok(Some(6)));
    assert_eq!(tally.result::<u64>(Duration::ZERO), Ok(Some(6)), "kept");
    let other = tally.result::<u8>(LONG).unwrap_err();
    assert!(matches!(other, Error::Reply(_)), "{other}");
    let undecoded = ledger.start("tally", &7u8);
    let failed = undecoded.and_then(|tally| tally.result::<u64>(LONG));
    assert!(
        matches!(failed, Err(Error::Failed(_, Failure::Trapped))),
        "{failed:?}"
    );

    let called = counter.start("increment", &1u64).unwrap_err();
    assert_eq!(
        called,
        Error::AnotherKind("increment".into(), Kind::Command)
    );
    let none = agent.workflow(WorkflowId(99)).result::<u64>(LONG);
    assert_eq!(none, Err(Error::NoWorkflow(WorkflowId(99))));
}

/// A workflow asleep is still running, wakes by its timer, and is found
/// again by its id after a reopen.
#[test]
fn a_workflow_sleeps_through_a_reopen() {
    let dir = tempfile::tempdir().unwrap();
    let (agent, nap, long) = {
        let device = open(dir.path());
        let agent = device.create().unwrap();
        let shop = agent.install(&programs::package("shop")).unwrap();
        let short = shop.start("nap", &200u64).unwrap();
        assert_eq!(short.result::<u64>(Duration::ZERO), Ok(None));
        assert!(short.result::<u64>(LONG).unwrap().is_some(), "it woke");
        let nap = shop.start("nap", &2_000u64).unwrap();
        let long = shop.start("nap", &3_600_000u64).unwrap();
        (agent.id(), nap.id(), long.id())
    };
    let device = open(dir.path());
    let agent = device.agent(agent).unwrap().unwrap();
    assert!(agent.workflow(nap).result::<u64>(LONG).unwrap().is_some());
    let long = agent.workflow(long);
    let started = Instant::now();
    assert_eq!(long.result::<u64>(Duration::from_millis(1_500)), Ok(None));
    assert!(started.elapsed() >= Duration::from_millis(1_500));
    // Who waits for it does not hold a drop back.
    let waiting = std::thread::spawn(move || long.result::<u64>(LONG));
    std::thread::sleep(Duration::from_millis(200));
    drop(device);
    assert_eq!(waiting.join().unwrap(), Err(Error::Closed));
}

/// A deleted agent is gone for every handle of it, at once and after a
/// reopen, and its number names no other; the other agent goes on.
#[test]
fn a_deleted_agent_is_gone() {
    let dir = tempfile::tempdir().unwrap();
    let device = open(dir.path());
    let ((kept, other), (agent, chip)) = (counting(&device), counting(&device));
    let gone = Error::NoAgent(agent.id());
    assert_eq!(other.call::<_, u64>("increment", &5u64), Ok(5));
    let another = agent.clone();
    assert_eq!(agent.delete(), Ok(()));
    let package = programs::package("counter");
    assert_eq!(another.version().unwrap_err(), gone);
    assert_eq!(another.install(&package).unwrap_err(), gone);
    assert_eq!(another.clone().delete().unwrap_err(), gone);
    assert_eq!(chip.call::<_, u64>("increment", &5u64), Err(gone.clone()));
    assert_eq!(chip.query::<_, u64>("value", &()), Err(gone.clone()));
    let ids = |device: &Device| -> Vec<AgentId> {
        device.agents().unwrap().iter().map(Agent::id).collect()
    };
    assert_eq!(ids(&device), [kept.id()]);
    assert_eq!(other.query::<_, u64>("value", &()), Ok(5));
    drop(device);
    let device = open(dir.path());
    assert_eq!(ids(&device), [kept.id()]);
    assert!(device.agent(another.id()).unwrap().is_none());
    assert!(device.create().unwrap().id() > another.id());
}

#[test]
fn an_agent_of_another_kernel_can_be_deleted() {
    let dir = tempfile::tempdir().unwrap();
    counting(&open(dir.path()));
    let device = Device::open(dir.path(), &programs::package("counter")).unwrap();
    let agent = device.agents().unwrap().remove(0);
    let file = agent.export(&mut Vec::new()).unwrap_err();
    assert_eq!(file, Error::OtherKernel(agent.id()));
    assert_eq!(agent.delete(), Ok(()));
    assert!(device.agents().unwrap().is_empty());
}

/// An agent deleted and imported again is the one it was: its state, its
/// chips, its version, and a workflow asleep across an upgrade of its chip,
/// which wakes under the program it started with. A handle of before is of
/// none.
#[test]
fn an_agent_comes_back_from_its_file() {
    let dir = tempfile::tempdir().unwrap();
    let device = open(dir.path());
    let (agent, chip) = counting(&device);
    assert_eq!(chip.call::<_, u64>("increment", &5u64), Ok(5));
    let shop = agent.install(&programs::package("shop")).unwrap();
    let nap = shop.start("nap", &1_500u64).unwrap().id();
    shop.upgrade(&programs::package("counter")).unwrap();
    // Read first: the nap may end once the file is written, and moves it.
    let version = agent.version().unwrap();
    let mut file = Vec::new();
    agent.export(&mut file).unwrap();
    assert_eq!(
        chip.call::<_, u64>("increment", &5u64),
        Ok(10),
        "it goes on"
    );
    let describe = |agent: &Agent| {
        let chips = agent.chips().unwrap();
        let described = chips.iter().map(|chip| chip.describe().unwrap());
        described.collect::<Option<Vec<_>>>().expect("each says")
    };
    let described = describe(&agent);
    let taken = device.import(&mut &file[..]).unwrap_err();
    assert_eq!(taken, Error::Taken(agent.id()));
    let old = agent.clone();
    agent.delete().unwrap();

    let agent = device.import(&mut &file[..]).unwrap();
    assert_eq!(agent.id(), old.id());
    assert!(agent.version().unwrap() >= version);
    assert_eq!(old.version(), Err(Error::NoAgent(old.id())));
    let chips = agent.chips().unwrap();
    assert_eq!(chips.len(), 2);
    assert_eq!(describe(&agent), described);
    assert_eq!(chips[0].query::<_, u64>("value", &()), Ok(5));
    assert_eq!(chips[0].call::<_, u64>("increment", &1u64), Ok(6));
    assert!(agent.workflow(nap).result::<u64>(LONG).unwrap().is_some());
    drop(device);
    let device = open(dir.path());
    let agent = device.agent(agent.id()).unwrap().unwrap();
    let chips = agent.chips().unwrap();
    assert_eq!(chips[0].query::<_, u64>("value", &()), Ok(6));
    assert_eq!(describe(&agent), described);
}

/// On another device the app there holds the roles, and the app that
/// exported it none.
#[test]
fn an_agent_moves_to_another_device() {
    let (from, to) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let mint = |agent: &Agent| {
        let chips = agent.chips().unwrap();
        chips[0].call::<_, u64>("mint", &(1u64, 10u64))
    };
    let mut file = Vec::new();
    {
        let device = open(from.path());
        let agent = device.create().unwrap();
        agent.install(&programs::package("ledger")).unwrap();
        assert_eq!(mint(&agent), Ok(10));
        agent.export(&mut file).unwrap();
    }
    let key = |dir: &tempfile::TempDir| std::fs::read(dir.path().join("app.key")).unwrap();
    {
        let device = open(to.path());
        let agent = device.import(&mut &file[..]).unwrap();
        assert_eq!(mint(&agent), Ok(20));
        let ledger = agent.chips().unwrap().remove(0);
        assert!(ledger.describe().unwrap().is_some());
        agent.install(&programs::package("counter")).unwrap();
        assert_ne!(device.create().unwrap().id(), agent.id());
    }
    assert_ne!(key(&from), key(&to));
    // The other app's key opens the directory, and has no role.
    std::fs::write(to.path().join("app.key"), key(&from)).unwrap();
    let device = open(to.path());
    let agent = device.agents().unwrap().remove(0);
    assert!(matches!(mint(&agent), Err(Error::Failed(..))));
}

/// A file that is not an agent's, whole, is refused and says why; so is one
/// for another kernel. Nothing comes of it.
#[test]
fn a_file_that_cannot_be_imported_says_why() {
    let (from, to) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let mut file = Vec::new();
    let device = open(from.path());
    counting(&device).0.export(&mut file).unwrap();
    let mut other = file.clone();
    other[8] = 9;
    let device = open(to.path());
    for (file, word) in [
        (&file[..file.len() / 2], "cut short"),
        (&b"no agent"[..], "no agent's file"),
        (&other[..], "format 9"),
    ] {
        let refused = device.import(&mut &file[..]).unwrap_err();
        assert!(refused.to_string().contains(word), "{refused}");
    }
    assert!(device.agents().unwrap().is_empty());
    drop(device);
    let device = Device::open(to.path(), &programs::package("counter")).unwrap();
    let refused = device.import(&mut &file[..]).unwrap_err();
    assert!(refused.to_string().contains("another agent kernel"));
}

/// Calls from several threads each get their own reply.
#[test]
fn threads_share_a_device() {
    let dir = tempfile::tempdir().unwrap();
    let device = open(dir.path());
    let (agent, chip) = counting(&device);
    let mut replies: Vec<u64> = std::thread::scope(|scope| {
        let threads: Vec<_> = (0..4)
            .map(|_| {
                let (agent, chip) = (agent.clone(), chip.clone());
                scope.spawn(move || {
                    let replies: Vec<u64> = (0..5)
                        .map(|_| chip.call("increment", &1u64).unwrap())
                        .collect();
                    agent.install(&programs::package("counter")).unwrap();
                    replies
                })
            })
            .collect();
        let replies = threads.into_iter().map(|thread| thread.join().unwrap());
        replies.flatten().collect()
    });
    replies.sort_unstable();
    assert_eq!(replies, Vec::from_iter(1..=20), "each reply once");
    assert_eq!(agent.chips().unwrap().len(), 5, "each install its own");
}

/// What an open refuses: a kernel that is none, and a directory of other
/// files that others can reach. An empty one is made its owner's alone.
#[test]
fn what_cannot_be_opened_says_why() {
    let dir = tempfile::tempdir().unwrap();
    let kernel_error = Device::open(dir.path(), b"no kernel").unwrap_err();
    assert!(matches!(kernel_error, Error::Kernel(_)), "{kernel_error}");

    let reachable = std::fs::Permissions::from_mode(0o755);
    let empty = dir.path().join("empty");
    std::fs::create_dir(&empty).unwrap();
    std::fs::set_permissions(&empty, reachable.clone()).unwrap();
    drop(open(&empty));
    let mode = std::fs::metadata(&empty).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o700);

    let others = dir.path().join("others");
    std::fs::create_dir(&others).unwrap();
    std::fs::write(others.join("notes"), b"").unwrap();
    std::fs::set_permissions(&others, reachable).unwrap();
    let refused = Device::open(&others, kernel()).unwrap_err();
    assert!(matches!(refused, Error::Directory(_)), "{refused}");
    assert!(
        refused.to_string().contains("others can reach"),
        "{refused}"
    );
}

#[test]
fn a_chip_that_admits_its_own_callers_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let device = open(dir.path());
    let agent = device.create().unwrap();
    let refused = agent.install(&programs::package("gated")).unwrap_err();
    assert!(matches!(refused, Error::Package(_)), "{refused}");
    assert!(agent.chips().unwrap().is_empty());
}

/// A chip with a device kernel installs where the node checks device proofs
/// (the feature `device-kernels`), and is refused, by name, where it does
/// not. The method that asks for a proof is no app's either way.
#[test]
fn a_chip_with_a_device_kernel_needs_a_node_that_checks_proofs() {
    let dir = tempfile::tempdir().unwrap();
    let device = open(dir.path());
    let agent = device.create().unwrap();
    let installed = agent.install(&programs::package("device"));
    if vos_node::DEVICE_FORMATS.is_empty() {
        let refused = installed.unwrap_err();
        assert!(matches!(refused, Error::Package(_)), "{refused}");
        assert!(
            refused.to_string().contains("`device-kernels`"),
            "{refused}"
        );
        assert!(agent.chips().unwrap().is_empty());
        // The agent goes on.
        let chip = agent.install(&programs::package("counter")).unwrap();
        assert_eq!(chip.call::<_, u64>("increment", &5u64), Ok(5));
        return;
    }
    let chip = installed.unwrap();
    let forbidden = chip.call_bytes("login", &[]).unwrap_err();
    assert_eq!(forbidden, Error::Failed("login".into(), Failure::Forbidden));
}

/// `package` as one built without a description: its section is of a name
/// none reads.
fn undescribed(mut package: Vec<u8>) -> Vec<u8> {
    let name = b".vos_describe\0";
    let at = package.windows(name.len()).position(|bytes| bytes == name);
    package[at.expect("a description") + 1] = b'V';
    package
}

/// A chip gives what its package says its methods take, after a reopen too,
/// and none when it does not say.
#[test]
fn a_chip_describes_its_methods() {
    let dir = tempfile::tempdir().unwrap();
    let (agent, ledger, silent) = {
        let device = open(dir.path());
        let agent = device.create().unwrap();
        let ledger = agent.install(&programs::package("ledger")).unwrap();
        let silent = undescribed(programs::package("ledger"));
        let silent = agent.install(&silent).unwrap();
        assert!(ledger.describe().unwrap().is_some());
        assert_eq!(silent.describe(), Ok(None));
        (agent.id(), ledger.id(), silent.id())
    };
    let device = open(dir.path());
    let agent = device.agent(agent).unwrap().expect("the agent");
    let chips = agent.chips().unwrap();
    let chip = |id| chips.iter().find(|chip| chip.id() == id).unwrap();
    let described = chip(ledger).describe().unwrap().expect("a description");
    let transfer = described.method("transfer").unwrap();
    assert_eq!(
        transfer.to_string(),
        "transfer(from: u64, to: u64, amount: u64) -> Result<(), LedgerError>"
    );
    assert_eq!(transfer.arguments[0].ty, describe::Type::Unsigned(8));
    assert_eq!(chip(silent).describe(), Ok(None));
}

/// An upgrade's description takes the old one's place, or leaves none in it.
#[test]
fn an_upgrade_replaces_the_description() {
    let dir = tempfile::tempdir().unwrap();
    let device = open(dir.path());
    let (_, chip) = counting(&device);
    let methods = || {
        let described = chip.describe().unwrap()?;
        Some(described.methods.len())
    };
    let of = |name| {
        let description = vos_pvm_compiler::description(&programs::package(name));
        Some(description.unwrap().unwrap().methods.len())
    };
    assert_eq!(methods(), of("counter"));
    assert_ne!(of("counter"), of("ledger"));
    chip.upgrade(&programs::package("ledger")).unwrap();
    assert_eq!(methods(), of("ledger"));
    chip.upgrade(&undescribed(programs::package("ledger")))
        .unwrap();
    assert_eq!(methods(), None);
    chip.upgrade(&programs::package("counter")).unwrap();
    assert_eq!(methods(), of("counter"));
}

/// The guide's code is the example's.
#[test]
fn the_guide_shows_the_example() {
    let example = include_str!("../examples/counter.rs");
    let code = &example[example.find("use vos_embed").unwrap()..];
    assert!(include_str!("../README.md").contains(code));
}

/// What `manifest` holds under the table `header`, its comments apart.
fn table<'a>(manifest: &'a str, header: &str) -> Vec<&'a str> {
    let mut lines = manifest.lines().skip_while(|line| *line != header);
    assert_eq!(lines.next(), Some(header));
    lines
        .take_while(|line| !line.starts_with(['[', '`']))
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .collect()
}

/// What the guide tells an app to repeat in its root manifest is the
/// workspace's own.
#[test]
fn the_guide_gives_the_workspaces_profiles() {
    for header in [
        "[profile.dev.package.fjall]",
        "[profile.dev.package.vos-pvm]",
        "[profile.dev.package.vos-pvm-compiler]",
    ] {
        let workspace = table(include_str!("../../../Cargo.toml"), header);
        assert!(!workspace.is_empty(), "{header}");
        assert_eq!(table(include_str!("../README.md"), header), workspace);
    }
}
