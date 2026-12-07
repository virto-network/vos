//! The phone bench (`proving.md` §8): the device
//! library's proven calls by the stock kernels, auth and owner, proved
//! through `vos-light` on fixed statements under the device format from
//! the kernels' release artifacts (`release::Release`, which the binary
//! embeds, computed from the credential actor's ELF at build), timed,
//! verified, their peak memory read, and the PoW grinds timed alone.
//!
//! - `vos-phone run [--reps N] [--threads auto|N] [--cells auth,owner] [--grind N] [--out DIR]`:
//!   a `device` line, one `cell` line a statement (each statement in a
//!   child process of its own, so its peak resident size is its own), and
//!   a `grind` line a PoW (20 and 16);
//!   every line JSON.
//! - `vos-phone verify DIR`: verifies the proofs `run --out DIR` wrote,
//!   against the same calls: a phone's proofs verified on x86.
//! - `vos-phone device [--kernels DIR] [--cells LIST] [--reps N] [--warmups N] [--threads auto|N] [--out DIR]`:
//!   device kernels proved masked under the device profile at candidate
//!   parameters and CPU (`device.rs`), one `device_cell` line a cell, each
//!   in a child process of its own; the stock kernels from their embedded
//!   release artifacts, any other kernel and its witness input read from
//!   DIR (default `kernels` beside the binary); with `--out`, each cell's
//!   last proof written there.
//! - `vos-phone device-verify DIR`: verifies the proofs `device --out DIR`
//!   wrote, each against its cell's program: a phone's device proofs
//!   verified on x86.
//!
//! - `vos-phone kernel --device PATH --input PATH --out PATH [--claim N] [--threads auto|N]`:
//!   a device kernel proved as the device library proves it for a space's
//!   ingress, from its release artifact (`release::Release`, the program
//!   ingress computes from the installed kernel, computed at release:
//!   `DeviceProgram::from_release`; `Prover::prove_kernel`, the device format, 47), on its
//!   witness input, verified here against the io-hash of the input's last
//!   `N` bytes, its claim (128 by default, the stock auth kernel's); the
//!   proof's bytes written to `--out`, one `kernel` line.
//!
//! - `vos-phone light --store DIR [--calls N] [--check]`: the light node
//!   (`light.rs`): a local actor installed from the release artifacts the
//!   binary embeds, called and queried over a store at DIR, timed; or, with
//!   `--check`, the store checked after a kill.
//!
//! - `vos-phone group --dir DIR [--devices 3,8] [--rounds N]`: the device
//!   group (`group.rs`): groups of devices paired and updated round after
//!   round over stores under DIR, each device's part timed.
//!
//! - `vos-phone sync --dir DIR [--rounds N] [--shapes small,large]`: sealed
//!   sync (`sync.rs`): a mebibyte written on one device, pushed sealed to a
//!   stand-in agent, and caught up on another, each device's part timed.
//!
//! **Two builds:** the timing build (masks from the operating system, as
//! the library's every build) and the seeded build (`--features seeded`:
//! each proof's masks from a fixed seed, so its bytes are any machine's;
//! its cells say `matches_x86` against the SHA-256 compiled in from
//! `VOS_PHONE_REFERENCES`, `cell=hex` pairs). `tools/phone/build.sh`
//! builds both for `aarch64-linux-android` with the references of an x86
//! seeded run.

#[cfg(feature = "mimalloc")]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

use std::path::PathBuf;
use std::process::Command;
use std::time::{Duration, Instant};

use sha2::{Digest as _, Sha256};
use stwo::core::channel::{Blake2sM31Channel, Channel};
use stwo::core::proof_of_work::GrindOps;
use stwo::prover::backend::simd::SimdBackend;
use vos_agent_abi::Decode;
use vos_agent_abi::credentials::member_root;
use vos_light::release::Release;
use vos_light::{
    AuthWitness, Call, DEVICE_FORMAT, DeviceProgram, Digest, Proven, Prover, ProverConfig, Threads,
    derive_secret, member, verify,
};

mod device;
mod group;
mod light;
mod member;
mod sync;

use member::{HANDLE, SLOT, SOURCE_OUTPUT};

/// The cells, in order.
const CELLS: [&str; 2] = ["auth", "owner"];

/// The stock kernels' release artifacts, as the build computed them from
/// the credential actor's ELF; empty without it.
static AUTH: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/auth.device"));
static OWNER: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/owner.device"));

/// The stock kernel `cell`'s embedded release artifact.
fn device_artifact(cell: &str) -> Release {
    let bytes = match cell {
        "auth" => AUTH,
        "owner" => OWNER,
        other => panic!("unknown cell {other}"),
    };
    assert!(
        !bytes.is_empty(),
        "built without the credential actor's ELF: `just build-programs` first"
    );
    Release::decode_exact(bytes).expect("a release artifact")
}

/// The stock kernel `cell`'s program, from its embedded release artifact.
fn program(cell: &str) -> DeviceProgram {
    DeviceProgram::from_release(&device_artifact(cell)).expect("the stock kernel's program")
}
/// The guard name of every cell.
const NAME: &[u8] = b"login";
/// The seeded build's masks.
#[cfg(feature = "seeded")]
const SEED: u64 = 0x7612;

/// The cell's call: one space, agent, instance and method, fixed
/// arguments, nonce and expiry.
fn call() -> Call {
    Call {
        space: [0x53; 32],
        agent: 7,
        instance: 3,
        method: 0x5ca1_ab1e,
        arguments: b"phone gate".to_vec(),
        nonce: [0x4e; 16],
        expires_ms: 1_800_000_000_000,
    }
}

/// The member's path ([`member::siblings`]).
fn witness(member: &Digest) -> AuthWitness {
    let siblings = member::siblings();
    let root = member_root(&member.0, SLOT, &siblings);
    AuthWitness {
        root: Digest(root),
        slot: SLOT,
        siblings: siblings.map(Digest),
    }
}

struct Options {
    reps: usize,
    threads: Option<usize>,
    /// The cores a device cell's threads are pinned to, one thread an
    /// entry (`--cores`), in place of `--threads`.
    cores: Option<Vec<usize>>,
    cells: Vec<String>,
    grind: u64,
    out: Option<PathBuf>,
    kernels: Option<PathBuf>,
    warmups: usize,
}

fn options(args: &[String]) -> Options {
    let mut options = Options {
        reps: 20,
        threads: None,
        cores: None,
        cells: CELLS.iter().map(|cell| cell.to_string()).collect(),
        grind: 300,
        out: None,
        kernels: None,
        warmups: 1,
    };
    let mut args = args.iter();
    while let Some(flag) = args.next() {
        let mut value = || args.next().expect("a flag's value").clone();
        match flag.as_str() {
            "--reps" => options.reps = value().parse().expect("a count"),
            "--threads" => {
                options.threads = match value().as_str() {
                    "auto" => None,
                    count => Some(count.parse().expect("a thread count")),
                }
            }
            "--cores" => {
                options.cores = Some(
                    value()
                        .split(',')
                        .map(|core| core.parse().expect("a core"))
                        .collect(),
                )
            }
            "--cells" => options.cells = value().split(',').map(str::to_string).collect(),
            "--grind" => options.grind = value().parse().expect("a count"),
            "--out" => options.out = Some(PathBuf::from(value())),
            "--kernels" => options.kernels = Some(PathBuf::from(value())),
            "--warmups" => options.warmups = value().parse().expect("a count"),
            other => panic!("unknown flag {other}"),
        }
    }
    options
}

fn threads(options: &Options) -> Threads {
    match &options.cores {
        Some(cores) => Threads::Cores(cores.clone()),
        None => options.threads.map_or(Threads::Auto, Threads::Count),
    }
}

fn ms(duration: Duration) -> f64 {
    duration.as_secs_f64() * 1e3
}

/// The value at quantile `q` of `sorted`.
fn quantile(sorted: &[f64], q: f64) -> f64 {
    sorted[((sorted.len() as f64 * q) as usize).min(sorted.len() - 1)]
}

/// This process's peak resident size, in MiB, from `/proc/self/status`.
fn peak_rss_mib() -> Option<f64> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    let line = status.lines().find(|line| line.starts_with("VmHWM:"))?;
    let kib: f64 = line.split_whitespace().nth(1)?.parse().ok()?;
    Some(kib / 1024.0)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// The x86 reference of `cell`, compiled in.
fn reference(cell: &str) -> Option<&'static str> {
    option_env!("VOS_PHONE_REFERENCES")?
        .split(',')
        .find_map(|pair| pair.strip_prefix(cell)?.strip_prefix('='))
}

/// One proof of `cell`'s statement by its stock kernel `program`: the
/// proven call.
fn proven(prover: &Prover, cell: &str, program: &DeviceProgram) -> Proven {
    let secret = derive_secret(&SOURCE_OUTPUT, &HANDLE);
    let call = call();
    match cell {
        "auth" => prover
            .prove_auth(&secret, &witness(&member(&secret)), NAME, &call, program)
            .expect("auth proves"),
        _ => prover
            .prove_owner(&secret, &call, program)
            .expect("owner proves"),
    }
}

/// One proof of `cell`'s statement, verified against its call: its bytes
/// and the verification's time.
fn prove(prover: &Prover, cell: &str, program: &DeviceProgram) -> (Vec<u8>, Duration) {
    let proof = proven(prover, cell, program);
    let started = Instant::now();
    let name = (cell == "auth").then_some(NAME);
    assert!(
        verify(&proof, &call(), program, name).is_ok(),
        "{cell} verifies"
    );
    (proof.proof, started.elapsed())
}

/// Times `cell`'s proofs, `options.reps` after two warm-ups, and prints its
/// line: run in a child process, so its peak is its own.
fn cell(cell: &str, options: &Options) {
    let prover = Prover::new(ProverConfig {
        threads: threads(options),
        ..ProverConfig::default()
    })
    .expect("a prover");
    #[cfg(feature = "seeded")]
    let prover = prover.seeded(SEED);
    let program = program(cell);
    for _ in 0..2 {
        prove(&prover, cell, &program);
    }
    let mut times = Vec::new();
    let mut verifies = Vec::new();
    let mut hashes = Vec::new();
    let mut bytes = Vec::new();
    for rep in 0..options.reps {
        let started = Instant::now();
        let (proof, verified) = prove(&prover, cell, &program);
        times.push(ms(started.elapsed() - verified));
        verifies.push(ms(verified));
        eprintln!(
            "  {cell} rep {}/{}: {:.1} ms",
            rep + 1,
            options.reps,
            times[rep]
        );
        hashes.push(hex(&Sha256::digest(&proof)));
        bytes = proof;
    }
    verifies.sort_by(f64::total_cmp);
    let verify_ms = quantile(&verifies, 0.5);
    if let Some(out) = &options.out {
        std::fs::create_dir_all(out).expect("the output directory");
        std::fs::write(out.join(cell), &bytes).expect("the proof written");
    }
    let mut sorted = times.clone();
    sorted.sort_by(f64::total_cmp);
    let distinct = {
        let mut unique = hashes.clone();
        unique.sort();
        unique.dedup();
        unique.len()
    };
    let last = hashes.last().cloned().unwrap_or_default();
    let matches_x86 = if cfg!(feature = "seeded") {
        reference(cell).map_or("null".into(), |reference| (reference == last).to_string())
    } else {
        "null".into()
    };
    println!(
        "{{\"kind\":\"cell\",\"cell\":\"{cell}\",\"format\":{},\"program\":\"{}\",\"threads\":{},\"reps\":{},\"prove_ms_p50\":{:.1},\"prove_ms_p95\":{:.1},\"prove_ms_min\":{:.1},\"prove_ms_max\":{:.1},\"prove_ms_runs\":[{}],\"verify_ms\":{verify_ms:.2},\"proof_bytes\":{},\"distinct_proofs\":{distinct},\"proof_sha256\":\"{last}\",\"matches_x86\":{matches_x86},\"verified\":true,\"peak_rss_mib\":{:.1}}}",
        DEVICE_FORMAT,
        hex(&program.id().0),
        prover.threads(),
        options.reps,
        quantile(&sorted, 0.5),
        quantile(&sorted, 0.95),
        sorted[0],
        sorted[sorted.len() - 1],
        times
            .iter()
            .map(|time| format!("{time:.1}"))
            .collect::<Vec<_>>()
            .join(","),
        bytes.len(),
        peak_rss_mib().unwrap_or(-1.0),
    );
}

/// Times `count` grinds at `bits` on the Blake2s-M31 channel, in a pool of
/// `threads`.
fn grind(bits: u32, count: u64, options: &Options) {
    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(options.threads.unwrap_or(0))
        .build()
        .expect("a pool");
    let mut times: Vec<f64> = pool.install(|| {
        (0..count)
            .map(|round| {
                let mut channel = Blake2sM31Channel::default();
                channel.mix_u64(round);
                let started = Instant::now();
                let nonce = <SimdBackend as GrindOps<Blake2sM31Channel>>::grind(&channel, bits);
                let took = ms(started.elapsed());
                assert!(channel.verify_pow_nonce(bits, nonce));
                took
            })
            .collect()
    });
    let mean = times.iter().sum::<f64>() / times.len() as f64;
    times.sort_by(f64::total_cmp);
    println!(
        "{{\"kind\":\"grind\",\"channel\":\"blake2s-m31\",\"bits\":{bits},\"n\":{count},\"threads\":{},\"mean_ms\":{mean:.2},\"p50_ms\":{:.2},\"p95_ms\":{:.2},\"max_ms\":{:.2}}}",
        pool.current_num_threads(),
        quantile(&times, 0.5),
        quantile(&times, 0.95),
        times[times.len() - 1],
    );
}

fn device() {
    let read = |path: &str| std::fs::read_to_string(path).ok();
    let threads = std::thread::available_parallelism().map_or(0, usize::from);
    let max_khz: Vec<String> = (0..)
        .map_while(|cpu| {
            read(&format!(
                "/sys/devices/system/cpu/cpu{cpu}/cpufreq/cpuinfo_max_freq"
            ))
        })
        .map(|khz| khz.trim().to_string())
        .collect();
    let allowed = read("/proc/self/status")
        .and_then(|status| {
            let line = status
                .lines()
                .find(|line| line.starts_with("Cpus_allowed_list:"))?;
            Some(line.split_whitespace().nth(1)?.to_string())
        })
        .unwrap_or_default();
    println!(
        "{{\"kind\":\"device\",\"arch\":\"{}\",\"os\":\"{}\",\"threads\":{threads},\"cpus_allowed\":\"{allowed}\",\"cpu_max_khz\":[{}],\"build\":\"{}\",\"format\":{}}}",
        std::env::consts::ARCH,
        std::env::consts::OS,
        max_khz.join(","),
        if cfg!(feature = "seeded") {
            "seeded"
        } else {
            "timing"
        },
        DEVICE_FORMAT,
    );
}

fn run(args: &[String]) {
    let options = options(args);
    device();
    run_cells("cell", &options.cells, args);
    if options.grind > 0 {
        grind(20, options.grind, &options);
        grind(16, options.grind, &options);
    }
    println!("{{\"kind\":\"done\"}}");
}

/// Each of `cells` run by this binary's `subcommand` in a child process of
/// its own, given `args`; a cell whose process fails is reported so.
fn run_cells(subcommand: &str, cells: &[String], args: &[String]) {
    let exe = std::env::current_exe().expect("this binary's path");
    for name in cells {
        let status = Command::new(&exe)
            .arg(subcommand)
            .arg(name)
            .args(args)
            .status()
            .expect("the cell's process");
        if !status.success() {
            println!("{{\"kind\":\"error\",\"cell\":\"{name}\",\"status\":\"{status}\"}}");
        }
    }
}

/// The device cells, each in a child process of its own.
fn device_run(args: &[String]) {
    device();
    let mut options = options(args);
    if !args.iter().any(|arg| arg == "--cells") {
        options.cells = device::CELLS.split(',').map(str::to_string).collect();
    }
    run_cells("device-cell", &options.cells, args);
    println!("{{\"kind\":\"done\"}}");
}

/// One device cell, in the device library's pool of the threads asked for
/// (`Threads::Auto` by default, by core class).
fn device_cell(name: &str, args: &[String]) {
    let options = options(args);
    let pool = vos_light::thread_pool(&threads(&options)).expect("the pool");
    let kernels = options.kernels.clone().unwrap_or_else(|| {
        let exe = std::env::current_exe().expect("this binary's path");
        exe.with_file_name("kernels")
    });
    pool.install(|| {
        device::cell(
            name,
            &kernels,
            options.reps,
            options.warmups,
            options.out.as_ref(),
        )
    });
}

/// Verifies the proofs `run --out` wrote in `dir` against their calls.
fn verify_dir(dir: &str) {
    let probe = Prover::new(ProverConfig {
        threads: Threads::Count(1),
        ..ProverConfig::default()
    })
    .expect("a prover");
    for cell in CELLS {
        let Ok(bytes) = std::fs::read(PathBuf::from(dir).join(cell)) else {
            continue;
        };
        // The claim is the statement's: a fresh proof's, the same whatever
        // its masks.
        let program = program(cell);
        let mut proof = proven(&probe, cell, &program);
        proof.proof = bytes.clone();
        let verified = verify(&proof, &call(), &program, (cell == "auth").then_some(NAME)).is_ok();
        println!(
            "{{\"kind\":\"verify\",\"cell\":\"{cell}\",\"proof_sha256\":\"{}\",\"verified\":{verified}}}",
            hex(&Sha256::digest(&bytes))
        );
    }
}

/// A device kernel proved on its witness input for a space's ingress, as
/// the device library proves it, verified against its claim, its bytes
/// written.
fn kernel(args: &[String]) {
    let (mut device, mut input, mut out, mut threads) = (None, None, None, Threads::Auto);
    let mut claim = 128;
    let mut args = args.iter();
    while let Some(flag) = args.next() {
        let value = args.next().expect("a flag's value");
        match flag.as_str() {
            "--device" => {
                let bytes = std::fs::read(value).expect("the device artifact");
                device = Some(
                    vos_light::release::Release::decode_exact(&bytes)
                        .expect("a device kernel's release artifact"),
                );
            }
            "--input" => input = Some(std::fs::read(value).expect("the witness input")),
            "--out" => out = Some(PathBuf::from(value)),
            "--claim" => claim = value.parse().expect("a claim's bytes"),
            "--threads" => {
                threads = match value.as_str() {
                    "auto" => Threads::Auto,
                    count => Threads::Count(count.parse().expect("a thread count")),
                }
            }
            other => panic!("unknown flag {other}"),
        }
    }
    let (device, input) = (device.expect("--device"), input.expect("--input"));
    let out = out.expect("--out");
    let prover = Prover::new(ProverConfig {
        threads,
        ..ProverConfig::default()
    })
    .expect("a prover");
    let started = Instant::now();
    let program = vos_light::DeviceProgram::from_release(&device).expect("the kernel's program");
    let install = started.elapsed();
    let started = Instant::now();
    let proof = prover
        .prove_kernel(&program, &input)
        .expect("the kernel proves");
    let proved = started.elapsed();
    let claim = &input[input.len().saturating_sub(claim)..];
    let started = Instant::now();
    let verified = Some(proof.io) == vos_light::claim_io(claim) && proof.verify(&program).is_ok();
    let verify = started.elapsed();
    std::fs::write(&out, &proof.proof).expect("the proof written");
    println!(
        "{{\"kind\":\"kernel\",\"threads\":{},\"program\":\"{}\",\"log_sizes\":{:?},\
         \"install_ms\":{:.1},\"prove_ms\":{:.1},\"verify_ms\":{:.2},\"proof_bytes\":{},\
         \"io\":\"{}\",\"verified\":{verified},\"peak_rss_mib\":{:.1}}}",
        prover.threads(),
        hex(&program.id().0),
        program.log_sizes(),
        ms(install),
        ms(proved),
        ms(verify),
        proof.proof.len(),
        hex(&proof.io),
        peak_rss_mib().unwrap_or(-1.0),
    );
    if !verified {
        std::process::exit(1);
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("run") => run(&args[1..]),
        Some("cell") => cell(&args[1], &options(&args[2..])),
        Some("verify") => verify_dir(&args[1]),
        Some("device") => device_run(&args[1..]),
        Some("device-verify") => device::verify_dir(std::path::Path::new(&args[1])),
        Some("device-cell") => device_cell(&args[1], &args[2..]),
        Some("kernel") => kernel(&args[1..]),
        Some("light") => light::light(&args[1..]),
        Some("group") => group::group(&args[1..]),
        Some("sync") => sync::sync(&args[1..]),
        _ => {
            eprintln!(
                "vos-phone run [--reps N] [--threads auto|N] [--cells LIST] [--grind N] [--out DIR] | verify DIR \
                 | device [--kernels DIR] [--cells LIST] [--reps N] [--warmups N] [--threads auto|N] [--out DIR] \
                 | device-verify DIR | kernel --device PATH --input PATH --out PATH [--claim N] [--threads auto|N] \
                 | light --store DIR [--calls N] [--check] \
                 | group --dir DIR [--devices 3,8] [--rounds N] \
                 | sync --dir DIR [--rounds N] [--shapes small,large]"
            );
            std::process::exit(2);
        }
    }
}
