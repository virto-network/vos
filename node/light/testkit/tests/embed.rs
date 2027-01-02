//! The person's space as an app opens it (`vos_embed::personal`), its network
//! the testkit's world and its clocks the test's: what it gives the app at
//! each step of a claim, what becomes of one cut short, and that nothing of it
//! runs once the device closed. Each test reads the process's threads, so they
//! run one at a time.

use std::collections::{BTreeMap, HashSet};
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, mpsc};
use std::time::{Duration, Instant};

use ed25519_dalek::SigningKey;
use vos_chip::context::Message;
use vos_embed::personal::{
    Act, Admin, AdminKey, Claim, Home, KeyError, Keys, Kit, Loss, Network, NetworkError, Personal,
    Phase, Prompt, Stage, Standing, Status, Why, Zeroizing,
};
use vos_embed::{Error, Pending};
use vos_light::space::{ClaimRequest, TOR_DIRECTORY};
use vos_light::tor::BootstrapError;
use vos_light_testkit::{
    Death, Delays, Kernels, Near, Phone, Reach, Start, Step, World, artifacts, hmac, policy,
};
use vos_personal::msg;
use vos_personal::wire::{KitKind, PersonalError, Policy};
use vos_testkit::programs::program_elf;

#[path = "../../../embed/examples/space/file_keys.rs"]
mod file_keys;

const HOME: [u8; 32] = [0xe0; 32];
const TAG: u8 = 1;
const MINUTE: Duration = Duration::from_secs(60);
/// How long a close may take, a debug build's proof aside.
const BOUND: Duration = Duration::from_secs(20);
/// The same, a proof under way: its step ends first.
const PROOF: Duration = Duration::from_secs(90);

fn elf(name: &str) -> Vec<u8> {
    std::fs::read(program_elf(name)).unwrap()
}

/// The file an app ships, as `just personal-parts` writes it.
fn parts() -> &'static [u8] {
    static PARTS: OnceLock<Vec<u8>> = OnceLock::new();
    PARTS.get_or_init(|| {
        let [agent, credential_book, device_book, credentials] = [
            "vos-agent",
            "vos-credential-book",
            "vos-device-book",
            "vos-credentials",
        ]
        .map(elf);
        vos_embed::personal::parts(&agent, &credential_book, &device_book, &credentials).unwrap()
    })
}

/// What a keystore is asked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Op {
    CreateSource,
    Evaluate,
    CreateAdmin,
    Destroy,
}

type Hook = Box<dyn FnOnce() -> Result<(), KeyError> + Send>;

/// A keystore in memory, kept across openings as a device's is.
#[derive(Default)]
struct Store {
    keys: Mutex<BTreeMap<String, [u8; 32]>>,
    /// Every name a key was asked by.
    named: Mutex<Vec<String>>,
    destroyed: Mutex<Vec<String>>,
    /// Done once each, before the next of its kind.
    hooks: Mutex<Vec<(Op, Hook)>>,
}

impl Store {
    /// The sources and the admin keys it holds.
    fn count(&self) -> (usize, usize) {
        let keys = self.keys.lock().unwrap();
        let of = |what: &str| keys.keys().filter(|name| name.starts_with(what)).count();
        (of("vos-source-"), of("vos-admin-"))
    }

    fn destroyed(&self) -> Vec<String> {
        self.destroyed.lock().unwrap().clone()
    }

    fn hook(&self, at: Op, hook: impl FnOnce() -> Result<(), KeyError> + Send + 'static) {
        self.hooks.lock().unwrap().push((at, Box::new(hook)));
    }

    /// `first` done before the next `at`.
    fn before(&self, at: Op, first: impl FnOnce() + Send + 'static) {
        self.hook(at, || {
            first();
            Ok(())
        });
    }

    fn fails(&self, at: Op, error: KeyError) {
        self.hook(at, || Err(error));
    }

    /// What `begun` gives once the `at` it leads to is under way, which waits
    /// until the sender beside it is dropped.
    fn held<T>(&self, at: Op, begun: impl FnOnce() -> T) -> (T, mpsc::Sender<()>) {
        let (release, held) = mpsc::channel::<()>();
        let (asking, asked) = mpsc::channel();
        self.before(at, move || {
            asking.send(()).unwrap();
            let _ = held.recv();
        });
        let begun = begun();
        asked.recv_timeout(BOUND).unwrap();
        (begun, release)
    }

    fn at(&self, op: Op) -> Result<(), KeyError> {
        let hook = {
            let mut hooks = self.hooks.lock().unwrap();
            let next = hooks.iter().position(|(at, _)| *at == op);
            next.map(|next| hooks.remove(next).1)
        };
        hook.map_or(Ok(()), |hook| hook())
    }

    /// A key made by a name no other had.
    fn make(&self, name: &str) -> [u8; 32] {
        let mut named = self.named.lock().unwrap();
        assert!(!named.iter().any(|used| used == name), "{name}");
        named.push(name.to_owned());
        let secret = [named.len() as u8; 32];
        self.keys.lock().unwrap().insert(name.to_owned(), secret);
        secret
    }
}

struct Keystore(Arc<Store>);

impl Keys for Keystore {
    fn create_source(&self, name: &str, prompt: &Prompt) -> Result<(), KeyError> {
        assert!(matches!(prompt.act, Act::Claim { .. }));
        self.0.at(Op::CreateSource)?;
        self.0.make(name);
        Ok(())
    }

    fn evaluate_source(
        &self,
        name: &str,
        input: &[u8; 32],
        _: &Prompt,
    ) -> Result<Zeroizing<[u8; 32]>, KeyError> {
        self.0.at(Op::Evaluate)?;
        let keys = self.0.keys.lock().unwrap();
        let secret = keys.get(name).ok_or(KeyError::Lost)?;
        Ok(Zeroizing::new(hmac(secret, input)))
    }

    fn create_admin(&self, name: &str, _: &Prompt) -> Result<AdminKey, KeyError> {
        self.0.at(Op::CreateAdmin)?;
        let secret = SigningKey::from_bytes(&self.0.make(name));
        Ok(AdminKey::ed25519(secret.verifying_key().to_bytes()))
    }

    fn sign_admin(&self, _: &str, _: &[u8], _: &Prompt) -> Result<Vec<u8>, KeyError> {
        unreachable!("nothing asks for a signature")
    }

    fn destroy(&self, name: &str) -> Result<(), KeyError> {
        self.0.at(Op::Destroy)?;
        self.0.keys.lock().unwrap().remove(name);
        self.0.destroyed.lock().unwrap().push(name.to_owned());
        Ok(())
    }
}

/// The threads of this crate and of the light node.
const STARTED: [&str; 6] = [
    "vos-embed",
    "vos-personal",
    "vos-keys",
    "vos-net",
    "vos-pass",
    "vos-prove",
];

fn threads(name: &str) -> usize {
    let tasks = std::fs::read_dir("/proc/self/task").unwrap();
    tasks
        .filter_map(|task| std::fs::read_to_string(task.ok()?.path().join("comm")).ok())
        .filter(|comm| comm.trim_end() == name)
        .count()
}

/// Waits until `done`.
fn until(what: &str, done: impl Fn() -> bool) {
    let began = Instant::now();
    while !done() {
        assert!(began.elapsed() < BOUND, "{what}");
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// None of the library's threads is left, a moment after it ended them: one
/// that was joined stays in the kernel's list for that long.
fn none_left() {
    let began = Instant::now();
    loop {
        let left: Vec<_> = STARTED.iter().filter(|name| threads(name) > 0).collect();
        if left.is_empty() {
            return;
        }
        assert!(began.elapsed() < Duration::from_secs(2), "{left:?}");
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// The process's sockets.
fn sockets() -> usize {
    let files = std::fs::read_dir("/proc/self/fd").unwrap();
    files
        .filter_map(|file| std::fs::read_link(file.ok()?.path()).ok())
        .filter(|of| of.to_string_lossy().starts_with("socket:"))
        .count()
}

/// A wait of `minutes`, less what the test itself took.
fn about(minutes: u32) -> impl Fn(Duration) -> bool {
    let long = MINUTE * minutes;
    move |left| left <= long && left + MINUTE / 2 > long
}

struct Phones {
    world: Arc<World>,
    near: Arc<Near>,
    home: Home,
    agent: u32,
    keys: Arc<Store>,
    directory: tempfile::TempDir,
    sockets: usize,
    _alone: MutexGuard<'static, ()>,
}

/// The device open, with its space.
struct Opened {
    device: vos_embed::Device,
    space: Personal,
}

impl Phones {
    fn new() -> Self {
        Self::at(Policy {
            lease_ms: Policy::DEFAULT.lease_ms,
            ..policy()
        })
    }

    fn at(policy: Policy) -> Self {
        Self::over(&World::new(), policy)
    }

    /// The same, a home of `world`.
    fn over(world: &Arc<World>, policy: Policy) -> Self {
        static ALONE: Mutex<()> = Mutex::new(());
        let alone = ALONE.lock().unwrap_or_else(|e| e.into_inner());
        // The first runtime of a process opens two sockets for its signals, which
        // stay: they are none of the space's.
        let runtime = tokio::runtime::Builder::new_current_thread();
        drop({ runtime }.enable_all().build().unwrap());
        world.state.lock().unwrap().policy = Some(policy);
        let agent = world.home(HOME, 2, 4);
        Self {
            near: Near::new(world, TAG),
            home: world.home_of(agent).code().unwrap().parse().unwrap(),
            agent,
            keys: Arc::default(),
            directory: tempfile::tempdir().unwrap(),
            sockets: sockets(),
            world: Arc::clone(world),
            _alone: alone,
        }
    }

    fn keystore(&self) -> Keystore {
        Keystore(Arc::clone(&self.keys))
    }

    fn device(&self) -> vos_embed::Device {
        vos_embed::Device::open(self.directory.path(), &elf("vos-agent"))
            .wait()
            .unwrap()
    }

    fn opening(&self, device: &vos_embed::Device, parts: &[u8]) -> Pending<Personal> {
        let around = Arc::clone(&self.near);
        device.personal_around(parts, self.keystore(), around)
    }

    fn open(&self) -> Opened {
        let device = self.device();
        let space = self.opening(&device, parts()).wait().unwrap();
        Opened { device, space }
    }

    fn claimed(&self) -> Opened {
        let opened = self.open();
        self.claim(&opened.space);
        opened
    }

    /// A claim to its end, its words written: the words.
    fn claim(&self, space: &Personal) -> String {
        let kit = self.kit(space);
        let words = kit.words().to_owned();
        kit.written().wait().unwrap();
        assert_eq!(space.status().phase, Phase::Held);
        words
    }

    /// A claim up to its words.
    fn kit(&self, space: &Personal) -> Kit {
        match space.claim(&self.home, "phone").wait().unwrap() {
            Claim::Write(kit) => kit,
            held => panic!("{held:?}"),
        }
    }

    /// A claim cut short as it is sent, so that it stands: its words.
    fn cut(&self, space: &Personal) -> String {
        let sent = Step::proven(vos_homes::msg::Claim::ID);
        self.world.kill(TAG, sent, 1, Death::Before);
        let kit = self.kit(space);
        let words = kit.words().to_owned();
        let cut = kit.written().wait();
        assert!(
            matches!(cut, Err(Error::Personal(Why::Unfinished(_)))),
            "{cut:?}"
        );
        assert_eq!(space.status().phase, Phase::Claiming);
        self.world.revive(TAG);
        words
    }

    /// The claim that stands ended, or the space held already.
    fn held(&self, space: &Personal) {
        let held = space.claim(&self.home, "phone").wait();
        assert!(matches!(held, Ok(Claim::Held)), "{held:?}");
        assert_eq!(space.status().phase, Phase::Held);
    }

    /// The directory of the space.
    fn personal(&self) -> std::path::PathBuf {
        self.directory.path().join("personal")
    }

    /// The device closed, promptly, with nothing of it left running: each
    /// method after gives so.
    fn close(&self, opened: Opened) {
        let Opened { device, space } = opened;
        let began = Instant::now();
        device.close().wait().unwrap();
        assert!(began.elapsed() < PROOF, "{:?}", began.elapsed());
        none_left();
        assert_eq!(sockets(), self.sockets);
        let status = space.status();
        assert_eq!((status.network, status.under_way), (Network::Off, None));
        let closed = Some(Error::Closed);
        assert_eq!(space.changed(status.version).wait().err(), closed);
        assert_eq!(space.changed(0).wait().err(), closed);
        assert_eq!(space.sync().wait().err(), closed);
        assert_eq!(space.check_words("").wait().err(), closed);
        assert_eq!(space.forget().err(), closed);
        assert_eq!(space.claim(&self.home, "").wait().err(), closed);
    }

    /// The calls of the home's agent's chips made while `f` ran.
    fn asked(&self, f: impl FnOnce()) -> Vec<Step> {
        self.world.trace_from_now(TAG);
        f();
        self.world.trace(TAG)
    }
}

/// The status once it is as `right` says.
fn watch(space: &Personal, right: impl Fn(&Status) -> bool) -> Status {
    let began = Instant::now();
    let mut status = space.status();
    while !right(&status) {
        assert!(began.elapsed() < BOUND * 3, "{status:?}");
        let mut changed = space.changed(status.version);
        if let Some(next) = changed.wait_for(Duration::from_secs(1)).unwrap() {
            assert_ne!(next.version, status.version);
            status = next;
        }
    }
    status
}

fn personal<T>(why: Why) -> Result<T, Error> {
    Err(Error::Personal(why))
}

/// A device that holds no space opens it with no network, and with no thread
/// but the space's own and its store's: every method says what it holds.
#[test]
fn a_device_with_no_space_starts_nothing() {
    let phone = Phones::new();
    let device = phone.device();
    let space = device.personal(parts(), phone.keystore()).wait().unwrap();
    let status = space.status();
    assert_eq!(
        (&status.phase, status.network),
        (&Phase::Local, Network::Off)
    );
    assert_eq!((&status.home, status.synced), (&None, None));
    assert!(status.devices.is_empty());
    assert_eq!(space.sync().wait(), personal(Why::NoSpace));
    assert_eq!(space.check_words("some").wait(), personal(Why::NoSpace));
    let forgetting = space.forget().unwrap();
    assert_eq!(*forgetting.loss(), Loss::Nothing);
    forgetting.confirm().wait().unwrap();
    assert_eq!(threads("vos-personal"), 1);
    for name in ["vos-net", "vos-pass", "vos-prove", "vos-keys"] {
        until(name, || threads(name) == 0);
    }
    assert_eq!(sockets(), phone.sockets);
    let directory = phone.personal();
    assert!(directory.is_dir() && !directory.join(TOR_DIRECTORY).exists());
    phone.close(Opened { device, space });
}

/// The space is open once on a device: another opening is refused and the one
/// open is as it was. One nobody waits for closes again.
#[test]
fn a_device_opens_its_space_once() {
    let phone = Phones::new();
    let opened = phone.open();
    let again = phone.opening(&opened.device, parts()).wait();
    assert_eq!(again.err(), Some(Error::InUse));
    assert_eq!(opened.space.status().phase, Phase::Local);
    phone.close(opened);

    let device = phone.device();
    drop(phone.opening(&device, parts()));
    let space = loop {
        match phone.opening(&device, parts()).wait() {
            Ok(space) => break space,
            Err(error) => assert_eq!(error, Error::InUse),
        }
    };
    phone.close(Opened { device, space });
}

/// A file of programs of another layout, or whose programs are of another
/// version, is the app's to update; other bytes are no such file. The space
/// opens with the right one after.
#[test]
fn a_file_of_other_programs_is_refused() {
    let phone = Phones::new();
    let device = phone.device();
    let refused = |file: &[u8]| match phone.opening(&device, file).wait() {
        Err(Error::Personal(why)) => why,
        other => panic!("{other:?}"),
    };
    let mut later = parts().to_vec();
    later[8] += 1;
    assert_eq!(refused(&later), Why::Update);
    assert!(matches!(refused(b"another"), Why::Parts(_)));
    assert!(matches!(refused(&parts()[..10]), Why::Parts(_)));
    assert!(matches!(
        refused(&parts()[..parts().len() - 1]),
        Why::Parts(_)
    ));
    // Of the agent's program, and of the last.
    for at in [parts().len() / 8, parts().len() - 9] {
        let mut damaged = parts().to_vec();
        damaged[at] ^= 1;
        assert!(matches!(refused(&damaged), Why::Parts(_)), "{at}");
    }
    assert!(!phone.personal().exists());
    let space = phone.opening(&device, parts()).wait().unwrap();
    phone.close(Opened { device, space });
}

/// A text that names no home is refused where it is read, and a home's own
/// code is read back as it was.
#[test]
fn a_home_is_read_from_its_code() {
    let phone = Phones::new();
    let code = phone.home.to_string();
    assert_eq!(code, phone.world.home_of(phone.agent).code().unwrap());
    let read: Home = format!(" {}\n", code.to_lowercase()).parse().unwrap();
    assert_eq!(read, phone.home);
    let refused = |text: &str| text.parse::<Home>().unwrap_err();
    let not = |error| matches!(error, Error::Personal(Why::NotAHome(_)));
    assert!(not(refused("a home")) && not(refused(&code[..code.len() - 2])));
    let later = code.replacen("VOSHOME1", "VOSHOME2", 1);
    assert_eq!(refused(&later), Error::Personal(Why::Update));
}

/// A claim from a device's first open to the space held, each step told to
/// whoever watches the status; then the space says what it is. Claimed again
/// there it is held, and another home's claim is refused.
#[test]
fn a_claim_goes_to_its_end() {
    let phone = Phones::new();
    let Opened { device, space } = phone.open();
    let watching = {
        let space = space.clone();
        let (seen, sees) = mpsc::channel();
        std::thread::spawn(move || {
            let mut status = space.status();
            while status.phase != Phase::Held || status.under_way.is_some() {
                status = space.changed(status.version).wait().unwrap();
                seen.send(status.clone()).unwrap();
            }
        });
        sees
    };
    let kit = phone.kit(&space);
    assert_eq!(kit.words().split(' ').count(), 24);
    assert_eq!(*kit.home(), phone.home);
    assert!(!kit.voids_earlier());
    assert!(!format!("{kit:?}").contains(kit.words().split(' ').next().unwrap()));
    assert_eq!(space.status().phase, Phase::Local);
    let twice = space.claim(&phone.home, "twice");
    let words = kit.words().to_owned();
    kit.written().wait().unwrap();
    assert!(matches!(twice.wait(), Ok(Claim::Held)));

    let seen: Vec<Status> = watching.iter().collect();
    let stages: Vec<Stage> = seen.iter().filter_map(|status| status.under_way).collect();
    for stage in [Stage::Reaching, Stage::Words, Stage::Proving] {
        assert!(stages.contains(&stage), "{stages:?}");
    }
    assert!(seen.iter().any(|status| status.network == Network::Started));
    assert!(seen.iter().any(|status| status.phase == Phase::Claiming));

    let status = space.status();
    assert_eq!((&status.phase, status.under_way), (&Phase::Held, None));
    assert_eq!(status.home.as_ref(), Some(&phone.home));
    assert!(status.synced.is_some());
    assert!(status.changes.is_empty());
    let [member] = &status.devices[..] else {
        panic!("{:?}", status.devices);
    };
    assert_eq!(member.label.as_deref(), Some("phone"));
    assert!(member.this && member.standing == Standing::Active);
    assert_eq!(member.admin, Admin::Delayed);
    assert_eq!(phone.keys.count(), (1, 1));

    assert!(space.check_words(&words).wait().unwrap());
    assert!(space.check_words(&words.to_uppercase()).wait().unwrap());
    assert!(!space.check_words("some other words").wait().unwrap());
    let asked = phone.asked(|| phone.held(&space));
    assert_eq!(asked, []);
    let other = another_home(&phone.world);
    let elsewhere = space.claim(&other, "phone").wait();
    assert_eq!(elsewhere.err(), Some(Error::Personal(Why::Holds)));
    assert_eq!(space.status().phase, Phase::Held);
    phone.close(Opened { device, space });

    let opened = phone.open();
    assert_eq!(opened.space.status().phase, Phase::Held);
    assert_eq!(phone.keys.count(), (1, 1));
    phone.close(opened);
}

fn another_home(world: &Arc<World>) -> Home {
    let other = world.home([0xe1; 32], 3, 1);
    world.home_of(other).code().unwrap().parse().unwrap()
}

/// A claim awaited on the app's own runtime, its thread free meanwhile.
#[test]
fn an_app_s_runtime_awaits_a_claim() {
    let phone = Phones::new();
    let Opened { device, space } = phone.open();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    runtime.block_on(async {
        let Claim::Write(kit) = space.claim(&phone.home, "phone").await.unwrap() else {
            panic!("words to write");
        };
        let version = space.status().version;
        let (written, changed) = tokio::join!(kit.written(), space.changed(version));
        written.unwrap();
        assert_ne!(changed.unwrap().version, version);
    });
    assert_eq!(space.status().phase, Phase::Held);
    phone.close(Opened { device, space });
}

/// Words dropped are the person's no, and so is a claim nobody waits for:
/// nothing is claimed, and the next claim gives others, which say so.
#[test]
fn a_kit_dropped_claims_nothing() {
    let phone = Phones::new();
    let opened = phone.open();
    let space = &opened.space;
    let claimed = Step::proven(vos_homes::msg::Claim::ID);
    let kit = phone.kit(space);
    let words = kit.words().to_owned();
    drop(kit);
    watch(space, |status| status.under_way.is_none());
    assert_eq!(space.status().phase, Phase::Local);

    // Dropped before the words, and once they are there.
    drop(space.claim(&phone.home, "phone"));
    let unread = space.claim(&phone.home, "phone");
    let kit = {
        let next = space.claim(&phone.home, "phone");
        watch(space, |status| status.under_way == Some(Stage::Words));
        drop(unread);
        match next.wait().unwrap() {
            Claim::Write(kit) => kit,
            held => panic!("{held:?}"),
        }
    };
    assert!(!phone.world.trace(TAG).contains(&claimed));
    assert!(kit.voids_earlier());
    assert_ne!(kit.words(), words);
    kit.written().wait().unwrap();
    assert!(phone.world.trace(TAG).contains(&claimed));
    assert_eq!(phone.keys.count(), (1, 1));
    phone.close(opened);
}

/// Words that nobody could have read are not said to be void: of a claim left
/// before it gave them, and of a kit dropped with them untaken.
#[test]
fn words_never_shown_are_not_void() {
    let phone = Phones::new();
    let opened = phone.open();
    let space = &opened.space;
    let left = space.claim(&phone.home, "phone");
    watch(space, |status| status.under_way == Some(Stage::Words));
    drop(left);
    watch(space, |status| status.under_way.is_none());
    drop(phone.kit(space));
    let kit = phone.kit(space);
    assert!(!kit.voids_earlier());
    let _ = kit.words();
    drop(kit);
    assert!(phone.kit(space).voids_earlier());
    phone.close(opened);
}

/// A claim nobody waits for asks the person nothing more.
#[test]
fn a_claim_left_asks_for_no_key() {
    let phone = Phones::new();
    let opened = phone.open();
    let (claim, release) = phone
        .keys
        .held(Op::Evaluate, || opened.space.claim(&phone.home, "phone"));
    drop(claim);
    drop(release);
    // Done in its turn, so after it.
    let _ = opened.space.sync().wait();
    assert_eq!(phone.keys.count(), (1, 0));
    phone.claim(&opened.space);
    phone.close(opened);
}

/// A claim the device's close cut short after its words were written stands:
/// claimed again at the next open it ends, with no words.
#[test]
fn a_claim_cut_short_is_ended_at_the_next_open() {
    let phone = Phones::new();
    let opened = phone.open();
    let written = phone.kit(&opened.space).written();
    watch(&opened.space, |status| status.phase == Phase::Claiming);
    phone.close(opened);
    assert_eq!(written.wait(), Err(Error::Closed));

    let opened = phone.open();
    let space = &opened.space;
    assert_eq!(space.status().phase, Phase::Claiming);
    assert_eq!(space.status().home.as_ref(), Some(&phone.home));
    assert_eq!(space.sync().wait(), personal(Why::NoSpace));
    let elsewhere = space.claim(&another_home(&phone.world), "phone").wait();
    assert_eq!(elsewhere.err(), Some(Error::Personal(Why::Holds)));
    phone.held(space);
    phone.close(opened);
}

/// Words written just before a close stand as well.
#[test]
fn words_written_before_a_close_stand() {
    let phone = Phones::new();
    let opened = phone.open();
    let kit = phone.kit(&opened.space);
    drop(kit.written());
    phone.close(opened);
    let opened = phone.open();
    assert_eq!(opened.space.status().phase, Phase::Claiming);
    phone.held(&opened.space);
    phone.close(opened);
}

/// A network lost once the words are written leaves the claim standing, in the
/// same opening too; one lost before says that the home was not reached, and
/// why where Tor did not start.
#[test]
fn a_claim_survives_the_network() {
    let phone = Phones::new();
    let opened = phone.open();
    let space = &opened.space;
    let claim = || space.claim(&phone.home, "phone").wait();
    phone.near.start(Start::Fails(BootstrapError::Clock));
    let unreached = claim().err();
    assert!(matches!(
        unreached,
        Some(Error::Personal(Why::Unreached(_)))
    ));
    let network = space.status().network;
    assert_eq!(network, Network::Failed(NetworkError::Clock));
    assert_eq!(space.status().phase, Phase::Local);

    phone.cut(space);
    phone.near.start(Start::Fails(BootstrapError::Clock));
    let sent = Step::call(vos_credentials::msg::ClaimOpen::ID);
    phone.world.kill(TAG, sent, 1, Death::Before);
    let again = claim().err();
    assert!(
        matches!(again, Some(Error::Personal(Why::Unfinished(_)))),
        "{again:?}"
    );
    phone.world.revive(TAG);
    phone.held(space);
    phone.close(opened);
}

/// A home that refuses a claim once its words are written voids them, for a
/// reason that is told, and the next claim's words say so, in another opening
/// too.
#[test]
fn a_home_that_refuses_voids_the_words() {
    let phone = Phones::new();
    let opened = phone.open();
    let space = &opened.space;
    let open_claim = Step::call(vos_credentials::msg::ClaimOpen::ID);
    phone
        .world
        .refuse(TAG, open_claim, PersonalError::NotAdmitted, 1);
    let refused = phone.kit(space).written().wait();
    let Err(Error::Personal(Why::KitVoid(why))) = refused else {
        panic!("{refused:?}");
    };
    assert!(why.contains("open claim"), "{why}");
    assert_eq!(space.status().phase, Phase::Local);
    phone.close(opened);
    let opened = phone.open();
    let kit = phone.kit(&opened.space);
    assert!(kit.voids_earlier());
    kit.written().wait().unwrap();
    phone.close(opened);
}

/// A claim that stands and that the home refuses says so, with the reason: its
/// words are good while it stands. Once another device took the agent it was
/// for, they are void.
#[test]
fn a_home_that_refuses_a_claim_that_stands() {
    let phone = Phones::new();
    let opened = phone.open();
    let space = &opened.space;
    phone.cut(space);
    let open_claim = Step::call(vos_credentials::msg::ClaimOpen::ID);
    phone
        .world
        .refuse(TAG, open_claim, PersonalError::NotAdmitted, 1);
    let refused = space.claim(&phone.home, "phone").wait();
    let Err(Error::Personal(Why::ClaimRefused(why))) = refused else {
        panic!("{refused:?}");
    };
    assert!(why.contains("open claim"), "{why}");
    assert_eq!(space.status().phase, Phase::Claiming);

    let directory = tempfile::tempdir().unwrap();
    let host = Reach::new(&phone.world, 2);
    let taker = vos_light::space::Personal::open(directory.path(), artifacts(), host).unwrap();
    let request = ClaimRequest {
        home: phone.world.home_of(phone.agent),
        kit: KitKind::Phrase,
        label: "taker".into(),
    };
    taker.claim(&Phone::new(2), request).unwrap();
    drop(taker);
    let void = space.claim(&phone.home, "phone").wait();
    assert!(
        matches!(void, Err(Error::Personal(Why::KitVoid(_)))),
        "{void:?}"
    );
    assert_eq!(space.status().phase, Phase::Local);
    let kit = phone.kit(space);
    assert!(kit.voids_earlier());
    kit.written().wait().unwrap();
    phone.close(opened);
}

/// A home that runs another program than the app's proves takes none of its
/// proofs: one of the two is to be updated, and the words written stand.
#[test]
fn a_home_of_another_version_keeps_the_claim() {
    let stock = World::new().stock.clone();
    let auth = stock.owner.clone();
    let world = World::with(Kernels { auth, ..stock });
    let phone = Phones::over(&world, policy());
    let opened = phone.open();
    let space = &opened.space;
    let refused = phone.kit(space).written().wait();
    assert_eq!(refused, personal(Why::Versions));
    assert_eq!(space.status().phase, Phase::Claiming);
    let refused = space.claim(&phone.home, "phone").wait();
    assert_eq!(refused.err(), Some(Error::Personal(Why::Versions)));
    assert_eq!(space.status().phase, Phase::Claiming);
    phone.close(opened);
}

/// The keystore's own no and its failures are told as it said them, and what
/// was made before is used at the next claim.
#[test]
fn a_keystore_says_no() {
    let phone = Phones::new();
    let opened = phone.open();
    let claim = || opened.space.claim(&phone.home, "phone").wait().err();
    let keys = |why| Some(Error::Personal(Why::Keys(why)));
    for (at, error) in [
        (Op::CreateSource, KeyError::Absent),
        (Op::CreateAdmin, KeyError::Locked),
        (Op::Evaluate, KeyError::Lost),
    ] {
        phone.keys.fails(at, error.clone());
        assert_eq!(claim(), keys(error));
    }
    assert_eq!(phone.keys.count(), (1, 0));
    phone.keys.fails(Op::Evaluate, KeyError::Declined);
    assert_eq!(claim(), Some(Error::Personal(Why::Declined)));
    phone.keys.before(Op::Evaluate, || {
        panic!("a keystore that panics, as the test asks")
    });
    assert_eq!(claim(), keys(KeyError::Failed("it panicked".into())));
    assert_eq!(phone.keys.count(), (1, 0));
    phone.claim(&opened.space);
    assert_eq!(phone.keys.count(), (1, 1));
    // A key that failed to be made is destroyed like any of no use.
    assert_eq!(phone.keys.destroyed().len(), 2);
    phone.close(opened);
}

/// The space reads its home by itself, as it opens and when a reading is due,
/// and when the app asks; the status says when, and a failure is told.
#[test]
fn a_space_is_read_by_itself_and_when_asked() {
    let phone = Phones::new();
    let opened = phone.claimed();
    let space = &opened.space;
    phone.near.waits(about(15));
    let read = |since: &Status| {
        let since = since.synced;
        watch(space, move |status| status.synced > since)
    };
    let claimed = space.status();
    phone.near.advance(MINUTE * 15);
    let by_itself = read(&claimed);
    phone.near.waits(about(15));
    phone.near.advance(MINUTE);
    let asked = phone.asked(|| space.sync().wait().unwrap());
    assert!(!asked.is_empty());
    let when_asked = read(&by_itself);

    let overview = Step::query(msg::Overview::ID);
    phone.world.kill(TAG, overview, 1, Death::Before);
    let unreached = space.sync().wait();
    assert!(matches!(unreached, Err(Error::Personal(Why::Unreached(_)))));
    assert_eq!(space.status().synced, when_asked.synced);
    phone.world.revive(TAG);
    phone.close(opened);

    let opened = phone.open();
    watch(&opened.space, |status| status.synced.is_some());
    phone.close(opened);
}

/// The only device of a space forgets it once the loss was seen and confirmed,
/// not before: the home is asked nothing, the keys are destroyed, and the same
/// home gives the device another space.
#[test]
fn a_space_is_forgotten_once_confirmed() {
    let phone = Phones::new();
    let opened = phone.claimed();
    let space = &opened.space;
    phone.near.waits(about(15));
    drop(space.forget().unwrap());
    assert_eq!(space.status().phase, Phase::Held);
    let forgetting = space.forget().unwrap();
    assert_eq!(*forgetting.loss(), Loss::OnlyDevice { lapsed: None });
    let asked = phone.asked(|| {
        let forgotten = forgetting.confirm().wait().unwrap();
        assert_eq!(forgotten.keys_left, None);
    });
    assert_eq!(asked, []);
    assert_eq!(phone.keys.count(), (0, 0));
    let status = space.status();
    assert_eq!((&status.phase, &status.home), (&Phase::Local, &None));
    assert!(status.devices.is_empty() && status.synced.is_none());
    phone.claim(space);
    phone.close(opened);
}

/// What a person agreed to lose is the space they saw: another claimed since
/// is not forgotten for it, though it would lose the same.
#[test]
fn another_space_is_not_forgotten() {
    let phone = Phones::new();
    let opened = phone.claimed();
    let space = &opened.space;
    let (first, second) = (space.forget().unwrap(), space.forget().unwrap());
    second.confirm().wait().unwrap();
    phone.claim(space);
    assert_eq!(space.forget().unwrap().loss(), first.loss());
    let refused = first.confirm().wait();
    assert_eq!(refused.err(), Some(Error::Personal(Why::Changed)));
    assert_eq!(space.status().phase, Phase::Held);
    assert_eq!(phone.keys.count(), (1, 1));
    phone.close(opened);
}

/// A claim the home has not confirmed is forgotten as such; one that ended
/// since the loss was seen is not forgotten for it.
#[test]
fn a_claim_is_forgotten() {
    let phone = Phones::new();
    let opened = phone.open();
    let space = &opened.space;
    let cut = || {
        phone.cut(space);
        let forgetting = space.forget().unwrap();
        assert_eq!(*forgetting.loss(), Loss::Unconfirmed);
        forgetting
    };
    cut().confirm().wait().unwrap();
    assert_eq!(
        (space.status().phase, phone.keys.count()),
        (Phase::Local, (0, 0))
    );

    let forgetting = cut();
    phone.held(space);
    assert_eq!(forgetting.confirm().wait(), personal(Why::Changed));
    assert_eq!(
        (space.status().phase, phone.keys.count()),
        (Phase::Held, (1, 1))
    );
    phone.close(opened);
}

/// A space whose lease at the home ran out is forgotten with that told.
#[test]
fn a_space_whose_lease_ran_out_is_forgotten() {
    let phone = Phones::at(policy());
    let opened = phone.claimed();
    let space = &opened.space;
    phone.near.waits(about(10));
    phone
        .near
        .advance(Duration::from_millis(policy().lease_ms) + MINUTE);
    let forgetting = space.forget().unwrap();
    let loss = forgetting.loss();
    assert!(
        matches!(loss, Loss::OnlyDevice { lapsed: Some(_) }),
        "{loss:?}"
    );
    forgetting.confirm().wait().unwrap();
    assert_eq!(space.status().phase, Phase::Local);
    phone.close(opened);
}

/// A device its space's words took out of it reads so, and forgets it with
/// nothing lost.
#[test]
fn a_space_restored_elsewhere_is_forgotten() {
    let phone = Phones::new();
    let Opened { device, space } = phone.open();
    let words = phone.claim(&space);
    phone.close(Opened { device, space });

    let directory = tempfile::tempdir().unwrap();
    let host = Reach::new(&phone.world, 2);
    let elsewhere = vos_light::space::Personal::open(directory.path(), artifacts(), host).unwrap();
    let person = Phone::new(2);
    person.will_enter(words);
    let home = || phone.world.home_of(phone.agent);
    let kit = KitKind::Phrase;
    elsewhere.remove_by_kit(&person, home(), kit, 0).unwrap();
    let delay = Duration::from_millis(policy().kit_delay_ms + 500);
    std::thread::sleep(delay);
    let request = ClaimRequest {
        home: home(),
        kit,
        label: "fresh".into(),
    };
    elsewhere.restore(&person, request, kit).unwrap();
    std::thread::sleep(delay);
    elsewhere.restored(&person).unwrap();
    drop(elsewhere);

    let Opened { device, space } = phone.open();
    watch(&space, |status| status.phase == Phase::Removed);
    let forgetting = space.forget().unwrap();
    assert_eq!(*forgetting.loss(), Loss::Nothing);
    forgetting.confirm().wait().unwrap();
    assert_eq!(
        (space.status().phase, phone.keys.count()),
        (Phase::Local, (0, 0))
    );
    phone.close(Opened { device, space });
}

/// A forgetting confirmed waits for nothing under way: a claim whose words are
/// on the screen, and one that waits for the keystore, end for it.
#[test]
fn a_forgetting_ends_what_is_under_way() {
    let phone = Phones::new();
    let opened = phone.open();
    let space = &opened.space;
    let kit = phone.kit(space);
    let queued = space.sync();
    space.forget().unwrap().confirm().wait().unwrap();
    assert_eq!(queued.wait(), personal(Why::Stopped));
    assert_eq!(kit.written().wait(), personal(Why::Stopped));
    assert_eq!(
        (space.status().phase, phone.keys.count()),
        (Phase::Local, (0, 0))
    );

    // While a request waits, the words shown before it void still; and while
    // the proof is made.
    let stalled = Delays {
        connect: Duration::from_secs(86_400),
        ..Delays::default()
    };
    phone.world.delay(stalled);
    let claim = space.claim(&phone.home, "phone");
    watch(space, |status| status.under_way == Some(Stage::Reaching));
    space.forget().unwrap().confirm().wait().unwrap();
    assert_eq!(claim.wait().err(), Some(Error::Personal(Why::Stopped)));
    phone.world.delay(Delays::default());
    let kit = phone.kit(space);
    assert!(kit.voids_earlier());
    let written = kit.written();
    watch(space, |status| status.under_way == Some(Stage::Proving));
    space.forget().unwrap().confirm().wait().unwrap();
    assert_eq!(written.wait(), personal(Why::Stopped));
    assert_eq!(space.status().phase, Phase::Local);

    for at in [Op::Evaluate, Op::CreateSource, Op::CreateAdmin] {
        let (claim, release) = phone.keys.held(at, || space.claim(&phone.home, "phone"));
        space.forget().unwrap().confirm().wait().unwrap();
        assert_eq!(claim.wait().err(), Some(Error::Personal(Why::Stopped)));
        assert_eq!(phone.keys.count(), (0, 0));
        // A key made after that is destroyed as well.
        drop(release);
        until("the keystore", || threads("vos-keys") == 0);
        assert_eq!(phone.keys.count(), (0, 0), "{at:?}");
    }
    phone.claim(space);
    phone.close(opened);
}

/// A space whose forgetting was confirmed, and then did not take place, is
/// said to have stopped, not to be gone.
#[test]
fn a_forgetting_that_changes_nothing_stops_what_is_under_way() {
    let phone = Phones::new();
    let opened = phone.open();
    let space = &opened.space;
    let forgetting = space.forget().unwrap();
    phone.cut(space);
    let (claim, release) = phone
        .keys
        .held(Op::Evaluate, || space.claim(&phone.home, "phone"));
    let refused = forgetting.confirm().wait();
    assert_eq!(refused.err(), Some(Error::Personal(Why::Changed)));
    assert_eq!(claim.wait().err(), Some(Error::Personal(Why::Stopped)));
    drop(release);
    assert_eq!(space.status().phase, Phase::Claiming);
    phone.held(space);
    phone.close(opened);
}

/// The name of a key is on the disk before the keystore is asked for it, so
/// what an app killed then left is destroyed as the space opens, and after a
/// failure the next time. Keys in use stay.
#[test]
fn keys_of_no_use_are_destroyed() {
    let phone = Phones::new();
    let file = phone.personal().join("keys");
    // The file as a kill during the creation of each key leaves it.
    let killed = || {
        let file = file.clone();
        move || {
            std::fs::copy(&file, file.with_extension("killed")).unwrap();
        }
    };
    let opened = phone.open();
    phone.keys.before(Op::CreateAdmin, killed());
    phone.claim(&opened.space);
    opened.space.forget().unwrap().confirm().wait().unwrap();
    let gone = phone.keys.destroyed();
    assert_eq!((gone.len(), phone.keys.count()), (2, (0, 0)));
    phone.close(opened);

    for name in &gone {
        phone
            .keys
            .keys
            .lock()
            .unwrap()
            .insert(name.clone(), [9; 32]);
    }
    std::fs::rename(file.with_extension("killed"), &file).unwrap();
    phone.keys.fails(Op::Destroy, KeyError::Locked);
    let opened = phone.open();
    until("one destroyed", || phone.keys.destroyed().len() == 3);
    assert_ne!(phone.keys.count(), (0, 0));
    phone.claim(&opened.space);
    assert_eq!(phone.keys.count(), (1, 1));
    phone.close(opened);
    let opened = phone.open();
    opened.space.sync().wait().unwrap();
    assert_eq!(phone.keys.count(), (1, 1));
    phone.close(opened);
}

/// The space does without its file of names, damaged, missing or an older one
/// put back alone: no key in use is destroyed, and a forgetting says that one
/// may be left.
#[test]
fn a_space_does_without_its_file_of_names() {
    let phone = Phones::new();
    let file = phone.personal().join("keys");
    let aside = phone.personal().join("keys.damaged");
    let older = phone.directory.path().join("older");
    let damages: [(&str, &dyn Fn()); 3] = [
        ("damaged", &|| {
            // In the public half of the admin key, which is last.
            let mut bytes = std::fs::read(&file).unwrap();
            *bytes.last_mut().unwrap() ^= 1;
            std::fs::write(&file, bytes).unwrap();
        }),
        ("missing", &|| std::fs::remove_file(&file).unwrap()),
        ("older", &|| {
            std::fs::copy(&older, &file).unwrap();
        }),
    ];
    for (what, damage) in damages {
        let opened = phone.open();
        until("a sweep", || phone.keys.count().0 == 0);
        let orphans = phone.keys.count().1;
        // As it was before the admin key's public half was written in it.
        let copied = (file.clone(), older.clone());
        phone.keys.before(Op::CreateAdmin, move || {
            std::fs::copy(copied.0, copied.1).unwrap();
        });
        phone.claim(&opened.space);
        phone.close(opened);
        damage();
        for _ in 0..2 {
            let opened = phone.open();
            // Done in its turn, so after the sweep.
            opened.space.sync().wait().unwrap();
            assert_eq!(opened.space.status().phase, Phase::Held);
            assert_eq!(phone.keys.count(), (1, orphans + 1), "{what}");
            phone.close(opened);
        }
        assert_eq!(aside.exists(), what == "damaged");
        let _ = std::fs::remove_file(&aside);
        let opened = phone.open();
        let forgotten = opened.space.forget().unwrap().confirm().wait().unwrap();
        let Some(KeyError::Failed(why)) = forgotten.keys_left else {
            panic!("{what}: {forgotten:?}");
        };
        assert!(why.contains("no name"), "{why}");
        assert_eq!(phone.keys.count().0, 0, "{what}");
        phone.close(opened);
    }
}

/// A forgetting that leaves keys behind says so and why, and they are
/// destroyed at the next opening.
#[test]
fn a_forgetting_tells_of_keys_left() {
    let phone = Phones::new();
    let opened = phone.claimed();
    phone.keys.fails(Op::Destroy, KeyError::Absent);
    let forgotten = opened.space.forget().unwrap().confirm().wait().unwrap();
    assert_eq!(forgotten.keys_left, Some(KeyError::Absent));
    assert_eq!(opened.space.status().phase, Phase::Local);
    let (sources, admins) = phone.keys.count();
    assert_eq!(sources + admins, 1);
    phone.close(opened);
    let opened = phone.open();
    until("a sweep", || phone.keys.count() == (0, 0));
    phone.close(opened);
}

/// A close does not wait for a keystore that destroys a key. That one ends
/// late and takes no key made since.
#[test]
fn a_close_does_not_wait_for_a_key_to_be_destroyed() {
    let phone = Phones::new();
    let opened = phone.claimed();
    let (forgotten, release) = phone
        .keys
        .held(Op::Destroy, || opened.space.forget().unwrap().confirm());
    let began = Instant::now();
    opened.device.close().wait().unwrap();
    assert!(began.elapsed() < BOUND);
    drop(forgotten);
    let opened = phone.claimed();
    drop(release);
    until("the keystore", || threads("vos-keys") == 0);
    opened.space.sync().wait().unwrap();
    assert_eq!(phone.keys.count(), (1, 1));
    phone.close(opened);
}

/// Two devices' directories over one keystore: neither touches the other's
/// keys.
#[test]
fn two_directories_share_a_keystore() {
    let phone = Phones::new();
    let first = phone.claimed();
    let directory = tempfile::tempdir().unwrap();
    let device = vos_embed::Device::open(directory.path(), &elf("vos-agent"))
        .wait()
        .unwrap();
    let near = Near::new(&phone.world, 2);
    let second = device.personal_around(parts(), phone.keystore(), near);
    let second = second.wait().unwrap();
    phone.claim(&second);
    assert_eq!(phone.keys.count(), (2, 2));
    second.forget().unwrap().confirm().wait().unwrap();
    assert_eq!(phone.keys.count(), (1, 1));
    device.close().wait().unwrap();
    first.space.sync().wait().unwrap();
    phone.close(first);
    let first = phone.open();
    first.space.forget().unwrap().confirm().wait().unwrap();
    assert_eq!(phone.keys.count(), (0, 0));
    phone.close(first);
}

/// A space that does not read is told, and left: with all but its file of names
/// deleted, the device starts again and its keys are destroyed.
#[test]
fn a_space_that_does_not_read_is_left_behind() {
    let phone = Phones::new();
    phone.close(phone.claimed());
    // A store of a later generation that nothing wrote.
    std::fs::create_dir(phone.personal().join("light.9")).unwrap();
    let device = phone.device();
    let refused = phone.opening(&device, parts()).wait().err();
    assert!(
        matches!(refused, Some(Error::Personal(Why::Repair(_)))),
        "{refused:?}"
    );
    assert_eq!(phone.keys.count(), (1, 1));
    for entry in std::fs::read_dir(phone.personal()).unwrap() {
        let entry = entry.unwrap();
        if entry.file_name() == "keys" {
            continue;
        }
        match entry.file_type().unwrap().is_dir() {
            true => std::fs::remove_dir_all(entry.path()).unwrap(),
            false => std::fs::remove_file(entry.path()).unwrap(),
        }
    }
    let space = phone.opening(&device, parts()).wait().unwrap();
    until("a sweep", || phone.keys.count() == (0, 0));
    phone.claim(&space);
    phone.close(Opened { device, space });
}

/// The example's keystore, in a file: a claim, and the space read again with
/// the keys another process finds there.
#[test]
fn the_example_s_keystore_claims() {
    let phone = Phones::new();
    let file = phone.directory.path().join("keys-for-trying-out");
    let open = || {
        let device = phone.device();
        let keys = file_keys::FileKeys::new(&file);
        let space = device.personal_around(parts(), keys, Arc::clone(&phone.near) as _);
        let space = space.wait().unwrap();
        Opened { device, space }
    };
    let keys = |file: &Path| std::fs::read_dir(file).unwrap().count();
    let opened = open();
    phone.cut(&opened.space);
    phone.close(opened);
    assert_eq!(keys(&file), 2);
    let opened = open();
    phone.held(&opened.space);
    opened.space.forget().unwrap().confirm().wait().unwrap();
    assert_eq!(keys(&file), 0);
    phone.close(opened);
}

/// A device closed while the words are on the screen closes at once: nothing
/// was claimed, and the words are void.
#[test]
fn a_close_waits_for_no_person() {
    let phone = Phones::new();
    let opened = phone.open();
    let kit = phone.kit(&opened.space);
    phone.close(opened);
    assert_eq!(kit.written().wait(), Err(Error::Closed));
    let opened = phone.open();
    assert_eq!(opened.space.status().phase, Phase::Local);
    let kit = phone.kit(&opened.space);
    assert!(kit.voids_earlier());
    kit.written().wait().unwrap();
    phone.close(opened);
}

/// A close does not wait for a keystore that waits for the person, and a
/// keystore's method may itself close the device.
#[test]
fn a_close_waits_for_no_keystore() {
    let phone = Phones::new();
    let opened = phone.open();
    let (claim, release) = phone
        .keys
        .held(Op::Evaluate, || opened.space.claim(&phone.home, "phone"));
    let began = Instant::now();
    opened.device.close().wait().unwrap();
    assert!(began.elapsed() < BOUND);
    assert_eq!(claim.wait().err(), Some(Error::Closed));
    // The app's own method is all that is left.
    assert_eq!((threads("vos-keys"), threads("vos-personal")), (1, 0));
    drop(release);
    none_left();

    let Opened { device, space } = phone.open();
    let (closing, closed) = mpsc::channel();
    phone.keys.before(Op::Evaluate, move || {
        closing.send(device.close().wait()).unwrap();
    });
    let claim = space.claim(&phone.home, "phone").wait();
    assert_eq!(claim.err(), Some(Error::Closed));
    assert_eq!(closed.recv().unwrap(), Ok(()));
    none_left();
}

/// A device dropped by what wakes on a thread its close waits for, the space's
/// own or the one that reads the home by itself, closes and waits for nobody.
#[test]
fn a_device_is_dropped_on_the_space_s_threads() {
    use std::task::{Context, Wake, Waker};
    struct Dropping(Mutex<Option<vos_embed::Device>>);
    impl Wake for Dropping {
        fn wake(self: Arc<Self>) {
            let device = self.0.lock().unwrap().take();
            drop(device);
        }
    }
    let phone = Phones::new();
    /// `pending` polled once, `device` dropped by what wakes it.
    fn dropped_by<T>(mut pending: Pending<T>, device: vos_embed::Device, then: impl FnOnce()) {
        let dropping = Arc::new(Dropping(Mutex::new(Some(device))));
        let waker = Waker::from(Arc::clone(&dropping));
        let mut context = Context::from_waker(&waker);
        let polled = std::pin::Pin::new(&mut pending).poll(&mut context);
        assert!(polled.is_pending());
        then();
        let dropped = || dropping.0.try_lock().is_ok_and(|device| device.is_none());
        until("the waker", dropped);
    }
    let Opened { device, space } = phone.open();
    let claim = space.claim(&phone.home, "phone");
    dropped_by(claim, device, || {});
    assert_eq!(space.sync().wait(), Err(Error::Closed));
    until("its thread", || threads("vos-embed") == 0);
    none_left();

    let Opened { device, space } = phone.claimed();
    phone.near.waits(about(15));
    // Started and read by the thread that reads the home by itself.
    let changed = space.changed(space.status().version);
    dropped_by(changed, device, || phone.near.advance(MINUTE * 15));
    assert_eq!(space.sync().wait(), Err(Error::Closed));
    until("its thread", || threads("vos-embed") == 0);
    none_left();
}

/// A device closed while the network starts, while a request waits, while a
/// proof is made and while the space is read, by itself or as asked, closes
/// promptly, and what was asked ends with it.
#[test]
fn a_close_ends_what_is_under_way() {
    let stalled = Delays {
        connect: Duration::from_secs(86_400),
        ..Delays::default()
    };
    let phone = Phones::new();
    let network = |opened: &Opened, network| {
        watch(&opened.space, |status| status.network == network);
    };

    phone.near.start(Start::Stalls);
    let opened = phone.open();
    let claim = opened.space.claim(&phone.home, "phone");
    network(&opened, Network::Starting);
    phone.close(opened);
    assert_eq!(claim.wait().err(), Some(Error::Closed));

    phone.world.delay(stalled);
    let opened = phone.open();
    let claim = opened.space.claim(&phone.home, "phone");
    network(&opened, Network::Started);
    phone.close(opened);
    assert_eq!(claim.wait().err(), Some(Error::Closed));
    phone.world.delay(Delays::default());

    let opened = phone.open();
    let written = phone.kit(&opened.space).written();
    watch(&opened.space, |status| {
        status.under_way == Some(Stage::Proving)
    });
    phone.close(opened);
    assert_eq!(written.wait(), Err(Error::Closed));
    let opened = phone.open();
    phone.held(&opened.space);
    phone.close(opened);

    phone.world.delay(stalled);
    for asked in [false, true] {
        let opened = phone.open();
        let sync = asked.then(|| opened.space.sync());
        network(&opened, Network::Started);
        phone.close(opened);
        if let Some(sync) = sync {
            assert_eq!(sync.wait(), Err(Error::Closed));
        }
    }
    phone.world.delay(Delays::default());
    let opened = phone.open();
    opened.space.sync().wait().unwrap();
    phone.close(opened);
}

/// An agent of the device's own runs beside its space, whatever the space
/// waits for.
#[test]
fn the_device_s_agents_run_beside_its_space() {
    let phone = Phones::new();
    let opened = phone.open();
    let kit = phone.kit(&opened.space);
    let agent = opened.device.create().wait().unwrap();
    let agents = opened.device.agents().wait().unwrap();
    let ids: HashSet<_> = agents.iter().map(|agent| agent.id().0).collect();
    assert_eq!(ids, HashSet::from([agent.id().0]));
    drop(kit);
    phone.close(opened);
}
