//! The credential chip in the default agent, on a VOS host and on the
//! JAM-only host: its tree against a reference built from scratch, its
//! slots, its paths, its ring, its feed and its refusals; and the
//! Poseidon2 call it makes, as a chip's precompile.

use std::collections::{BTreeMap, BTreeSet};

use vos_agent_abi::abi::Failure;
use vos_agent_abi::abi::cap::Target;
use vos_agent_abi::credentials::{DEPTH, Digest, EMPTY};
use vos_agent_abi::ids::{InstanceId, Principal};
use vos_agent_abi::result::{Outcome, Step, WorkResult};
use vos_agent_abi::{Decode, Encode};
use vos_credentials::wire::{
    Change, CredentialError, FEED_BYTES, Feed, MAX_ONIONS, Onion, Path, Siblings,
};
use vos_pvm_poseidon2::{M31, P};
use vos_testkit::programs::{method, program};
use vos_wire::batch::{Admin, Input};
use vos_wire::credentials::RootEntry;
use vos_wire::ingress::Grant;

use crate::common::{ALICE, BOB, COUNTER, GAS, Node, Sessions, counter_only, ran};

const CREDENTIALS: InstanceId = InstanceId(9);
const REGISTRAR: u8 = 1;
const HANDLE: Digest = [0x42; 32];

/// The words of a digest, as the reference holds them.
type Words = [M31; 8];

fn compress(left: &Words, right: &Words) -> Words {
    vos_pvm_poseidon2::compress(left, right)
}

fn words(digest: &Digest) -> Words {
    core::array::from_fn(|i| {
        M31::new(u32::from_le_bytes(
            digest[4 * i..4 * i + 4].try_into().unwrap(),
        ))
    })
}

fn digest(words: &Words) -> Digest {
    let mut digest = [0u8; 32];
    for (bytes, word) in digest.chunks_exact_mut(4).zip(words) {
        bytes.copy_from_slice(&word.value().to_le_bytes());
    }
    digest
}

/// The tree's reference, from `proving.md` §8 alone: each enrolled
/// member's slot, the lowest freed slot reused first, and every node
/// computed from scratch.
#[derive(Default)]
struct Reference {
    slots: BTreeMap<Digest, u32>,
    free: BTreeSet<u32>,
    next: u32,
}

impl Reference {
    fn tag_leaf() -> Words {
        let hash = vos_pvm::precompile::blake2b_256(b"vos/p2/leaf");
        let t = u32::from_le_bytes(hash[..4].try_into().unwrap()) & P;
        let mut block = [M31::ZERO; 8];
        block[0] = M31::new(if t == P { 0 } else { t });
        block
    }

    fn empty() -> [Words; DEPTH + 1] {
        let mut empty = [[M31::ZERO; 8]; DEPTH + 1];
        for level in 1..=DEPTH {
            empty[level] = compress(&empty[level - 1], &empty[level - 1]);
        }
        empty
    }

    fn enroll(&mut self, member: Digest) -> u32 {
        let slot = self.free.pop_first().unwrap_or_else(|| {
            self.next += 1;
            self.next - 1
        });
        assert!(self.slots.insert(member, slot).is_none());
        slot
    }

    /// An enrollment of many's: the lowest slot never used.
    fn enroll_fresh(&mut self, member: Digest) -> u32 {
        self.next += 1;
        assert!(self.slots.insert(member, self.next - 1).is_none());
        self.next - 1
    }

    fn revoke(&mut self, member: &Digest) {
        let slot = self.slots.remove(member).unwrap();
        self.free.insert(slot);
    }

    /// Every non-empty node, level by level, from the leaves up.
    fn levels(&self) -> Vec<BTreeMap<u32, Words>> {
        let empty = Self::empty();
        let mut level: BTreeMap<u32, Words> = self
            .slots
            .iter()
            .map(|(member, &slot)| (slot, compress(&Self::tag_leaf(), &words(member))))
            .collect();
        let mut levels = vec![level.clone()];
        for below in &empty[..DEPTH] {
            let parents: BTreeSet<u32> = level.keys().map(|index| index >> 1).collect();
            level = parents
                .into_iter()
                .map(|parent| {
                    let child = |index: u32| level.get(&index).copied().unwrap_or(*below);
                    (parent, compress(&child(2 * parent), &child(2 * parent + 1)))
                })
                .collect();
            levels.push(level.clone());
        }
        levels
    }

    /// The root of a tree holding `leaves`, by slot, from scratch.
    fn root_of_leaves(leaves: &BTreeMap<u32, Digest>) -> Digest {
        let empty = Self::empty();
        let mut level: BTreeMap<u32, Words> = leaves
            .iter()
            .map(|(&slot, leaf)| (slot, words(leaf)))
            .filter(|(_, leaf)| *leaf != empty[0])
            .collect();
        for below in &empty[..DEPTH] {
            let parents: BTreeSet<u32> = level.keys().map(|index| index >> 1).collect();
            level = parents
                .into_iter()
                .map(|parent| {
                    let child = |index: u32| level.get(&index).copied().unwrap_or(*below);
                    (parent, compress(&child(2 * parent), &child(2 * parent + 1)))
                })
                .collect();
        }
        digest(level.get(&0).unwrap_or(&empty[DEPTH]))
    }

    fn root(&self) -> Digest {
        digest(
            self.levels()[DEPTH]
                .get(&0)
                .unwrap_or(&Self::empty()[DEPTH]),
        )
    }

    /// `member`'s path, from scratch.
    fn path(&self, member: &Digest) -> Option<Path> {
        let slot = *self.slots.get(member)?;
        let (levels, empty) = (self.levels(), Self::empty());
        let siblings = core::array::from_fn(|l| {
            digest(levels[l].get(&((slot >> l) ^ 1)).unwrap_or(&empty[l]))
        });
        Some(Path {
            root: self.root(),
            slot,
            siblings: vos_credentials::wire::Siblings(siblings),
        })
    }

    /// Whether `path` places `member`'s leaf under its root, walked here.
    fn verifies(path: &Path, member: &Digest) -> bool {
        let mut node = compress(&Self::tag_leaf(), &words(member));
        for (l, sibling) in path.siblings.0.iter().enumerate() {
            node = if path.slot >> l & 1 == 0 {
                compress(&node, &words(sibling))
            } else {
                compress(&words(sibling), &node)
            };
        }
        digest(&node) == path.root
    }
}

/// A node with the credential chip installed, `ALICE` its registrar, and
/// its handle set at time 1.
struct Chip {
    node: Node,
    program: Vec<u8>,
    sessions: Sessions,
}

impl Chip {
    fn on(mut node: Node, target: Target) -> Self {
        let derived = vos_testkit::programs::program_derived("vos-credentials");
        node.add(&derived.chip);
        let mut chip = Self {
            node,
            program: program("vos-credentials"),
            sessions: Sessions::new(),
        };
        let install = Input::Admin(Admin::Install {
            instance: CREDENTIALS,
            derivation: derived.derivation(),
            roles: vec![(b"registrar".to_vec(), REGISTRAR)],
            target,
            space: vos_agent_abi::SpaceId::NONE,
            clock: vos_agent_abi::WindowClock::DEFAULT,
        });
        let grant = Input::Admin(Admin::SetRole(Grant {
            principal: ALICE,
            role: Some(REGISTRAR),
        }));
        let installed = chip.node.batch(0, vec![install, grant]);
        assert!(
            installed
                .steps
                .iter()
                .all(|step| matches!(step, Step::Ran(_)))
        );
        chip
    }

    fn input<A: Encode>(&mut self, caller: Principal, name: &str, arguments: A) -> Input {
        let method = method(&self.program, name);
        self.sessions
            .request(caller, CREDENTIALS, method, arguments)
    }

    fn query<A: Encode, R: Decode>(&self, name: &str, arguments: A) -> R {
        match self.node.query(
            BOB,
            CREDENTIALS,
            method(&self.program, name),
            arguments.encode(),
        ) {
            Outcome::Done(bytes) => R::decode_exact(&bytes).expect("decodes"),
            other => panic!("{name}: {other:?}"),
        }
    }
}

/// A member digest from `seed`: eight words below p.
fn member(seed: u64) -> Digest {
    let mut digest = [0u8; 32];
    for (i, bytes) in digest.chunks_exact_mut(4).enumerate() {
        let word = (seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) >> (i * 3)) as u32 % P;
        bytes.copy_from_slice(&word.to_le_bytes());
    }
    digest
}

/// A small deterministic generator.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
}

/// What a step replies, by its method.
#[derive(Debug, PartialEq)]
enum Reply {
    Slot(u32),
    Slots(Vec<u32>),
    Unit,
}

impl Reply {
    fn decode(&self, bytes: &[u8]) -> Self {
        match self {
            Reply::Slot(_) => Reply::Slot(decode(bytes)),
            Reply::Slots(_) => Reply::Slots(decode(bytes)),
            Reply::Unit => {
                decode::<()>(bytes);
                Reply::Unit
            }
        }
    }
}

fn decode<T: Decode>(bytes: &[u8]) -> T {
    T::decode_exact(bytes).expect("decodes")
}

/// Random enrollments, many-member enrollments and revocations, batch by
/// batch, on a VOS host and on the JAM-only host: both refine every batch
/// to the same work result and accumulate it to the same storage; each
/// enrollment's slot is the reference's, the lowest freed first; the root
/// is the reference's, rebuilt from scratch, and the ring holds it from
/// the batch's time; every member's path is the reference's, and verified
/// by the reference's walk and by `Path::proves`.
#[test]
fn the_tree_equals_a_reference_built_from_scratch_on_vos_and_jam() {
    let mut vos = Chip::on(Node::new(), Target::Vos);
    let mut jam = Chip::on(Node::jam(true), Target::Vos);
    let mut reference = Reference::default();
    let mut rng = Rng(0x5eed_c0de);
    let mut seed = 0;
    for time in 1..=12u64 {
        let mut inputs = Vec::new();
        let mut expected = Vec::new();
        if time == 1 {
            inputs.push(vos.input(ALICE, "found", HANDLE));
            expected.push(Reply::Unit);
        }
        for _ in 0..1 + rng.next() % 4 {
            let enrolled: Vec<Digest> = reference.slots.keys().copied().collect();
            let (name, arguments, reply) = match rng.next() % 5 {
                0 | 1 if !enrolled.is_empty() => {
                    let gone = enrolled[(rng.next() % enrolled.len() as u64) as usize];
                    reference.revoke(&gone);
                    ("revoke", gone.encode(), Reply::Unit)
                }
                2 => {
                    let members: Vec<Digest> = (0..1 + rng.next() % 5)
                        .map(|_| {
                            seed += 1;
                            member(seed)
                        })
                        .collect();
                    let slots = members.iter().map(|m| reference.enroll_fresh(*m)).collect();
                    ("enroll_many", members.encode(), Reply::Slots(slots))
                }
                _ => {
                    seed += 1;
                    let fresh = member(seed);
                    (
                        "enroll",
                        fresh.encode(),
                        Reply::Slot(reference.enroll(fresh)),
                    )
                }
            };
            let method = method(&vos.program, name);
            inputs.push(
                vos.sessions
                    .request_bytes(ALICE, CREDENTIALS, method, arguments),
            );
            expected.push(reply);
        }
        let work = vos.node.work(time, inputs);
        let (on_vos, on_jam) = (vos.node.refine(&work), jam.node.refine(&work));
        assert_eq!(on_vos, on_jam, "batch {time}");
        let result = WorkResult::decode(&on_vos).unwrap().0;
        assert_eq!(result.steps.len(), expected.len());
        for (step, expected) in result.steps.iter().zip(&expected) {
            let reply = match &ran(step).outcome {
                Outcome::Done(bytes) => expected.decode(bytes),
                other => panic!("batch {time}: {other:?}"),
            };
            assert_eq!(reply, *expected, "batch {time}: the slots");
        }
        for chip in [&mut vos, &mut jam] {
            chip.node.accumulate(&on_vos);
            chip.node.version += 1;
        }
        assert_eq!(vos.node.state, jam.node.state, "storage after batch {time}");
        for chip in [&vos, &jam] {
            let root: RootEntry = chip.query("root", ());
            let expected = RootEntry {
                root: reference.root(),
                since: time,
            };
            assert_eq!(root, expected, "batch {time}");
            assert_eq!(
                chip.query::<_, u64>("count", ()),
                reference.slots.len() as u64
            );
        }
        for member in reference.slots.keys() {
            let path = vos
                .query::<_, Option<Path>>("path", *member)
                .expect("enrolled");
            let on_jam: Option<Path> = jam.query("path", *member);
            assert_eq!(on_jam.as_ref(), Some(&path));
            assert_eq!(Some(&path), reference.path(member).as_ref());
            assert!(Reference::verifies(&path, member));
            assert!(path.proves(member));
            assert!(!path.proves(&self::member(u64::MAX)), "another member's");
        }
    }
    assert!(reference.slots.len() > 8 && reference.next as usize > reference.slots.len());
}

impl Chip {
    /// The whole feed, page by page from `from`, and its length.
    fn feed_from(&self, mut from: u64) -> (Vec<Change>, u64) {
        let mut changes = Vec::new();
        loop {
            let page: Feed = self.query("feed", from);
            assert_eq!(page.from, from);
            let bytes: usize = page.changes.iter().map(Change::encoded_len).sum();
            assert!(page.changes.len() == 1 || bytes <= FEED_BYTES);
            from += page.changes.len() as u64;
            changes.extend(page.changes);
            if from >= page.length {
                assert_eq!(from, page.length);
                return (changes, page.length);
            }
            assert!(
                from < page.length,
                "a page short of the feed holds a change"
            );
        }
    }
}

/// The feed replayed onto an empty tree: each change's root the
/// reference's, rebuilt from scratch from the leaves set so far; the last
/// the chip's root.
fn replay(changes: &[Change]) -> BTreeMap<u32, Digest> {
    let mut leaves = BTreeMap::new();
    let mut since = 0;
    for change in changes {
        assert!(!change.leaves.is_empty());
        assert!(change.leaves.windows(2).all(|pair| pair[0].0 < pair[1].0));
        for (slot, leaf) in &change.leaves {
            leaves.insert(*slot, *leaf);
        }
        assert_eq!(change.root.root, Reference::root_of_leaves(&leaves));
        assert!(change.root.since >= since);
        since = change.root.since;
    }
    leaves
}

/// The feed, at every batch of random enrollments, many-member enrollments
/// and revocations: read page by page from the start, it replays to the
/// chip's root and to each change's own, and a revocation sets the empty
/// leaf; a feed read from a later place gives the same changes; its length
/// counts the tree's writes. The page bound: as many changes as
/// `FEED_BYTES` holds, the feed past its length empty.
#[test]
fn the_feed_replays_to_the_tree() {
    let members: Vec<Digest> = (1..=4).map(member).collect();
    let mut chip = founded(&members);
    let (changes, length) = chip.feed_from(0);
    assert_eq!(length, 4);
    let leaves = replay(&changes);
    assert_eq!(leaves.len(), 4);
    assert!(changes.iter().all(|change| change.root.since == 1));
    let revoke = chip.input(ALICE, "revoke", members[2]);
    let many = chip.input(
        ALICE,
        "enroll_many",
        (10..266).map(member).collect::<Vec<_>>(),
    );
    let steps = chip.node.batch(2, vec![revoke, many]).steps;
    assert_eq!(answer::<()>(&steps[0]), Ok(()));
    let (changes, length) = chip.feed_from(0);
    assert_eq!(length, 6);
    assert_eq!(
        changes[4].leaves,
        vec![(2, vos_agent_abi::credentials::digest(&EMPTY[0]))]
    );
    assert_eq!(changes[5].leaves.len(), 256);
    replay(&changes);
    assert_eq!(
        changes.last().unwrap().root,
        chip.query::<_, RootEntry>("root", ())
    );
    assert_eq!(chip.feed_from(4).0, changes[4..]);

    // Single enrollments past a page: the page stops at the bound.
    for time in 3..13u64 {
        let inputs = (0..80)
            .map(|i| chip.input(ALICE, "enroll", member(1_000 * time + i)))
            .collect();
        chip.node.batch(time, inputs);
    }
    let first: Feed = chip.query("feed", 6u64);
    let bytes: usize = first.changes.iter().map(Change::encoded_len).sum();
    assert_eq!(
        first.changes[0].encoded_len(),
        first.changes[0].encode().len()
    );
    assert!(bytes <= FEED_BYTES);
    assert!(bytes + first.changes[0].encoded_len() > FEED_BYTES);
    assert_eq!(first.length, 806);
    let (changes, length) = chip.feed_from(0);
    assert_eq!(length, 806);
    replay(&changes);
    assert_eq!(
        changes.last().unwrap().root,
        chip.query::<_, RootEntry>("root", ())
    );
    for from in [806u64, 900] {
        let past: Feed = chip.query("feed", from);
        assert_eq!((past.changes.len(), past.length), (0, 806));
    }
}

/// `feed_after(root)` reads on from the last change that left `root`, as
/// `feed` from the place after it: a root the tree returned to reads on
/// from its last write; the root after every write, the feed's end; a root
/// no write left, none.
#[test]
fn the_feed_reads_on_after_a_root() {
    let members: Vec<Digest> = (1..=4).map(member).collect();
    let mut chip = founded(&members);
    let revoke = chip.input(ALICE, "revoke", members[3]);
    chip.node.batch(2, vec![revoke]);
    let enroll = chip.input(ALICE, "enroll", members[3]);
    chip.node.batch(3, vec![enroll]);
    let (changes, length) = chip.feed_from(0);
    assert_eq!(length, 6);
    assert_eq!(
        changes[5].root.root, changes[3].root.root,
        "the tree returned"
    );
    for (at, change) in changes.iter().enumerate() {
        let after: Option<Feed> = chip.query("feed_after", change.root.root);
        let last = changes
            .iter()
            .rposition(|other| other.root.root == change.root.root)
            .unwrap();
        assert!(last >= at);
        let place: Feed = chip.query("feed", last as u64 + 1);
        assert_eq!(after, Some(place));
    }
    let unknown: Option<Feed> = chip.query("feed_after", [7u8; 32]);
    assert_eq!(unknown, None);
}

/// A step's result: its reply, or the chip's error.
fn answer<T: Decode>(step: &Step) -> Result<T, CredentialError> {
    vos_testkit::answer(&ran(step).outcome)
}

/// A founded chip on a VOS host, with `members` enrolled at time 1.
fn founded(members: &[Digest]) -> Chip {
    let mut chip = Chip::on(Node::new(), Target::Vos);
    let mut inputs = vec![chip.input(ALICE, "found", HANDLE)];
    inputs.extend(members.iter().map(|m| chip.input(ALICE, "enroll", *m)));
    let result = chip.node.batch(1, inputs);
    assert_eq!(answer::<()>(&result.steps[0]), Ok(()));
    for (step, slot) in result.steps[1..].iter().zip(0..) {
        assert_eq!(answer(step), Ok(slot));
    }
    chip
}

/// A revoked member's slot is freed, and enrollments take the freed slots
/// lowest first, whatever order they were freed in, then the lowest never
/// used; a revoked member enrolls again as any other. An enrollment of
/// many takes only slots never used.
#[test]
fn freed_slots_are_reused_lowest_first() {
    let members: Vec<Digest> = (1..=6).map(member).collect();
    let mut chip = founded(&members);
    let revokes = [4, 1, 3].map(|i| chip.input(ALICE, "revoke", members[i]));
    let revoked = chip.node.batch(2, revokes.to_vec());
    assert!(
        revoked
            .steps
            .iter()
            .all(|step| answer::<()>(step) == Ok(()))
    );
    let enrolls: Vec<Input> = [10, 11, 12, 13]
        .map(|seed| chip.input(ALICE, "enroll", member(seed)))
        .into_iter()
        .chain([chip.input(ALICE, "enroll", members[1])])
        .collect();
    let enrolled = chip.node.batch(3, enrolls);
    let slots: Vec<Result<u32, _>> = enrolled.steps.iter().map(answer).collect();
    assert_eq!(slots, [Ok(1), Ok(3), Ok(4), Ok(6), Ok(7)]);
    assert_eq!(chip.query::<_, u64>("count", ()), 8);
    let path: Option<Path> = chip.query("path", members[1]);
    assert_eq!(path.map(|path| path.slot), Some(7));
    let gone: Option<Path> = chip.query("path", members[4]);
    assert_eq!(gone, None);
    // An enrollment of many takes the slots never used, past any freed.
    let revoked = chip.input(ALICE, "revoke", members[0]);
    chip.node.batch(4, vec![revoked]);
    let many = chip.input(ALICE, "enroll_many", vec![member(20), member(21)]);
    let steps = chip.node.batch(5, vec![many]).steps;
    assert_eq!(answer::<Vec<u32>>(&steps[0]), Ok(vec![8, 9]));
    let one = chip.input(ALICE, "enroll", member(22));
    assert_eq!(
        answer::<u32>(&chip.node.batch(6, vec![one]).steps[0]),
        Ok(0)
    );
}

/// The refusals: no write before the handle is set, which is set once and
/// never to zeros; a digest with a word at or above p; a member enrolled
/// twice, or revoked unenrolled; more than 256 at once, and an enrollment
/// of many that fails on one enrolls none; every write but `claim` under
/// `registrar`.
#[test]
fn the_chip_refuses_what_its_rules_refuse() {
    let mut chip = Chip::on(Node::new(), Target::Vos);
    let early = chip.input(ALICE, "enroll", member(1));
    let zero = chip.input(ALICE, "found", [0u8; 32]);
    let found = chip.input(ALICE, "found", HANDLE);
    let again = chip.input(ALICE, "found", [7u8; 32]);
    let steps = chip.node.batch(1, vec![early, zero, found, again]).steps;
    assert_eq!(answer::<u32>(&steps[0]), Err(CredentialError::Unfounded));
    assert_eq!(answer::<()>(&steps[1]), Err(CredentialError::ZeroHandle));
    assert_eq!(answer::<()>(&steps[2]), Ok(()));
    assert_eq!(answer::<()>(&steps[3]), Err(CredentialError::Founded));
    assert_eq!(chip.query::<_, Digest>("handle", ()), HANDLE);

    let mut malformed = member(2);
    malformed[28..].copy_from_slice(&P.to_le_bytes());
    let empty_root: RootEntry = chip.query("root", ());
    let inputs = vec![
        chip.input(ALICE, "enroll", malformed),
        chip.input(ALICE, "enroll", member(1)),
        chip.input(ALICE, "enroll", member(1)),
        chip.input(ALICE, "revoke", member(3)),
        chip.input(ALICE, "enroll_many", vec![member(4); 257]),
        chip.input(ALICE, "enroll_many", vec![member(5), member(6), member(5)]),
        chip.input(BOB, "enroll", member(7)),
        chip.input(BOB, "revoke", member(1)),
    ];
    let steps = chip.node.batch(2, inputs).steps;
    assert_eq!(answer::<u32>(&steps[0]), Err(CredentialError::NotADigest));
    assert_eq!(answer::<u32>(&steps[1]), Ok(0));
    assert_eq!(answer::<u32>(&steps[2]), Err(CredentialError::Enrolled));
    assert_eq!(answer::<()>(&steps[3]), Err(CredentialError::NotEnrolled));
    assert_eq!(answer::<Vec<u32>>(&steps[4]), Err(CredentialError::TooMany));
    assert_eq!(
        answer::<Vec<u32>>(&steps[5]),
        Err(CredentialError::Enrolled)
    );
    for step in &steps[6..] {
        assert!(matches!(
            ran(step).outcome,
            Outcome::Failed {
                code: Failure::Forbidden,
                ..
            }
        ));
    }
    assert_eq!(chip.query::<_, u64>("count", ()), 1, "only member 1");
    assert_eq!(chip.query::<_, Option<Path>>("path", member(5)), None);
    let root: RootEntry = chip.query("root", ());
    assert_ne!(root.root, empty_root.root);
    assert_eq!(root.since, 2);
}

/// The onion set: the registrar's to set and any caller's to read, empty
/// until set; a set past [`MAX_ONIONS`], or naming one onion twice, refused
/// and the set kept.
#[test]
fn the_registrar_serves_the_onion_set() {
    let mut chip = founded(&[]);
    let onion = |byte: u8| Onion {
        key: [byte; 32],
        ssh_host_key: [!byte; 32],
    };
    assert_eq!(chip.query::<_, Vec<Onion>>("onions", ()), Vec::new());
    let set = vec![onion(1), onion(2)];
    let past: Vec<Onion> = (0..=MAX_ONIONS as u8).map(onion).collect();
    let inputs = vec![
        chip.input(BOB, "set_onions", set.clone()),
        chip.input(ALICE, "set_onions", set.clone()),
        chip.input(ALICE, "set_onions", vec![onion(3), onion(3)]),
        chip.input(ALICE, "set_onions", past),
    ];
    let steps = chip.node.batch(2, inputs).steps;
    assert!(matches!(
        ran(&steps[0]).outcome,
        Outcome::Failed {
            code: Failure::Forbidden,
            ..
        }
    ));
    assert_eq!(answer::<()>(&steps[1]), Ok(()));
    assert_eq!(answer::<()>(&steps[2]), Err(CredentialError::TooMany));
    assert_eq!(answer::<()>(&steps[3]), Err(CredentialError::TooMany));
    assert_eq!(chip.query::<_, Vec<Onion>>("onions", ()), set);
}

/// An invitation names its member's digest, which any caller may claim
/// until its expiry and no later, once; a claim enrolls no other member;
/// an enrolled member takes no invitation; a revocation of an invited
/// member withdraws the invitation.
#[test]
fn an_invitation_enrolls_its_member_until_its_expiry() {
    let mut chip = founded(&[member(1)]);
    let inputs = vec![
        chip.input(ALICE, "invite", (member(2), 5_000u64)),
        chip.input(ALICE, "invite", (member(3), 3_000u64)),
        chip.input(ALICE, "invite", (member(4), 9_000u64)),
        chip.input(ALICE, "invite", (member(1), 9_000u64)),
        chip.input(BOB, "invite", (member(5), 9_000u64)),
    ];
    let steps = chip.node.batch(2, inputs).steps;
    for step in &steps[..3] {
        assert_eq!(answer::<()>(step), Ok(()));
    }
    assert_eq!(answer::<()>(&steps[3]), Err(CredentialError::Enrolled));
    assert!(matches!(
        ran(&steps[4]).outcome,
        Outcome::Failed {
            code: Failure::Forbidden,
            ..
        }
    ));
    let inputs = vec![
        chip.input(ALICE, "revoke", member(4)),
        chip.input(BOB, "claim", member(4)),
    ];
    let steps = chip.node.batch(3, inputs).steps;
    assert_eq!(answer::<()>(&steps[0]), Ok(()), "withdrawn");
    assert_eq!(answer::<u32>(&steps[1]), Err(CredentialError::NotInvited));
    let inputs = vec![
        chip.input(BOB, "claim", member(2)),
        chip.input(BOB, "claim", member(2)),
        chip.input(BOB, "claim", member(3)),
        chip.input(BOB, "claim", member(6)),
    ];
    let steps = chip.node.batch(4_000, inputs).steps;
    assert_eq!(answer::<u32>(&steps[0]), Ok(1));
    assert_eq!(answer::<u32>(&steps[1]), Err(CredentialError::Enrolled));
    assert_eq!(answer::<u32>(&steps[2]), Err(CredentialError::Expired));
    assert_eq!(answer::<u32>(&steps[3]), Err(CredentialError::NotInvited));
    // The expiry is inclusive: a claim at `expires_ms` enrolls, one a
    // millisecond later is refused.
    let inputs = vec![
        chip.input(ALICE, "invite", (member(7), 6_000u64)),
        chip.input(ALICE, "invite", (member(8), 5_999u64)),
    ];
    chip.node.batch(5_000, inputs);
    let inputs = vec![
        chip.input(BOB, "claim", member(7)),
        chip.input(BOB, "claim", member(8)),
    ];
    let steps = chip.node.batch(6_000, inputs).steps;
    assert_eq!(answer::<u32>(&steps[0]), Ok(2));
    assert_eq!(answer::<u32>(&steps[1]), Err(CredentialError::Expired));
    let mut malformed = member(9);
    malformed[..4].copy_from_slice(&P.to_le_bytes());
    let invited = vec![chip.input(ALICE, "invite", (malformed, 9_000u64))];
    assert_eq!(
        answer::<()>(&chip.node.batch(7_000, invited).steps[0]),
        Err(CredentialError::NotADigest)
    );
    assert_eq!(chip.query::<_, u64>("count", ()), 3);
}

/// The ring: the install's entry is the empty tree's from the founding's
/// time; a batch's writes leave one entry, from its time; a root fallen out
/// of the last 64 is unknown, and a superseded one stale past
/// `ROOT_GRACE_MS`, by `Ring::accepts` on the stored row, which ingress and
/// apply read.
#[test]
fn the_ring_keeps_a_root_a_batch_from_its_time() {
    use vos_credentials::wire::tables;
    use vos_wire::credentials::{RING, Ring, RootRefusal};
    let mut chip = founded(&[]);
    let empty: RootEntry = chip.query("root", ());
    assert_eq!(empty.since, 1);
    let mut roots = vec![empty.root];
    for time in 2..2 + RING as u64 {
        let inputs = vec![
            chip.input(ALICE, "enroll", member(2 * time)),
            chip.input(ALICE, "enroll", member(2 * time + 1)),
        ];
        chip.node.batch(time, inputs);
        let root: RootEntry = chip.query("root", ());
        assert_eq!(root.since, time);
        roots.push(root.root);
    }
    let rows = vos_agent_abi::abi::Rows::Table {
        tag: vos_testkit::programs::table_tag(tables::RING),
        transform: vos_agent_abi::keys::Transform::Hashed,
    };
    let key = vos_agent_abi::keys::row(CREDENTIALS, rows, &[tables::RING_KEY]).unwrap();
    let ring: Ring = chip.node.value(&key).expect("the ring's row");
    // A cell's row is its table's row under the one-byte key 0.
    let cell = |name: &str| -> u64 {
        let rows = vos_agent_abi::abi::Rows::Table {
            tag: vos_testkit::programs::table_tag(name),
            transform: vos_agent_abi::keys::Transform::Hashed,
        };
        let key = vos_agent_abi::keys::row(CREDENTIALS, rows, &[0]).unwrap();
        chip.node.value(&key).expect("the cell's row")
    };
    assert_eq!(cell(tables::COUNT), chip.query::<(), u64>("count", ()));
    assert_eq!(cell(tables::NEXT), cell(tables::COUNT), "no slot freed");
    assert_eq!(cell(tables::CHANGED), chip.feed_from(0).1);
    assert_eq!(ring.0.len(), RING);
    assert_eq!(
        ring.0.iter().map(|entry| entry.root).collect::<Vec<_>>(),
        roots[1..]
    );
    let newest = ring.newest().unwrap().since;
    assert_eq!(ring.accepts(&roots[0], newest), Err(RootRefusal::Unknown));
    assert_eq!(ring.accepts(&roots[RING], u64::MAX), Ok(()));
    let superseded = ring.0[1].since + vos_wire::defaults::ROOT_GRACE_MS;
    assert_eq!(ring.accepts(&roots[1], superseded), Ok(()));
    assert_eq!(
        ring.accepts(&roots[1], superseded + 1),
        Err(RootRefusal::Stale)
    );
}

/// The re-seed: an enrollment of 256 members fits one handler's gas, at
/// slots 0 to 255, the tree the reference's; and what one enrollment and
/// one revocation cost a handler.
#[test]
fn an_enrollment_of_the_most_members_fits_a_handler() {
    let mut chip = founded(&[]);
    let mut reference = Reference::default();
    let members: Vec<Digest> = (1..=256).map(member).collect();
    for member in &members {
        reference.enroll(*member);
    }
    let input = chip.input(ALICE, "enroll_many", members.clone());
    let result = chip.node.batch(2, vec![input]);
    let slots: Vec<u32> = answer(&result.steps[0]).unwrap();
    assert_eq!(slots, (0..256).collect::<Vec<_>>());
    let many = ran(&result.steps[0]).gas_used;
    let root: RootEntry = chip.query("root", ());
    assert_eq!(root.root, reference.root());
    let enroll = chip.input(ALICE, "enroll", member(1_000));
    let revoke = chip.input(ALICE, "revoke", members[100]);
    let steps = chip.node.batch(3, vec![enroll, revoke]).steps;
    let (one, gone) = (ran(&steps[0]).gas_used, ran(&steps[1]).gas_used);
    println!("enroll_many(256): {many} gas; enroll: {one}; revoke: {gone}");
    assert!(many <= vos_agent_abi::defaults::MAX_HANDLER_GAS);
    assert!(
        one <= vos_agent_abi::defaults::HANDLER_GAS && gone <= vos_agent_abi::defaults::HANDLER_GAS
    );
}

/// A chip's Poseidon2 call, which its agent serves: the reference
/// compression on a VOS host and on the JAM-only host, at one price; a
/// word at or above p, p itself included, traps it on both.
#[test]
fn an_chips_poseidon2_call_is_served_and_a_word_at_or_above_p_traps() {
    let words: Vec<u32> = (0..16).map(|i| (i * 0x0765_4321 + 11) % P).collect();
    let expected: Vec<u32> = {
        let state: [M31; 16] = core::array::from_fn(|i| M31::new(words[i]));
        let left = core::array::from_fn(|i| state[i]);
        let right = core::array::from_fn(|i| state[8 + i]);
        compress(&left, &right)
            .iter()
            .map(|word| word.value())
            .collect()
    };
    let mut gas = Vec::new();
    for node in [Node::new(), Node::jam(true)] {
        let (chips, node) = counter_only(node);
        let compress = chips.method(COUNTER, "compress");
        let mut sessions = Sessions::new();
        let mut inputs = vec![sessions.request(ALICE, COUNTER, compress, words.clone())];
        for (index, word) in [(0, P), (15, P), (8, u32::MAX)] {
            let mut refused = words.clone();
            refused[index] = word;
            inputs.push(sessions.request(ALICE, COUNTER, compress, refused));
        }
        let work = node.work(1, inputs);
        let result = WorkResult::decode(&node.refine_with(&work, GAS)).unwrap().0;
        let served = ran(&result.steps[0]);
        assert_eq!(served.outcome, Outcome::Done(expected.encode()));
        gas.push(served.gas_used);
        for step in &result.steps[1..] {
            assert!(matches!(
                ran(step).outcome,
                Outcome::Failed {
                    code: Failure::Trapped,
                    ..
                }
            ));
        }
    }
    assert_eq!(gas[0], gas[1], "one price on both hosts");
}

/// A path's codec is its root, its slot and 1,024 bytes of siblings.
#[test]
fn a_path_round_trips() {
    let path = Path {
        root: [1; 32],
        slot: 7,
        siblings: Siblings(core::array::from_fn(|i| [i as u8; 32])),
    };
    let bytes = path.encode();
    assert_eq!(bytes.len(), 32 + 4 + DEPTH * 32);
    assert_eq!(Path::decode_exact(&bytes), Some(path));
    assert_eq!(Path::decode_exact(&bytes[..bytes.len() - 1]), None);
}
