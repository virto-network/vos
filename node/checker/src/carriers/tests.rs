use vos_agent_abi::Encode;
use vos_agent_abi::ids::{AgentId, InstanceId, ProgramHash};
use vos_agent_abi::result::Attest;
use vos_agent_abi::served::Served;
use vos_node_prover::Internals;

use super::*;

fn audit(reach: Reach, bytes: &[u8], needle: Needle) -> Vec<Finding> {
    let mut audit = Audit::default();
    audit.carrier("carrier", reach, bytes.to_vec());
    audit.needles.0.push(needle);
    audit.findings()
}

#[test]
fn a_needle_is_found_in_each_of_its_forms() {
    let secret: Vec<u8> = (1..=16).collect();
    let needle = || Needle::bytes(Kind::ServedRow, "secret", &secret).unwrap();
    for carrier in [
        [b"x".as_slice(), &secret, b"y"].concat(),
        format!("value={}", hex::encode(&secret)).into_bytes(),
        format!("value={}", hex::encode(&secret).to_uppercase()).into_bytes(),
        format!("value={}…", &hex::encode(&secret)[..16]).into_bytes(),
        format!("value={secret:?}").into_bytes(),
    ] {
        assert_eq!(audit(Reach::Leaves, &carrier, needle()).len(), 1);
    }
    assert!(audit(Reach::Leaves, &secret[1..], needle()).is_empty());
}

#[test]
fn a_field_hash_is_found_as_its_limbs() {
    let limbs: [u32; 8] = [5, 1 << 20, 77, 3_000_000, 9, 1 << 30, 12, 400];
    let mut bytes = [0u8; 32];
    for (at, limb) in limbs.iter().enumerate() {
        bytes[at * 4..at * 4 + 4].copy_from_slice(&limb.to_le_bytes());
    }
    let needle = || Needle::field(Kind::NodeProof, "root", &bytes).unwrap();
    let listed = limbs.map(|limb| limb.to_string()).join(", ");
    let wrapped = limbs.map(|limb| format!("M31({limb})")).join(", ");
    let postcard = postcard::to_allocvec(&limbs).unwrap();
    for carrier in [
        format!("root=P2Hash([{listed}])").into_bytes(),
        format!("root=P2Hash([{wrapped}])").into_bytes(),
        [b"x".as_slice(), &postcard].concat(),
    ] {
        assert_eq!(audit(Reach::Role, &carrier, needle()).len(), 1);
    }
}

#[test]
fn a_number_is_found_whole_in_the_carriers_that_leave() {
    let steps = || Needle::number(Kind::StepCount, "steps", 123_457);
    for carrier in [
        b"took 123457 steps".to_vec(),
        123_457u32.to_le_bytes().to_vec(),
        123_457u64.to_be_bytes().to_vec(),
        b"steps=0x1e241".to_vec(),
    ] {
        assert_eq!(audit(Reach::Leaves, &carrier, steps()).len(), 1);
    }
    assert!(audit(Reach::Leaves, b"took 1234570 steps", steps()).is_empty());
    assert!(audit(Reach::Role, b"took 123457 steps", steps()).is_empty());
}

#[test]
fn a_venues_record_is_searched_in_full_forms_alone() {
    let secret: Vec<u8> = (1..=16).collect();
    let needle = || Needle::bytes(Kind::ServedRow, "secret", &secret).unwrap();
    assert_eq!(audit(Reach::Recorded, &secret, needle()).len(), 1);
    let prefix = format!("hash={}…", &hex::encode(&secret)[..16]).into_bytes();
    assert!(audit(Reach::Recorded, &prefix, needle()).is_empty());
    let steps = || Needle::number(Kind::StepCount, "steps", 123_457);
    assert!(audit(Reach::Recorded, b"conn_id=123457", steps()).is_empty());
    assert!(audit(Reach::Recorded, &123_457u64.to_le_bytes(), steps()).is_empty());
    let root: Vec<u8> = (100..132).collect();
    let proof = Needle::bytes(Kind::NodeProof, "root", &root).unwrap();
    assert_eq!(
        audit(Reach::Recorded, &hex::encode(&root).into_bytes(), proof).len(),
        1
    );
}

#[test]
fn proofs_and_registers_are_searched_within_the_role_too() {
    let root: Vec<u8> = (100..132).collect();
    let proof = Needle::bytes(Kind::NodeProof, "root", &root).unwrap();
    assert_eq!(audit(Reach::Role, &root, proof).len(), 1);
    let row = Needle::bytes(Kind::ServedRow, "row", &root).unwrap();
    assert!(audit(Reach::Role, &root, row).is_empty());
    let file = [1u64 << 40, 7, 9];
    let bytes: Vec<u8> = file.iter().flat_map(|value| value.to_le_bytes()).collect();
    assert_eq!(
        audit(Reach::Role, &bytes, Needle::registers("file", &file)).len(),
        1
    );
    let debug = format!("{:?}", [1u64 << 40, 7, 9, 3]).into_bytes();
    assert_eq!(
        audit(Reach::Leaves, &debug, Needle::registers("file", &file)).len(),
        1
    );
}

#[test]
fn a_short_or_constant_value_is_no_needle() {
    assert!(Needle::bytes(Kind::ServedRow, "short", &[1, 2, 3]).is_none());
    assert!(Needle::bytes(Kind::ServedRow, "zeros", &[0; 32]).is_none());
    assert!(Needle::bytes(Kind::ServedRow, "a small integer", &21u64.to_le_bytes()).is_none());
}

/// A read's record: its arguments, a public one among them, then its rows.
fn attest(value: u64) -> (Attest, usize) {
    let served = Served {
        space: vos_agent_abi::SpaceId([3; 32]),
        window: 4,
        agent: AgentId(5),
        instance: InstanceId(6),
        agent_root: core::array::from_fn(|at| at as u8),
        rep_root: core::array::from_fn(|at| 40 + at as u8),
        rep_salt: core::array::from_fn(|at| 80 + at as u8),
        space_path: (1..=24).collect(),
        rows: vec![(
            (60..80).collect(),
            Some((
                [4, 8, 15, 16, 23, 42, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10],
                value.encode(),
            )),
        )],
        rows_proof: (100..140).collect(),
    };
    let public: Vec<u8> = (200..220).collect();
    let private: Vec<u8> = (10..30).collect();
    let arguments = [public.clone(), private].concat();
    let attest = Attest {
        program: ProgramHash([0; 32]),
        window: Some(4),
        witness_input: [arguments.clone(), served.encode()].concat(),
        output: Vec::new(),
        public_args: public,
        roots: Vec::new(),
    };
    (attest, arguments.len())
}

#[test]
fn a_records_rows_and_private_arguments_are_needles() {
    let (attest, arguments) = attest(0x1234_5678_9abc);
    let mut needles = Needles::default();
    needles.attest("read", &attest, arguments, ROW_FLOOR);
    assert_eq!(needles.named(Kind::ServedRow, "row 0's value").count(), 2);
    assert_eq!(needles.named(Kind::ServedRow, "argument part").count(), 1);
    let private: Vec<u8> = (10..30).collect();
    let public: Vec<u8> = (200..220).collect();
    for (carrier, found) in [(private, 1), (public, 0)] {
        let mut audit = Audit {
            needles: needles.clone(),
            ..Audit::default()
        };
        audit.carrier("carrier", Reach::Leaves, carrier);
        assert_eq!(
            audit
                .findings()
                .iter()
                .filter(|finding| finding.needle.contains("argument part"))
                .count(),
            found
        );
    }
    let domain =
        vos_agent_abi::vos_anchor::blake2b_256(&[b"vos/io/v1", &(10..30).collect::<Vec<u8>>()]);
    assert_eq!(
        audit(
            Reach::Leaves,
            &domain,
            needles
                .named(Kind::PrivateHash, "vos/io/v1 of argument part 0")
                .next()
                .unwrap()
                .clone()
        )
        .len(),
        1
    );
}

#[test]
fn a_rootless_records_private_arguments_are_needles() {
    let public: Vec<u8> = (200..220).collect();
    let secret: Vec<u8> = (10..30).collect();
    let attest = Attest {
        program: ProgramHash([0; 32]),
        window: None,
        witness_input: [public.clone(), secret.clone()].concat(),
        output: Vec::new(),
        public_args: public,
        roots: Vec::new(),
    };
    let mut needles = Needles::default();
    needles.attest("rootless", &attest, attest.witness_input.len(), ROW_FLOOR);
    assert_eq!(needles.named(Kind::ServedRow, "argument part").count(), 1);
    assert_eq!(needles.named(Kind::ServedRow, "row").count(), 0);
    let mut audit = Audit {
        needles,
        ..Audit::default()
    };
    audit.carrier("carrier", Reach::Leaves, secret);
    assert_eq!(audit.findings().len(), 1);
}

#[test]
#[should_panic(expected = "no rows served after its arguments")]
fn a_record_whose_rows_are_not_after_its_arguments_fails() {
    let (attest, arguments) = attest(7);
    Needles::default().attest("read", &attest, arguments - 1, ROW_FLOOR);
}

/// A proof's internals give the needle of the gas its re-run left from the
/// run's steps, whatever its boundaries' step indices: a log line printing
/// that gas is found.
#[test]
fn the_gas_a_rerun_left_is_the_runs() {
    let internals = Internals {
        steps: vec![1, 600_001, 600_001, 1_234_568, 600_000, 634_567],
        run_steps: 1_234_567,
        ..Internals::default()
    };
    let mut needles = Needles::default();
    needles.internals("s", &internals);
    let left: Vec<&Needle> = needles.named(Kind::StepCount, "re-run left").collect();
    assert_eq!(left.len(), 1);
    let line = format!("re-run gas left: {}", (1u64 << 32) - 1_234_567);
    assert_eq!(
        audit(Reach::Leaves, line.as_bytes(), left[0].clone()).len(),
        1
    );
    let run = format!("steps={}", 1_234_567);
    assert!(
        needles
            .named(Kind::StepCount, "1234567 steps")
            .any(|needle| !audit(Reach::Leaves, run.as_bytes(), needle.clone()).is_empty())
    );
}

/// The wrap's randomness is a needle in every carrier, the role's own
/// included.
#[test]
fn the_wraps_randomness_is_searched_everywhere() {
    let seed: Vec<u8> = (0..32).map(|byte| byte * 7 + 3).collect();
    let internals = Internals {
        wrap_randomness: vec![("an attempt's seed".into(), seed.clone())],
        ..Internals::default()
    };
    let mut needles = Needles::default();
    needles.internals("s", &internals);
    let drawn: Vec<&Needle> = needles.named(Kind::WrapRandomness, "seed").collect();
    assert_eq!(drawn.len(), 1);
    for reach in [Reach::Leaves, Reach::Recorded, Reach::Role] {
        assert_eq!(audit(reach, &seed, drawn[0].clone()).len(), 1, "{reach:?}");
    }
}

/// A number's needle whose value a carrier holds as public is not searched
/// in that carrier, and is still found in every other; other needles are
/// searched in both.
#[test]
fn a_public_constant_is_no_needle() {
    let mut audit = Audit::default();
    let bytes = b" 3600000 1234567 ".to_vec();
    audit.carrier_except("storage", Reach::Leaves, bytes.clone(), &[3_600_000]);
    audit.carrier("a log", Reach::Leaves, bytes);
    audit
        .needles
        .0
        .push(Needle::number(Kind::StepCount, "constant", 3_600_000));
    audit
        .needles
        .0
        .push(Needle::number(Kind::StepCount, "steps", 1_234_567));
    let mut found: Vec<(String, String)> = audit
        .findings()
        .into_iter()
        .map(|finding| (finding.needle, finding.carrier))
        .collect();
    found.sort();
    let found: Vec<(&str, &str)> = found
        .iter()
        .map(|(needle, carrier)| (needle.as_str(), carrier.as_str()))
        .collect();
    assert_eq!(
        found,
        [
            ("constant", "a log"),
            ("steps", "a log"),
            ("steps", "storage")
        ]
    );
}

/// A served row's key is a needle; its value is a number's at the floor the
/// run asks, a small one only in the run over small values and by its
/// digits alone; every value a run wrote is a needle at the same floor.
#[test]
fn keys_written_values_and_small_values_are_needles() {
    let (attest, arguments) = attest(0x12_3456);
    let mut needles = Needles::default();
    needles.attest("read", &attest, arguments, ROW_FLOOR);
    assert_eq!(needles.named(Kind::ServedRow, "row 0's key").count(), 1);
    assert_eq!(needles.named(Kind::ServedRow, "row 0's value").count(), 0);
    let mut small = Needles::default();
    small.attest("read", &attest, arguments, SMALL_FLOOR);
    assert_eq!(small.named(Kind::ServedRow, "row 0's value").count(), 1);
    let mut audit = Audit {
        needles: small,
        ..Audit::default()
    };
    audit.carrier("a log", Reach::Leaves, b"value=1193046".to_vec());
    assert_eq!(audit.findings().len(), 1);
    audit.carrier(
        "a frame",
        Reach::Leaves,
        0x12_3456u64.to_le_bytes().to_vec(),
    );
    assert_eq!(
        audit.findings().len(),
        1,
        "a small value's bytes are no form"
    );

    let mut written = Needles::default();
    written.written("run", [40_000, 0x12_3456, 1 << 40], SMALL_FLOOR);
    assert_eq!(written.0.len(), 2, "a value below the floor is no needle");
    let mut audit = Audit {
        needles: written,
        ..Audit::default()
    };
    audit.carrier("a log", Reach::Leaves, b"wrote 1099511627776".to_vec());
    assert_eq!(audit.findings().len(), 1);
}

/// A number's hex is matched whole: not as the start of a longer number.
#[test]
fn a_numbers_hex_is_matched_whole() {
    let steps = || Needle::number(Kind::StepCount, "steps", 123_457);
    assert_eq!(audit(Reach::Leaves, b"at 0x1e241.", steps()).len(), 1);
    assert!(audit(Reach::Leaves, b"at 0x1e2417", steps()).is_empty());
    assert!(audit(Reach::Leaves, b"at 0x1e241f", steps()).is_empty());
}

/// An M31 word is found by its digits, its bytes and its varint; a small
/// word is no needle.
#[test]
fn a_word_is_found_in_its_forms() {
    let word = 0x2345_6789u32;
    let needle = || Needle::word(Kind::DeviceSecret, "word", word).unwrap();
    let varint = postcard::to_allocvec(&word).unwrap();
    for carrier in [
        format!("s=[{word}, 1]").into_bytes(),
        word.to_le_bytes().to_vec(),
        [b"x".as_slice(), &varint].concat(),
    ] {
        assert_eq!(audit(Reach::Leaves, &carrier, needle()).len(), 1);
    }
    assert!(Needle::word(Kind::DeviceSecret, "small", 40_000).is_none());
}

/// A member's secret as the device library derives it, each of its forms a
/// needle searched everywhere; its place but the empty siblings.
#[test]
fn a_members_secret_and_place_are_needles() {
    use vos_agent_abi::credentials::{DEPTH, EMPTY, digest};
    use vos_credentials::wire::{Path, Siblings};

    let mut needles = Needles::default();
    let words = needles.device_secret("member", &[0x6f; 32], &[0x48; 32]);
    let (w, again) = super::credential::derive(&[0x6f; 32], &[0x48; 32]);
    assert_eq!(words, again);
    assert!(
        words
            .iter()
            .all(|&word| word < vos_agent_abi::credentials::P)
    );
    assert!(needles.named(Kind::DeviceSecret, "s's word").count() >= 7);
    let mut audit = Audit {
        needles: needles.clone(),
        ..Audit::default()
    };
    audit.carrier("a store", Reach::Role, [b"x".as_slice(), &w].concat());
    assert_eq!(audit.findings().len(), 1, "w is found within the role too");

    let mut siblings: [[u8; 32]; DEPTH] = core::array::from_fn(|level| digest(&EMPTY[level]));
    siblings[3] = [7; 32];
    siblings[3][..4].copy_from_slice(&[1, 2, 3, 4]);
    let path = Path {
        root: [9; 32],
        slot: 8,
        siblings: Siblings(siblings),
    };
    let mut place = Needles::default();
    place.member_place("member", &digest(&words), &path);
    assert_eq!(place.named(Kind::MemberPlace, "sibling").count(), 1);
    assert_eq!(place.named(Kind::MemberPlace, "the leaf").count(), 1);
    let mut audit = Audit {
        needles: place,
        ..Audit::default()
    };
    audit.carrier("a store", Reach::Role, digest(&words).to_vec());
    assert!(audit.findings().is_empty(), "a replica holds the members");
    audit.carrier("a log entry", Reach::Leaves, digest(&words).to_vec());
    assert_eq!(audit.findings().len(), 1);
}

/// The index of `form` among `needle`'s forms in a carrier that leaves.
fn form_of(needle: &Needle, form: &[u8]) -> usize {
    needle
        .forms(Reach::Leaves)
        .position(|held| held == form)
        .expect("the needle's form")
}

/// `form` amid `size` bytes that hold no other form of a word's.
fn amid(form: &[u8], size: usize) -> Vec<u8> {
    let mut bytes = vec![1u8; size];
    bytes[size / 2..size / 2 + form.len()].copy_from_slice(form);
    bytes
}

/// A word's 4-byte form is searched in a short carrier and not in a long
/// one, where chance alone puts it; its 8-byte form is searched in both.
#[test]
fn a_short_form_is_searched_in_a_short_carrier_alone() {
    let word = 0x2345_6789u32;
    let needle = Needle::word(Kind::DeviceSecret, "word", word).unwrap();
    let four = word.to_le_bytes();
    let eight = u64::from(word).to_le_bytes();
    assert!(searched(4, 128) && !searched(4, 129));
    assert!(searched(5, 32 << 10) && !searched(5, (32 << 10) + 1));
    assert!(!searched(3, 1));

    let short = audit(Reach::Leaves, &amid(&four, 100), needle.clone());
    assert_eq!(short.len(), 1);
    assert_eq!(short[0].form, form_of(&needle, &four));

    let long = audit(Reach::Leaves, &amid(&four, 4 << 20), needle.clone());
    assert!(long.is_empty(), "{long:?}");

    let long = audit(Reach::Leaves, &amid(&eight, 4 << 20), needle.clone());
    assert_eq!(long.len(), 1);
    assert_eq!(long[0].form, form_of(&needle, &eight));
}

/// A carrier of each size, its bytes no matter.
fn sized(audit: &mut Audit, reach: Reach, sizes: &[usize]) {
    for (at, &size) in sizes.iter().enumerate() {
        audit.carrier(format!("{reach:?} {at}"), reach, vec![0; size]);
    }
}

/// A prover run's needles: `steps` step counts and `registers` registers,
/// every one a number below 2^32 (the most short forms), and a register
/// file.
fn prover_needles(steps: u64, registers: u64) -> Needles {
    let mut needles = Needles::default();
    for at in 0..steps {
        needles.0.push(Needle::number(
            Kind::StepCount,
            format!("steps {at}"),
            600_001 + 7_919 * at,
        ));
    }
    for at in 0..registers {
        needles.0.push(Needle::number(
            Kind::Register,
            format!("number {at}"),
            0x1234_5678 + 0x0001_0301 * at,
        ));
    }
    needles
        .0
        .push(Needle::registers("file", &[1 << 40, 7, 9, 0x1234_5678]));
    needles
}

/// The node's, the testnet's and the onion's audits, as their runs log
/// their carriers' sizes, each with the needles of its kinds: a prover
/// run's step counts, registers and rows; a member's secret and place.
/// Each audit's chance of a finding by chance alone is at most [`RATE`],
/// where searching every form in every carrier would be over it.
#[test]
fn an_audits_chance_of_a_finding_by_chance_is_under_its_rate() {
    let prover = prover_needles(8, 32);
    let mut member = Needles::default();
    member.device_secret("member", &[0x6f; 32], &[0x48; 32]);

    let mut node = Audit {
        needles: prover,
        ..Audit::default()
    };
    sized(
        &mut node,
        Reach::Leaves,
        &[
            169, 171, 170, 293, 102_724, 103_057, 294, 102_724, 305, 20, 362, 306, 20, 13, 770_430,
            488, 416, 64, 64, 64, 1_032, 25, 4_297, 2_194, 382, 25, 308, 25, 308, 25, 308, 25, 308,
            4, 2_066, 4_803, 38,
        ],
    );
    sized(
        &mut node,
        Reach::Role,
        &[395_075, 770_283, 395_118, 121_392],
    );

    let mut testnet = Audit {
        needles: prover_needles(38, 87),
        ..Audit::default()
    };
    let counted: [(usize, usize); 46] = [
        (1, 42),
        (1, 51),
        (1, 80),
        (1, 81),
        (3, 109),
        (1, 167),
        (34, 169),
        (34, 170),
        (34, 171),
        (1, 181),
        (6, 193),
        (6, 194),
        (3, 277),
        (3, 278),
        (1, 283),
        (1, 363),
        (1, 382),
        (3, 436),
        (5, 496),
        (1, 507),
        (3, 510),
        (1, 536),
        (8, 550),
        (3, 580),
        (1, 583),
        (1, 1_748),
        (1, 2_841),
        (1, 16_349),
        (9, 143_748),
        (3, 143_981),
        (1, 143_993),
        (3, 144_516),
        (1, 144_749),
        (2, 145_028),
        (1, 145_261),
        (1, 145_273),
        (3, 146_052),
        (1, 146_369),
        (3, 147_076),
        (3, 147_332),
        (1, 147_393),
        (1, 147_649),
        (3, 147_844),
        (1, 147_964),
        (3, 148_612),
        (1, 148_845),
    ];
    let sizes: Vec<usize> = counted
        .iter()
        .flat_map(|&(count, size)| std::iter::repeat_n(size, count))
        .collect();
    sized(&mut testnet, Reach::Leaves, &sizes);

    let mut credentials = Audit {
        needles: member.clone(),
        ..Audit::default()
    };
    sized(
        &mut credentials,
        Reach::Leaves,
        &[
            11_784_425, 511, 40, 16, 15, 20, 4_301_347, 33, 4_301_351, 226, 14_288_879, 14_008,
            14_008, 14_008, 636_807, 42,
        ],
    );

    let mut onion = Audit {
        needles: member,
        ..Audit::default()
    };
    sized(
        &mut onion,
        Reach::Leaves,
        &[
            2_754, 2_578, 2_854, 3_242, 794_226, 2_618, 783_214, 2_570, 751_090, 2_586, 791_338,
            2_618, 794_250, 2_570, 2, 8, 3_896_136, 114, 10_669_129, 3_294, 37,
        ],
    );
    sized(&mut onion, Reach::Role, &[34_790, 284_869, 85_585]);

    for (name, audit) in [
        ("node", node),
        ("testnet", testnet),
        ("credentials", credentials),
        ("onion", onion),
    ] {
        let every: f64 = audit
            .carriers
            .iter()
            .flat_map(|carrier| {
                audit
                    .needles
                    .0
                    .iter()
                    .filter(|needle| needle.reaches(carrier.reach))
                    .flat_map(|needle| needle.forms(carrier.reach))
                    .map(|form| chance(form.len(), carrier.bytes.len()))
            })
            .sum();
        let chance = audit.chance();
        eprintln!(
            "{name}: 2^{:.1}, every form searched 2^{:.1}",
            chance.log2(),
            every.log2()
        );
        assert!(chance <= RATE, "{name}: 2^{}", chance.log2());
        assert!(every > RATE, "{name}: 2^{}", every.log2());
    }
}

/// `size` bytes of M31 words as four little-endian bytes each, drawn from
/// `seed`, as a proof lays out its trace's values.
fn m31_words(size: usize, mut seed: u64) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(size);
    while bytes.len() < size {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        bytes.extend((seed as u32 % ((1 << 31) - 1)).to_le_bytes());
    }
    bytes.truncate(size);
    bytes
}

/// A secret's words are found where a long carrier of M31 words holds
/// [`TOGETHER`] of them, 100 KB apart, as their four bytes or varints;
/// fewer of them, or one word again and again, are not found there.
#[test]
fn a_secrets_words_are_found_together_in_a_long_carrier() {
    let words: [u32; 8] = [
        0x2345_6789,
        0x1357_9bdf,
        0x7654_3210,
        0x0aaa_5555,
        0x3141_5926,
        0x2718_2818,
        0x1618_0339,
        0x6a09_e667,
    ];
    let needle = || Needle::words(Kind::DeviceSecret, "s's words", &words);
    let carrier = m31_words(4 << 20, 0x9e37_79b9_7f4a_7c15);
    let planted = |at: &[(usize, Vec<u8>)]| {
        let mut bytes = carrier.clone();
        for (place, form) in at {
            bytes[*place..*place + form.len()].copy_from_slice(form);
        }
        audit(Reach::Leaves, &bytes, needle())
    };
    let varint = postcard::to_allocvec(&words[2]).unwrap();
    let three = [
        (1 << 20, words[0].to_le_bytes().to_vec()),
        ((1 << 20) + 100_000, words[1].to_be_bytes().to_vec()),
        ((1 << 20) + 200_000, varint),
    ];
    assert!(planted(&[]).is_empty());
    assert!(planted(&three[..1]).is_empty());
    assert!(planted(&three[..2]).is_empty());
    let again: Vec<(usize, Vec<u8>)> = (0..TOGETHER)
        .map(|at| (at * 100_000, words[0].to_le_bytes().to_vec()))
        .collect();
    assert!(planted(&again).is_empty(), "one word is no finding");
    let found = planted(&three);
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0].at, (1 << 20) + 200_000);
    let mut long = Audit::default();
    long.carrier("a proof", Reach::Leaves, carrier);
    long.needles.0.push(needle());
    assert!(long.chance() < RATE / 64.0, "2^{}", long.chance().log2());
    long.assert_searchable(&[Kind::DeviceSecret]);
}
