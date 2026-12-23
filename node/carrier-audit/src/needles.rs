//! The needles: what a run must not show, each in every form a carrier
//! would hold it in.
//!
//! - bytes: as they are, in hex (lower and upper case, and its first 16
//!   characters in the carriers that leave) and as a `Debug` list;
//! - 32 bytes of M31 limbs (a Poseidon2-M31 root or digest): also the
//!   limbs' decimal list, as `P2Hash`'s and an array's `Debug` print them,
//!   the `M31(…)` list, and postcard's varint encoding;
//! - a number, in the carriers that leave: its decimal digits, its little-
//!   and big-endian bytes, and its `0x` hex, digits and hex matched whole;
//!   an M31 word (one of a digest's) its postcard varint too;
//! - a register file: its values' little-endian bytes, their `Debug` list
//!   and hex;
//! - a debug output's text, in the carriers that leave;
//! - in each carrier, only the forms chance alone does not put there
//!   ([`searched`]), and a secret's words where [`TOGETHER`] of them are.
//!
//! "The carriers that leave" are `Reach::Leaves`'s: a venue's own record
//! (`Reach::Recorded`) is searched in the other forms alone, the full ones
//! (a needle's `forms`, not its `leaving`).
//!
//! A form of `k` bytes is in a carrier of `n` uniform bytes by chance with
//! a chance of about `n·2^-8k` ([`chance`]); it is searched there only
//! while that is at most [`BOUND`], 2^-25: a 4-byte form up to 128 bytes,
//! a 5-byte one up to 32 KiB, a 6-byte one up to 8 MiB, a 7-byte one up
//! to 2 GiB, and one of 8 bytes or more in any carrier; one of 3 bytes or
//! fewer in none.
//!
//! A proof is megabytes of M31 words, each as four little-endian bytes or
//! as a postcard varint, which is how a secret M31 word or a 32-bit number
//! is laid out too: its 4-byte forms are in a 4 MB proof by chance with a
//! chance of about 2^-10 each, and its 5-byte varint, which only matches
//! at a word's start, with about `(n/5)·2^-31`, 2^6.7 times the uniform
//! chance. A hit there tells nothing either way: a proof that held the
//! word would hold it as such a hit, and so does a proof that does not.
//! Such a value is covered where a carrier holds it with more than its
//! own four or five bytes: a digest's 32 bytes, their hex, its limbs'
//! lists and varints, a number's 8-byte forms, its digits and its hex
//! (seven characters or more for any value a needle holds from 2^20 up, a
//! step count's from four).
//!
//! A proof that fails to mask its trace shows a member's secret as its
//! words, each a lone 4-byte cell or varint at the positions it opens: so
//! a secret's words are a joint needle too ([`Needle::words`]), found in
//! any carrier that leaves, however long, where [`TOGETHER`] distinct
//! words of it are, apart. Each word is in a carrier of `n` bytes by
//! chance with at most [`word_chance`] per form, `n·2^-32` for its four
//! bytes and `(n/5)·2^-31` for its varint, and [`together`] of them with
//! the sum over each set of three of their chances' product. A run of
//! credentialed calls sends a 14 MB, a 12 MB and two 4 MB carriers: with
//! three words its whole audit comes to 2^-13.6; with two it would be
//! 2^-7.4, over [`RATE`], so it takes three. What stays
//! uncovered is one or two words alone, and a 32-bit field holding a
//! number, in a binary carrier past the bound: in megabytes of M31 words
//! a word is there by chance about once in 2^8 runs, so a hit tells
//! nothing; and a masking failure opens the trace at every query, each
//! row that holds the secret with its words, so it shows many of them,
//! not one. A digit form's chance in a text carrier is higher than in
//! uniform bytes, and is kept down by matching digits whole.
//!
//! The chance of any finding by chance in an audit is the sum over each
//! needle, each form and each carrier it is searched in ([`Audit::chance`]
//! logs it in its summary, and [`Audit::assert_clean`] fails above
//! [`RATE`], 2^-10). The bound is set by the audit with the most short
//! forms in the most small carriers: the testnet's, whose 38 step counts
//! and 87 registers, if all below 2^32, meet 201 carriers that leave, 158 of
//! them of 2 KiB or less: at 2^-21 that would be 2^-8.8. The carriers
//! tests' needle sets and carriers, as their runs log them, give 2^-17.1
//! for the node's prover run, 2^-14.8 for the testnet's, 2^-13.6 and
//! 2^-15.5 for a member's secret through the node and through the
//! gateway's onion; searching every single form in every carrier, 2^-5.7,
//! 2^-1.5, 2^-1.5 and 2^-2.4 ([`Audit::chance`] logs a run's own).
//!
//! [`Audit::chance`]: super::Audit::chance
//! [`Audit::assert_clean`]: super::Audit::assert_clean

use std::fmt;

use vos_agent_abi::Decode;
use vos_agent_abi::result::Attest;
use vos_agent_abi::served::Served;
use vos_node_prover::Internals;

use super::{Kind, Reach};

/// The text each debug output prints, which a production build never does:
/// the PVM's instruction trace, the recompiler's registers at a run's entry
/// and exit and its native code's dump, `CPU_DUMP`'s rows,
/// `CPU_EXPR_DUMP`'s constraints and a segment's profile
/// (`VOS_PROOF_PROFILE`).
pub const DEBUG_OUTPUTS: [&str; 7] = [
    "pvm-inst",
    "recompiler::run() entry",
    "recompiler::run() exit",
    "DUMP row ",
    "constraint #",
    "wrote native code to /tmp/pvm_native.bin",
    "trace_gen:",
];

/// The shortest bytes a needle is made of, and the fewest distinct bytes
/// among them: a shorter or plainer value (a small integer's eight bytes)
/// appears by chance. A row of such a value is still searched by its salt.
pub const SHORTEST: usize = 8;
pub const DISTINCT: usize = 4;

/// The least row value searched as a number in a run whose rows hold any
/// values: below it a log's counters and sizes hold its digits by chance.
pub const ROW_FLOOR: u64 = 1 << 24;

/// The least row value searched as a number in the run over small values:
/// a value below it is a port, a size, a count or a process id of any
/// log's by chance. A row value below [`ROW_FLOOR`] is searched by its
/// digits and its `0x` hex alone, matched whole ([`Needle::digits`]): its
/// byte forms, three bytes and zeros, a binary carrier's fields hold by
/// chance. Such a row is still searched by its salt, its key and its
/// hashes.
pub const SMALL_FLOOR: u64 = 1 << 20;

/// The domains `vos-wire` and its venues hash under, each a prefix of the
/// hashed bytes: a private value hashed under any of them is a needle too.
const DOMAINS: [&[u8]; 11] = [
    b"vos/call/v1",
    b"vos/query/v1",
    b"vos/workflow/v1",
    b"vos/space/id",
    b"vos/space/v1",
    b"vos/anchor/v1",
    b"vos/space/register",
    b"vos/venue/jam",
    b"vos/io/v1",
    b"vos/statement/v1",
    b"vos/space/migrate",
];

/// M31's modulus: 32 bytes whose eight little-endian words are all below it
/// may be a Poseidon2-M31 hash.
const M31: u32 = (1 << 31) - 1;

/// The most chance a form may have of being in a carrier by chance alone
/// and still be searched there: 2^-25.
pub const BOUND: f64 = 1.0 / (1u64 << 25) as f64;

/// The most chance an audit may have of any finding by chance alone:
/// 2^-10.
pub const RATE: f64 = 1.0 / (1u64 << 10) as f64;

/// The chance that a form of `form` bytes is in a carrier of `carrier`
/// uniform bytes: `carrier·2^-8·form`.
pub fn chance(form: usize, carrier: usize) -> f64 {
    carrier as f64 * (-8.0 * form as f64).exp2()
}

/// Whether a form of `form` bytes is searched in a carrier of `carrier`
/// bytes: while its [`chance`] there is at most [`BOUND`].
pub fn searched(form: usize, carrier: usize) -> bool {
    chance(form, carrier) <= BOUND
}

/// The fewest distinct words of one secret a carrier must hold together,
/// each in a short form, for [`Needle::words`] to be found there.
pub const TOGETHER: usize = 3;

/// The chance that a word's form of `form` bytes is in a carrier of
/// `carrier` bytes: its [`chance`] in uniform bytes, or in a stream of M31
/// words (as four bytes or as varints, `form` bytes to a word) the chance
/// of a word's start equalling it, `(carrier/form)·2^-31`, whichever is
/// more.
pub fn word_chance(form: usize, carrier: usize) -> f64 {
    chance(form, carrier).max(carrier as f64 / form as f64 * (-31f64).exp2())
}

/// The chance that at least `together` of independent events, each of
/// chance `each`, come about together: the sum over each set of `together`
/// of them of their chances' product.
pub fn together(each: &[f64], together: usize) -> f64 {
    let mut sums = vec![0.0; together + 1];
    sums[0] = 1.0;
    for &chance in each {
        for held in (1..=together).rev() {
            sums[held] += sums[held - 1] * chance;
        }
    }
    sums[together]
}

/// A value a carrier must not hold, in each form it may take.
#[derive(Clone, Debug)]
pub struct Needle {
    pub kind: Kind,
    pub name: String,
    /// Searched in every carrier its kind reaches.
    forms: Vec<Vec<u8>>,
    /// Searched in the carriers that leave only: forms too short or too
    /// common to look for in a replica's own bytes.
    leaving: Vec<Vec<u8>>,
    /// The number it is, for a number's needle.
    pub(super) value: Option<u64>,
    /// For words found together ([`Needle::words`]): the word each of its
    /// forms is of.
    pub(super) joint: Option<Vec<usize>>,
}

/// How many distinct values `bytes` holds.
fn distinct(bytes: &[u8]) -> usize {
    bytes
        .iter()
        .collect::<std::collections::BTreeSet<_>>()
        .len()
}

/// `values` as `Debug` lists them, without the brackets.
fn listed<T: fmt::Display>(values: &[T]) -> Vec<u8> {
    values
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ")
        .into_bytes()
}

/// `value` as postcard's varint lays it out.
fn varint(mut value: u32, out: &mut Vec<u8>) {
    while value >= 0x80 {
        out.push((value as u8) | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}

impl Needle {
    /// `bytes`, as they are, in hex, and as a `Debug` list.
    pub fn bytes(kind: Kind, name: impl Into<String>, bytes: &[u8]) -> Option<Self> {
        if bytes.len() < SHORTEST || distinct(bytes) < DISTINCT {
            return None;
        }
        let lower = hex::encode(bytes);
        let upper = lower.to_uppercase();
        let mut leaving = Vec::new();
        if bytes.len() > 8 {
            leaving.push(lower.as_bytes()[..16].to_vec());
            leaving.push(upper.as_bytes()[..16].to_vec());
        }
        Some(Self {
            kind,
            name: name.into(),
            forms: vec![
                bytes.to_vec(),
                lower.into_bytes(),
                upper.into_bytes(),
                listed(bytes),
            ],
            leaving,
            value: None,
            joint: None,
        })
    }

    /// [`Needle::bytes`], and, when its eight little-endian words are M31
    /// limbs, their decimal list, their `M31(…)` list and their postcard
    /// varints.
    pub fn field(kind: Kind, name: impl Into<String>, bytes: &[u8; 32]) -> Option<Self> {
        let mut needle = Self::bytes(kind, name, bytes)?;
        let limbs: Vec<u32> = bytes
            .chunks_exact(4)
            .map(|word| u32::from_le_bytes(word.try_into().expect("four bytes")))
            .collect();
        if limbs.iter().all(|&limb| limb < M31) {
            let wrapped: Vec<String> = limbs.iter().map(|limb| format!("M31({limb})")).collect();
            let mut varints = Vec::new();
            for &limb in &limbs {
                varint(limb, &mut varints);
            }
            needle.forms.push(listed(&limbs));
            needle.forms.push(wrapped.join(", ").into_bytes());
            needle.forms.push(varints);
        }
        Some(needle)
    }

    /// `value`'s decimal digits, its `0x` hex, and its little- and
    /// big-endian bytes, as eight and as four, in the carriers that leave:
    /// each byte form of at least [`DISTINCT`] distinct bytes, as a plainer
    /// one (a small count's, a run of `0xff`'s) is in any binary carrier by
    /// chance.
    pub fn number(kind: Kind, name: impl Into<String>, value: u64) -> Self {
        let mut leaving = vec![
            value.to_string().into_bytes(),
            format!("{value:#x}").into_bytes(),
            format!("{value:#X}").into_bytes(),
        ];
        let mut binary = vec![value.to_le_bytes().to_vec(), value.to_be_bytes().to_vec()];
        if let Ok(value) = u32::try_from(value) {
            binary.push(value.to_le_bytes().to_vec());
            binary.push(value.to_be_bytes().to_vec());
        }
        leaving.extend(
            binary
                .into_iter()
                .filter(|bytes| distinct(bytes) >= DISTINCT),
        );
        Self {
            kind,
            name: name.into(),
            forms: Vec::new(),
            leaving,
            value: Some(value),
            joint: None,
        }
    }

    /// A row's value below [`ROW_FLOOR`]: its decimal digits and its `0x`
    /// hex, matched whole, in the carriers that leave.
    pub fn digits(kind: Kind, name: impl Into<String>, value: u64) -> Self {
        Self {
            kind,
            name: name.into(),
            forms: Vec::new(),
            leaving: vec![
                value.to_string().into_bytes(),
                format!("{value:#x}").into_bytes(),
                format!("{value:#X}").into_bytes(),
            ],
            value: Some(value),
            joint: None,
        }
    }

    /// A row's value of at least `floor`: [`Needle::number`] from
    /// [`ROW_FLOOR`] up, [`Needle::digits`] below it.
    fn row_value(kind: Kind, name: impl Into<String>, value: u64, floor: u64) -> Option<Self> {
        match value {
            value if value >= ROW_FLOOR => Some(Self::number(kind, name, value)),
            value if value >= floor => Some(Self::digits(kind, name, value)),
            _ => None,
        }
    }

    /// An M31 word of a digest: [`Needle::number`]'s forms and its postcard
    /// varint, in the carriers that leave; none for a word below
    /// [`SMALL_FLOOR`], whose digits any log holds by chance.
    pub fn word(kind: Kind, name: impl Into<String>, word: u32) -> Option<Self> {
        if u64::from(word) < SMALL_FLOOR {
            return None;
        }
        let mut needle = Self::number(kind, name, u64::from(word));
        let mut varint_form = Vec::new();
        varint(word, &mut varint_form);
        if distinct(&varint_form) >= DISTINCT {
            needle.leaving.push(varint_form);
        }
        Some(needle)
    }

    /// A secret's M31 words, found together: each word's little- and
    /// big-endian four bytes and its postcard varint, of at least
    /// [`DISTINCT`] distinct bytes, in the carriers that leave, however
    /// long; found where a carrier holds [`TOGETHER`] distinct words, their
    /// forms apart.
    pub fn words(kind: Kind, name: impl Into<String>, words: &[u32]) -> Self {
        let mut leaving = Vec::new();
        let mut of = Vec::new();
        for (at, &word) in words.iter().enumerate() {
            let mut varint_form = Vec::new();
            varint(word, &mut varint_form);
            for form in [
                word.to_le_bytes().to_vec(),
                word.to_be_bytes().to_vec(),
                varint_form,
            ] {
                if distinct(&form) >= DISTINCT {
                    leaving.push(form);
                    of.push(at);
                }
            }
        }
        Self {
            kind,
            name: name.into(),
            forms: Vec::new(),
            leaving,
            value: None,
            joint: Some(of),
        }
    }

    /// The chance its forms are in a carrier of `carrier` bytes by chance
    /// alone, where it is searched in all of them: a joint needle's, that
    /// [`TOGETHER`] of its words are ([`word_chance`], [`together`]).
    pub(super) fn chance(&self, reach: Reach, carrier: usize) -> f64 {
        let forms = self.forms(reach);
        match &self.joint {
            None => forms
                .filter(|form| searched(form.len(), carrier))
                .map(|form| chance(form.len(), carrier))
                .sum(),
            Some(of) => {
                let mut each = vec![0.0; of.iter().max().map_or(0, |&last| last + 1)];
                for (form, &word) in forms.zip(of) {
                    each[word] += word_chance(form.len(), carrier);
                }
                together(&each, TOGETHER)
            }
        }
    }

    /// A register file's values, in order: their little-endian bytes and
    /// their `Debug` list, and their hex in the carriers that leave.
    pub fn registers(name: impl Into<String>, values: &[u64]) -> Self {
        let bytes: Vec<u8> = values
            .iter()
            .flat_map(|value| value.to_le_bytes())
            .collect();
        Self {
            kind: Kind::Register,
            name: name.into(),
            forms: vec![bytes.clone(), listed(values)],
            leaving: vec![hex::encode(&bytes).into_bytes()],
            value: None,
            joint: None,
        }
    }

    /// A debug output's text, in the carriers that leave.
    pub fn text(kind: Kind, name: impl Into<String>, text: &str) -> Self {
        Self {
            kind,
            name: name.into(),
            forms: Vec::new(),
            leaving: vec![text.as_bytes().to_vec()],
            value: None,
            joint: None,
        }
    }

    /// Whether its kind is searched in a carrier of `reach`.
    pub(super) fn reaches(&self, reach: Reach) -> bool {
        reach != Reach::Role || self.kind.nowhere() || self.kind == Kind::Register
    }

    /// Its forms searched in a carrier of `reach`.
    pub(super) fn forms(&self, reach: Reach) -> impl Iterator<Item = &Vec<u8>> {
        let leaves = reach == Reach::Leaves;
        self.forms
            .iter()
            .chain(self.leaving.iter().filter(move |_| leaves))
    }
}

/// The needles of a run.
#[derive(Clone, Debug, Default)]
pub struct Needles(pub Vec<Needle>);

impl Needles {
    pub fn push(&mut self, needle: Option<Needle>) {
        self.0.extend(needle);
    }

    /// The needles of `kind` whose name holds `naming`.
    pub fn named<'a>(&'a self, kind: Kind, naming: &'a str) -> impl Iterator<Item = &'a Needle> {
        self.0
            .iter()
            .filter(move |needle| needle.kind == kind && needle.name.contains(naming))
    }

    /// What a statement's proof was built from ([`Internals`]): its node
    /// proofs, step counts and the gas its re-run had left, memory roots,
    /// registers and the wrap's randomness. A step count of a power of two
    /// is a class's budget, the kernel's public shape, and is not searched;
    /// nor one below 2^12, whose three or four digits no carrier past 128
    /// bytes is searched for ([`searched`]); nor a register below 2^24,
    /// whose digits a log line holds by chance, nor one the run's entry
    /// state holds.
    pub fn internals(&mut self, statement: &str, internals: &Internals) {
        for proof in &internals.proofs {
            let name = |what: &str| format!("{statement}: {}'s {what}", proof.name);
            for (tree, root) in proof.roots.iter().enumerate() {
                self.push(Needle::field(
                    Kind::NodeProof,
                    name(&format!("tree {tree}")),
                    root,
                ));
            }
            for (at, digest) in proof.digests.iter().enumerate() {
                self.push(Needle::field(
                    Kind::NodeProof,
                    name(&format!("digest {at}")),
                    digest,
                ));
            }
            // Three windows of its encoding: its start, middle and end.
            let encoding = &proof.encoding;
            let window = 64.min(encoding.len());
            for at in [0, encoding.len() / 2, encoding.len() - window] {
                let at = at.min(encoding.len() - window);
                self.push(Needle::bytes(
                    Kind::NodeProof,
                    name(&format!("encoding at {at}")),
                    &encoding[at..at + window],
                ));
            }
        }
        for &steps in internals.steps.iter().chain([&internals.run_steps]) {
            if !steps.is_power_of_two() && steps > 0xfff {
                self.0.push(Needle::number(
                    Kind::StepCount,
                    format!("{statement}: {steps} steps"),
                    steps,
                ));
            }
        }
        self.0.push(Needle::number(
            Kind::StepCount,
            format!("{statement}: the gas its re-run left"),
            vos_node_prover::RERUN_GAS.saturating_sub(internals.run_steps),
        ));
        for root in &internals.memory_roots {
            self.push(Needle::field(
                Kind::MemoryRoot,
                format!("{statement}: a memory root"),
                root,
            ));
        }
        for (at, (what, bytes)) in internals.wrap_randomness.iter().enumerate() {
            self.push(Needle::bytes(
                Kind::WrapRandomness,
                format!("{statement}: the wrap's {what} ({at})"),
                bytes,
            ));
        }
        let private = Internals::PRIVATE_REGISTERS;
        // The run's entry state is its program's: a value it holds (the
        // halt address, the stack's top) is public wherever it recurs.
        let entry = internals
            .registers
            .first()
            .map_or(&[][..], |registers| &registers[private.clone()]);
        for (boundary, registers) in internals.registers.iter().enumerate() {
            let file = &registers[private.clone()];
            self.0.push(Needle::registers(
                format!("{statement}: boundary {boundary}'s φ0..φ8"),
                file,
            ));
            for (index, &value) in file.iter().enumerate() {
                if value >= 1 << 24 && !entry.contains(&value) {
                    self.0.push(Needle::number(
                        Kind::Register,
                        format!("{statement}: boundary {boundary}'s φ{index}"),
                        value,
                    ));
                }
            }
        }
    }

    /// What `attest`'s record holds privately, its witness its kernel's
    /// `arguments` bytes and then, for a statement at a window's cut, the
    /// rows served: the rows' keys, values and salts and the cut's roots
    /// and paths, each part of its arguments that is not a public
    /// argument's encoding, and the plain and domain-prefixed hashes of
    /// each; a row's value that decodes as a number of at least `floor`
    /// is a number's needle too ([`ROW_FLOOR`], or [`SMALL_FLOOR`] in the
    /// run over small values). A rootless statement's witness is its
    /// arguments alone. Fails if the rows do not decode where the arguments
    /// end, or a rootless witness runs past them.
    pub fn attest(&mut self, statement: &str, attest: &Attest, arguments: usize, floor: u64) {
        let witness = &attest.witness_input;
        let (arguments, rows) = witness.split_at(arguments);
        let mut private: Vec<(String, Vec<u8>)> = vec![("the witness".into(), witness.clone())];
        if attest.window.is_none() {
            assert!(
                rows.is_empty(),
                "{statement}: a rootless witness past its arguments"
            );
        } else {
            let served = Served::decode_exact(rows)
                .unwrap_or_else(|| panic!("{statement}: no rows served after its arguments"));
            private.push(("the served rows".into(), rows.to_vec()));
            self.served(statement, &served, &mut private, floor);
        }
        for (at, part) in unpublished(arguments, &attest.public_args).enumerate() {
            let name = format!("argument part {at}");
            self.push(Needle::bytes(
                Kind::ServedRow,
                format!("{statement}: {name}"),
                part,
            ));
            private.push((name, part.to_vec()));
        }
        self.hashes(statement, private);
    }

    /// The needles of the rows `served` for `statement`, each row's value
    /// pushed onto `private` to be hashed.
    fn served(
        &mut self,
        statement: &str,
        served: &Served,
        private: &mut Vec<(String, Vec<u8>)>,
        floor: u64,
    ) {
        let cut = [
            ("the agent's root at the cut", served.agent_root.to_vec()),
            ("the representative's root", served.rep_root.to_vec()),
            ("the representative's salt", served.rep_salt.to_vec()),
            ("the space path", served.space_path.clone()),
            ("the rows' proof", served.rows_proof.clone()),
        ];
        for (what, bytes) in cut {
            self.push(Needle::bytes(
                Kind::ServedRow,
                format!("{statement}: {what}"),
                &bytes,
            ));
        }
        for (row, (key, value)) in served.rows.iter().enumerate() {
            self.push(Needle::bytes(
                Kind::ServedRow,
                format!("{statement}: row {row}'s key"),
                key,
            ));
            let Some((salt, value)) = value else {
                continue;
            };
            self.push(Needle::bytes(
                Kind::ServedRow,
                format!("{statement}: row {row}'s salt"),
                salt,
            ));
            let name = format!("{statement}: row {row}'s value");
            match u64::decode_exact(value) {
                Some(number) => {
                    if number >= ROW_FLOOR {
                        self.push(Needle::bytes(Kind::ServedRow, &name, value));
                    }
                    self.push(Needle::row_value(Kind::ServedRow, &name, number, floor));
                }
                None => self.push(Needle::bytes(Kind::ServedRow, &name, value)),
            }
            private.push((format!("row {row}'s value"), value.clone()));
        }
    }

    /// Every value `run` wrote to its rows, served or not, each of at
    /// least `floor` a number's needle: a row's value leaves the role only
    /// as a statement's output does.
    pub fn written(&mut self, run: &str, values: impl IntoIterator<Item = u64>, floor: u64) {
        for value in values {
            self.push(Needle::row_value(
                Kind::ServedRow,
                format!("{run}: the written value {value}"),
                value,
                floor,
            ));
        }
    }

    /// The plain and domain-prefixed hashes of each of `private`.
    fn hashes(&mut self, statement: &str, private: Vec<(String, Vec<u8>)>) {
        for (what, bytes) in private {
            let mut hashes = vec![
                (
                    "BLAKE2b-256".to_string(),
                    vos_agent_abi::vos_anchor::blake2b_256(&[&bytes]),
                ),
                ("BLAKE3".to_string(), *blake3::hash(&bytes).as_bytes()),
            ];
            for domain in DOMAINS {
                let named = String::from_utf8_lossy(domain);
                hashes.push((
                    format!("BLAKE2b-256 under {named}"),
                    vos_agent_abi::vos_anchor::blake2b_256(&[domain, &bytes]),
                ));
            }
            for (hash, digest) in hashes {
                self.push(Needle::bytes(
                    Kind::PrivateHash,
                    format!("{statement}: {hash} of {what}"),
                    &digest,
                ));
            }
        }
    }

    /// The debug outputs' markers ([`DEBUG_OUTPUTS`]).
    pub fn debug_outputs(&mut self) {
        for marker in DEBUG_OUTPUTS {
            self.0.push(Needle::text(
                Kind::DebugOutput,
                format!("the debug output {marker:?}"),
                marker,
            ));
        }
    }
}

/// The runs of `arguments` no stretch of `public`, the public arguments'
/// encodings, covers: `public` matched against the arguments in turn, the
/// longest stretch found first, at least [`SHORTEST`] bytes at a time (or
/// all that is left of it, when less).
fn unpublished<'a>(arguments: &'a [u8], public: &[u8]) -> impl Iterator<Item = &'a [u8]> {
    let mut covered = vec![false; arguments.len()];
    // Each suffix of the public bytes that is found in the arguments, the
    // longest first, marks what it covers.
    let mut from = 0;
    while from < public.len() {
        let rest = &public[from..];
        let found = (SHORTEST.min(rest.len())..=rest.len())
            .rev()
            .find_map(|len| {
                arguments
                    .windows(len)
                    .position(|window| window == &rest[..len])
                    .map(|at| (at, len))
            });
        match found {
            Some((at, len)) => {
                covered[at..at + len]
                    .iter_mut()
                    .for_each(|byte| *byte = true);
                from += len;
            }
            None => from += 1,
        }
    }
    let mut parts = Vec::new();
    let mut start = None;
    for (at, &is_covered) in covered.iter().chain([&true]).enumerate() {
        match (is_covered, start) {
            (false, None) => start = Some(at),
            (true, Some(begun)) => {
                parts.push(&arguments[begun..at]);
                start = None;
            }
            _ => {}
        }
    }
    parts.into_iter()
}
