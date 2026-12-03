//! The carriers of a run and the search: every needle of a kind a carrier's
//! reach admits, in one Aho–Corasick pass over each carrier, each in the
//! forms [`searched`] there; a secret's words ([`Needle::words`]) where
//! [`TOGETHER`] of them are.

use std::fmt;

use super::{Kind, Needles, RATE, Reach, TOGETHER, searched};
#[cfg(doc)]
use super::{Needle, chance, together};

/// A carrier's bytes.
#[derive(Clone, Debug)]
pub struct Carrier {
    pub name: String,
    pub reach: Reach,
    pub bytes: Vec<u8>,
    /// The numbers it holds as public: a number's needle of one of these
    /// values is not searched in it.
    pub public: Vec<u64>,
}

/// A needle found in a carrier.
#[derive(Clone, Debug)]
pub struct Finding {
    pub kind: Kind,
    pub needle: String,
    pub carrier: String,
    pub at: usize,
    /// The form found: 0 its bytes, then hex, `Debug`, or a number's forms.
    pub form: usize,
    /// The carrier's bytes around it, as text.
    pub context: String,
}

impl fmt::Display for Finding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{:?} {} in {} at byte {} (form {}): {:?}",
            self.kind, self.needle, self.carrier, self.at, self.form, self.context
        )
    }
}

/// The carriers of a run, searched for its needles.
#[derive(Default)]
pub struct Audit {
    pub carriers: Vec<Carrier>,
    pub needles: Needles,
}

impl Audit {
    /// Add a carrier's bytes; an empty one is kept, so the report counts
    /// it.
    pub fn carrier(&mut self, name: impl Into<String>, reach: Reach, bytes: Vec<u8>) {
        self.carrier_except(name, reach, bytes, &[]);
    }

    /// [`Audit::carrier`], whose bytes hold each of `public` as a public
    /// number (a venue's layout constants, its clock): a number's needle of
    /// one of those values is not searched in it, and still is in every
    /// other carrier.
    pub fn carrier_except(
        &mut self,
        name: impl Into<String>,
        reach: Reach,
        bytes: Vec<u8>,
        public: &[u64],
    ) {
        self.carriers.push(Carrier {
            name: name.into(),
            reach,
            bytes,
            public: public.to_vec(),
        });
    }

    /// Every needle found in a carrier its kind reaches: the first place
    /// of each, in one pass over each carrier.
    pub fn findings(&self) -> Vec<Finding> {
        let mut findings = Vec::new();
        for reach in [Reach::Leaves, Reach::Recorded, Reach::Role] {
            let mut patterns: Vec<&[u8]> = Vec::new();
            let mut of: Vec<(usize, usize)> = Vec::new();
            for (index, needle) in self.needles.0.iter().enumerate() {
                if !needle.reaches(reach) {
                    continue;
                }
                for (form, bytes) in needle.forms(reach).enumerate() {
                    patterns.push(bytes);
                    of.push((index, form));
                }
            }
            if patterns.is_empty() {
                continue;
            }
            let automaton = aho_corasick::AhoCorasick::new(&patterns).expect("the needles");
            for carrier in self
                .carriers
                .iter()
                .filter(|carrier| carrier.reach == reach)
            {
                let mut found = vec![false; self.needles.0.len()];
                // Each joint needle's words found so far, each by its place.
                let mut held: Vec<Vec<(usize, usize, usize)>> =
                    vec![Vec::new(); self.needles.0.len()];
                for hit in automaton.find_overlapping_iter(&carrier.bytes) {
                    let (index, form) = of[hit.pattern().as_usize()];
                    let needle = &self.needles.0[index];
                    if found[index] {
                        continue;
                    }
                    if let Some(words) = &needle.joint {
                        let word = words[form];
                        let held = &mut held[index];
                        if held.iter().any(|&(other, start, end)| {
                            other == word || (hit.start() < end && start < hit.end())
                        }) {
                            continue;
                        }
                        held.push((word, hit.start(), hit.end()));
                        if held.len() < TOGETHER {
                            continue;
                        }
                    } else if !searched(hit.len(), carrier.bytes.len())
                        || !whole(&carrier.bytes, hit.start(), hit.len())
                        || needle
                            .value
                            .is_some_and(|value| carrier.public.contains(&value))
                    {
                        continue;
                    }
                    found[index] = true;
                    findings.push(Finding {
                        kind: needle.kind,
                        needle: needle.name.clone(),
                        carrier: carrier.name.clone(),
                        at: hit.start(),
                        form,
                        context: context(&carrier.bytes, hit.start(), hit.end()),
                    });
                }
            }
        }
        findings
    }

    /// The chance of any finding by chance alone: each needle's in each
    /// carrier it reaches ([`chance`], [`together`]), summed.
    pub fn chance(&self) -> f64 {
        self.carriers
            .iter()
            .flat_map(|carrier| {
                self.needles
                    .0
                    .iter()
                    .filter(|needle| needle.reaches(carrier.reach))
                    .map(|needle| needle.chance(carrier.reach, carrier.bytes.len()))
            })
            .sum()
    }

    /// What was searched: each carrier's reach and size, the needles by
    /// kind, and the chance of a finding by chance alone.
    pub fn summary(&self) -> String {
        let mut out = String::new();
        for carrier in &self.carriers {
            out += &format!(
                "{:?} {}: {} bytes\n",
                carrier.reach,
                carrier.name,
                carrier.bytes.len()
            );
        }
        let mut kinds: Vec<Kind> = self.needles.0.iter().map(|needle| needle.kind).collect();
        kinds.sort();
        kinds.dedup();
        for kind in kinds {
            let count = self
                .needles
                .0
                .iter()
                .filter(|needle| needle.kind == kind)
                .count();
            out += &format!("{kind:?}: {count} needles\n");
        }
        out += &format!(
            "the chance of a finding by chance, for uniform bytes: 2^{:.1}\n",
            self.chance().log2()
        );
        out
    }

    /// Fails unless the run made needles of each of `kinds`, and each
    /// needle, put in a carrier that leaves in each of its forms, is found
    /// there in each, and is searched in some carrier of the run in some
    /// form: a run whose needles could not be found would pass the audit
    /// for nothing.
    pub fn assert_searchable(&self, kinds: &[Kind]) {
        for kind in kinds {
            assert!(
                self.needles.0.iter().any(|needle| needle.kind == *kind),
                "no {kind:?} needle"
            );
        }
        for needle in &self.needles.0 {
            let mut forms = 0;
            for (index, form) in needle.forms(Reach::Leaves).enumerate() {
                let mut bytes = [b" ", &form[..], b" "].concat();
                // A joint needle's form beside the first forms of as many
                // other words as it is found with.
                if let Some(words) = &needle.joint {
                    let mut with = vec![words[index]];
                    for (other, &word) in needle.forms(Reach::Leaves).zip(words) {
                        if with.len() < TOGETHER && !with.contains(&word) {
                            with.push(word);
                            bytes.extend([&other[..], b" "].concat());
                        }
                    }
                }
                let mut planted = Audit::default();
                planted.carrier("planted", Reach::Leaves, bytes);
                planted.needles.0.push(needle.clone());
                assert_eq!(
                    planted.findings().len(),
                    1,
                    "{} is not found in its form {index}",
                    needle.name
                );
                forms += 1;
            }
            assert!(forms > 0, "{} has no form", needle.name);
            assert!(
                self.carriers.iter().any(|carrier| {
                    needle.reaches(carrier.reach)
                        && needle.forms(carrier.reach).any(|form| {
                            needle.joint.is_some() || searched(form.len(), carrier.bytes.len())
                        })
                }),
                "{} is searched in no carrier of the run",
                needle.name
            );
        }
    }

    /// Fails unless `canary`, put through one of the run's capture paths,
    /// is in a carrier whose name starts with `carrier`: a capture that
    /// missed its path would pass the audit for nothing.
    pub fn assert_captured(&self, carrier: &str, canary: &[u8]) {
        let held = self.carriers.iter().any(|held| {
            held.name.starts_with(carrier)
                && held
                    .bytes
                    .windows(canary.len())
                    .any(|window| window == canary)
        });
        assert!(
            held,
            "the canary {:?} is in no carrier named {carrier:?}",
            String::from_utf8_lossy(canary)
        );
    }

    /// Fails, naming each finding, unless no carrier holds a needle; and
    /// unless the chance of a finding by chance alone is at most [`RATE`].
    pub fn assert_clean(&self) {
        let chance = self.chance();
        assert!(
            chance <= RATE,
            "a finding by chance has a chance of 2^{:.1}, over 2^{}",
            chance.log2(),
            RATE.log2()
        );
        let findings = self.findings();
        assert!(
            findings.is_empty(),
            "{} needles found:\n{}",
            findings.len(),
            findings
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join("\n")
        );
    }
}

/// The bytes of a line's length around `start..end`, as text.
fn context(bytes: &[u8], start: usize, end: usize) -> String {
    let from = start.saturating_sub(160);
    let to = (end + 160).min(bytes.len());
    String::from_utf8_lossy(&bytes[from..to]).into_owned()
}

/// Whether the match of `len` bytes at `at` is a whole run of digits in
/// `haystack`, or no run of digits at all; and a number's `0x` hex, whole:
/// no hex digit follows it.
fn whole(haystack: &[u8], at: usize, len: usize) -> bool {
    let matched = &haystack[at..at + len];
    let after = haystack.get(at + len);
    if matched.len() > 2
        && matches!(&matched[..2], b"0x" | b"0X")
        && matched[2..].iter().all(u8::is_ascii_hexdigit)
    {
        return after.is_none_or(|b| !b.is_ascii_hexdigit());
    }
    let digits = matched.iter().all(u8::is_ascii_digit);
    !digits
        || (haystack
            .get(at.wrapping_sub(1))
            .is_none_or(|b| !b.is_ascii_digit())
            && after.is_none_or(|b| !b.is_ascii_digit()))
}
