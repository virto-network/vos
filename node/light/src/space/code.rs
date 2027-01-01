//! A home's code: what a device needs to claim at a home, in one line its
//! operator publishes and an app ships, scans or takes pasted.
//!
//! [`HOME_CODE`], then the bytes below in upper-case hexadecimal, all in a
//! QR code's alphanumeric set. Numbers are big-endian.
//!
//! | at | bytes | what |
//! |---|---|---|
//! | 0 | 32 | the space's id |
//! | 32 | 32 | its handle |
//! | 64 | 4 | the home's agent |
//! | 68 | 32 | that agent's identity |
//! | 100 | 4 | the instance of `Homes` |
//! | 104 | 4 | the instance of the credential chip |
//! | 108 | 1 | the onions' count, *n*: 1 to 16 |
//! | 109 | 64 × *n* | each onion's key, then its SSH host key |
//! | 109 + 64 × *n* | 4 | the checksum |
//!
//! The checksum is the first 4 bytes of the BLAKE2b-256 digest of the
//! prefix's nine ASCII bytes and every byte before it. It tells a mistyped
//! or truncated code, and is no signature.
//!
//! Reading ignores case and white space. A code holds no secret, and no
//! terms: a device asks the home for its open claim's terms when it claims.
//! A layout once published never changes: another one takes the next number.

use std::fmt::{self, Write as _};

use vos_agent_abi::ids::InstanceId;
use vos_credentials::wire::{MAX_ONIONS, Onion};

use super::KnownHome;
use crate::home::Home;
use crate::route::usable_onions;

/// The code's prefix, its layout's number in it.
pub const HOME_CODE: &str = "VOSHOME1:";

/// What every layout's prefix starts with, before its number.
const NAME: &str = "VOSHOME";

/// The checksum's bytes.
const CHECKSUM: usize = 4;

/// Why a text is no home's code, or a home has none.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HomeCodeError {
    /// The text is something else.
    NotACode,
    /// A code of a later layout: a later build of the app reads it.
    Later,
    /// A home's code mistyped or cut short: its checksum is not its own.
    Mistyped,
    /// The onions are none, over [`MAX_ONIONS`], or name one key twice.
    Onions,
}

impl fmt::Display for HomeCodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotACode => f.write_str("not a home's code"),
            Self::Later => f.write_str("a home's code of a later version: update the app"),
            Self::Mistyped => f.write_str("a home's code mistyped or cut short"),
            Self::Onions => write!(f, "a home's code names 1 to {MAX_ONIONS} onions, each once"),
        }
    }
}

impl std::error::Error for HomeCodeError {}

impl KnownHome {
    /// The home's code. Refused, [`HomeCodeError::Onions`]: an onion set no
    /// device could take.
    pub fn code(&self) -> Result<String, HomeCodeError> {
        if !usable_onions(&self.onions) {
            return Err(HomeCodeError::Onions);
        }
        let Home {
            space,
            handle,
            agent,
            identity,
            homes,
            credentials,
        } = &self.home;
        let mut bytes = Vec::new();
        bytes.extend(space);
        bytes.extend(handle);
        bytes.extend(agent.to_be_bytes());
        bytes.extend(identity);
        bytes.extend(homes.0.to_be_bytes());
        bytes.extend(credentials.0.to_be_bytes());
        bytes.push(self.onions.len() as u8);
        for onion in &self.onions {
            bytes.extend(onion.key);
            bytes.extend(onion.ssh_host_key);
        }
        bytes.extend(checksum(&bytes));
        let mut code = String::from(HOME_CODE);
        for byte in bytes {
            write!(code, "{byte:02X}").expect("a string");
        }
        Ok(code)
    }

    /// The home the code `text` names, its case and white space ignored.
    pub fn from_code(text: &str) -> Result<Self, HomeCodeError> {
        let text: String = text
            .split_whitespace()
            .collect::<String>()
            .to_ascii_uppercase();
        let Some(digits) = text.strip_prefix(HOME_CODE) else {
            return Err(if later(&text) {
                HomeCodeError::Later
            } else {
                HomeCodeError::NotACode
            });
        };
        let bytes = unhex(digits).ok_or(HomeCodeError::Mistyped)?;
        let (named, sum) = bytes
            .split_last_chunk::<CHECKSUM>()
            .ok_or(HomeCodeError::Mistyped)?;
        if *sum != checksum(named) {
            return Err(HomeCodeError::Mistyped);
        }
        let known = laid_out(named).ok_or(HomeCodeError::NotACode)?;
        if !usable_onions(&known.onions) {
            return Err(HomeCodeError::Onions);
        }
        Ok(known)
    }
}

fn checksum(named: &[u8]) -> [u8; CHECKSUM] {
    let digest = crate::hash(HOME_CODE.as_bytes(), &[named]);
    *digest.first_chunk().expect("32 bytes")
}

/// Whether `text` is prefixed as a layout after this one.
fn later(text: &str) -> bool {
    text.strip_prefix(NAME)
        .and_then(|rest| rest.split_once(':'))
        .is_some_and(|(number, _)| {
            number.bytes().all(|digit| digit.is_ascii_digit())
                && !number.is_empty()
                && !number.starts_with('0')
        })
}

fn unhex(digits: &str) -> Option<Vec<u8>> {
    let digits: Vec<u8> = digits
        .chars()
        .map(|digit| digit.to_digit(16).map(|value| value as u8))
        .collect::<Option<_>>()?;
    digits
        .chunks(2)
        .map(|pair| Some(*pair.first()? << 4 | *pair.get(1)?))
        .collect()
}

/// The home `bytes` lay out, and nothing after it.
fn laid_out(bytes: &[u8]) -> Option<KnownHome> {
    let mut rest = bytes;
    let home = Home {
        space: take(&mut rest)?,
        handle: take(&mut rest)?,
        agent: u32::from_be_bytes(take(&mut rest)?),
        identity: take(&mut rest)?,
        homes: InstanceId(u32::from_be_bytes(take(&mut rest)?)),
        credentials: InstanceId(u32::from_be_bytes(take(&mut rest)?)),
    };
    let [count] = take(&mut rest)?;
    let onions = (0..count)
        .map(|_| {
            Some(Onion {
                key: take(&mut rest)?,
                ssh_host_key: take(&mut rest)?,
            })
        })
        .collect::<Option<Vec<_>>>()?;
    rest.is_empty().then_some(KnownHome { home, onions })
}

/// The next `N` bytes of `rest`.
fn take<const N: usize>(rest: &mut &[u8]) -> Option<[u8; N]> {
    let (taken, left) = rest.split_first_chunk::<N>()?;
    *rest = left;
    Some(*taken)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn home(onions: &[u8]) -> KnownHome {
        KnownHome {
            home: Home {
                space: [0x1a; 32],
                handle: [0x2b; 32],
                agent: 0x0100_0002,
                identity: [0x3c; 32],
                homes: InstanceId(3),
                credentials: InstanceId(9),
            },
            onions: onions
                .iter()
                .map(|key| Onion {
                    key: [*key; 32],
                    ssh_host_key: [0x5e; 32],
                })
                .collect(),
        }
    }

    /// `named`, laid out as anything, under its own checksum.
    fn summed(named: &[u8]) -> String {
        let bytes = named.iter().copied().chain(checksum(named));
        let digits: String = bytes.map(|byte| format!("{byte:02X}")).collect();
        format!("{HOME_CODE}{digits}")
    }

    /// A code shipped in an app reads in every later build: its layout is
    /// pinned.
    #[test]
    fn a_code_reads_back_as_the_home_it_names() {
        let known = home(&[0x4d]);
        let code = known.code().unwrap();
        let laid_out = [
            "VOSHOME1:",
            &"1A".repeat(32),
            &"2B".repeat(32),
            "01000002",
            &"3C".repeat(32),
            "00000003",
            "00000009",
            "01",
            &"4D".repeat(32),
            &"5E".repeat(32),
            "7ACE3621",
        ];
        assert_eq!(code, laid_out.concat());
        assert_eq!(KnownHome::from_code(&code), Ok(known.clone()));
        let pasted = format!("  {}\n{}\n", &code.to_lowercase()[..80], &code[80..]);
        assert_eq!(
            KnownHome::from_code(&pasted),
            Ok(known),
            "in any case, across lines"
        );
        let most = home(&(0..MAX_ONIONS as u8).collect::<Vec<_>>());
        assert_eq!(KnownHome::from_code(&most.code().unwrap()), Ok(most));
    }

    /// The operator's guide shows the same home's code.
    #[test]
    fn the_guides_example_is_a_code() {
        let guide = include_str!("../../../../docs/founding-a-home.md");
        let (_, after) = guide.split_once("```text\nVOSHOME1:").expect("the example");
        let (digits, _) = after.split_once("```").expect("its end");
        let example = format!("{HOME_CODE}{digits}");
        assert_eq!(KnownHome::from_code(&example), Ok(home(&[0x4d])));
    }

    #[test]
    fn a_text_that_is_no_code_says_why() {
        use HomeCodeError::{Later, Mistyped, NotACode, Onions};
        let code = home(&[0x4d]).code().unwrap();
        let digits = &code[HOME_CODE.len()..];
        for (text, why) in [
            ("", NotACode),
            (digits, NotACode),
            ("VOSHOME", NotACode),
            (&code.replace("HOME1", "HOME"), NotACode),
            (&code.replace("HOME1", "HOME0"), NotACode),
            (&code.replace("HOME1", "HOME1A"), NotACode),
            (&code.replace("HOME1", "HOME2"), Later),
            ("voshome12:anything", Later),
            (HOME_CODE, Mistyped),
            (&code.replace('A', "G"), Mistyped),
            (&code.replace('A', "é"), Mistyped),
            (&format!("{code}00"), Mistyped),
            (&summed(&[7; 20]), NotACode),
        ] {
            assert_eq!(KnownHome::from_code(text), Err(why), "{text}");
        }
        for end in HOME_CODE.len()..code.len() {
            assert_eq!(KnownHome::from_code(&code[..end]), Err(Mistyped), "{end}");
            let mut mistyped = code.clone();
            let other = if code[end..].starts_with('7') {
                "8"
            } else {
                "7"
            };
            mistyped.replace_range(end..=end, other);
            assert_eq!(KnownHome::from_code(&mistyped), Err(Mistyped), "{end}");
        }

        let seventeen: Vec<u8> = (0..17).collect();
        for onions in [&[][..], &[7, 7], &seventeen] {
            assert_eq!(home(onions).code(), Err(Onions));
        }
        let mut none = [0; 109];
        assert_eq!(KnownHome::from_code(&summed(&none)), Err(Onions));
        none[108] = 1;
        assert_eq!(KnownHome::from_code(&summed(&none)), Err(NotACode));
    }
}
