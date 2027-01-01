//! A home's code: what a device needs to claim at a home, in one line its
//! operator publishes and an app ships, scans or takes pasted.
//!
//! [`HOME_CODE`], then upper-case hexadecimal, all in a QR code's
//! alphanumeric set, of the space ‖ the handle ‖ the home's agent ‖ its
//! identity ‖ `Homes`' instance ‖ the credential chip's ‖ the onions' count
//! ‖ each onion's key and SSH host key: 32-byte keys, the three ids
//! big-endian `u32`s, the count one byte.
//!
//! It holds no secret, and no terms: a device asks the home for its open
//! claim's terms when it claims.

use std::fmt;
use std::str::FromStr;

use vos_agent_abi::ids::InstanceId;
use vos_credentials::wire::Onion;

use super::KnownHome;
use crate::home::Home;
use crate::route::usable_onions;

/// The code's prefix, its layout's number in it.
pub const HOME_CODE: &str = "VOSHOME1:";

impl fmt::Display for KnownHome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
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
        f.write_str(HOME_CODE)?;
        for byte in bytes {
            write!(f, "{byte:02X}")?;
        }
        Ok(())
    }
}

/// The text is no home's code: another prefix, a digit missing or of no
/// hexadecimal, or an onion set that is empty, over its most or repeating a
/// key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NotAHomeCode;

impl fmt::Display for NotAHomeCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("not a home's code")
    }
}

impl std::error::Error for NotAHomeCode {}

impl FromStr for KnownHome {
    type Err = NotAHomeCode;

    /// The home `text` names, its case and white space ignored.
    fn from_str(text: &str) -> Result<Self, NotAHomeCode> {
        read(text).ok_or(NotAHomeCode)
    }
}

fn read(text: &str) -> Option<KnownHome> {
    let text: String = text
        .split_whitespace()
        .collect::<String>()
        .to_ascii_uppercase();
    let digits: Vec<u8> = text
        .strip_prefix(HOME_CODE)?
        .chars()
        .map(|digit| digit.to_digit(16).map(|value| value as u8))
        .collect::<Option<_>>()?;
    if !digits.len().is_multiple_of(2) {
        return None;
    }
    let bytes: Vec<u8> = digits
        .chunks(2)
        .map(|pair| pair[0] << 4 | pair[1])
        .collect();
    let mut rest = bytes.as_slice();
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
    (rest.is_empty() && usable_onions(&onions)).then_some(KnownHome { home, onions })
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

    /// A code shipped in an app reads in every later build: its layout is
    /// pinned.
    #[test]
    fn a_code_reads_back_as_the_home_it_names() {
        let known = home(&[0x4d]);
        let code = known.to_string();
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
        ];
        assert_eq!(code, laid_out.concat());
        assert_eq!(code.parse(), Ok(known.clone()));
        let pasted = format!("  {}\n{}\n", &code.to_lowercase()[..80], &code[80..]);
        assert_eq!(pasted.parse(), Ok(known), "in any case, across lines");
        let two = home(&[0x4d, 0x4e]);
        assert_eq!(two.to_string().parse(), Ok(two));
    }

    #[test]
    fn a_text_that_is_no_code_is_refused() {
        let code = home(&[0x4d]).to_string();
        let onions = |keys: std::ops::Range<u8>| home(&keys.collect::<Vec<_>>()).to_string();
        assert!(onions(0..16).parse::<KnownHome>().is_ok());
        for text in [
            "",
            HOME_CODE,
            &code[HOME_CODE.len()..],
            &code[..code.len() - 1],
            &code[..code.len() - 2],
            &format!("{code}00"),
            &code.replace('A', "G"),
            &code.replace("HOME1", "HOME2"),
            &code.replace('A', "é"),
            &onions(0..0),
            &onions(0..17),
            &home(&[7, 7]).to_string(),
        ] {
            assert_eq!(text.parse::<KnownHome>(), Err(NotAHomeCode), "{text}");
        }
    }
}
