//! The home's file (`vos-keeper --config`), in TOML: what the home is to
//! be, its nodes and the operator's key. An unknown key is refused; a
//! relative path is taken from the file's directory.
//! `docs/founding-a-home.md` describes each value.

use std::fmt;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use ed25519_dalek::SigningKey;
use serde::{Deserialize, Deserializer, de};
use vos_agent_abi::ids::{AgentId, InstanceId};
use vos_credentials::wire::Onion;
use vos_node::client::Target;
use vos_node::tls::Trust;
use vos_personal::wire::{PERSONAL, Policy};

use crate::{Founding, Home, Keeper, Live, Opening, Packages};

/// A length of time, in milliseconds; in the file, a whole number and its
/// unit: `"90s"`, `"10m"`, `"72h"`, `"7d"`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Span(pub u64);

/// The units, the longest first, in milliseconds.
const UNITS: [(&str, u64); 5] = [
    ("d", 86_400_000),
    ("h", 3_600_000),
    ("m", 60_000),
    ("s", 1_000),
    ("ms", 1),
];

impl fmt::Display for Span {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (unit, length) = UNITS
            .into_iter()
            .find(|(_, length)| self.0 != 0 && self.0.is_multiple_of(*length))
            .unwrap_or(("s", 1_000));
        write!(f, "{}{unit}", self.0 / length)
    }
}

impl FromStr for Span {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, String> {
        let digits = text.trim_end_matches(|c: char| !c.is_ascii_digit());
        let unit = &text[digits.len()..];
        UNITS
            .into_iter()
            .find(|(name, _)| *name == unit)
            .and_then(|(_, length)| digits.parse::<u64>().ok()?.checked_mul(length))
            .map(Span)
            .ok_or_else(|| {
                format!("{text:?} is no length of time: a whole number and s, m, h or d")
            })
    }
}

impl<'de> Deserialize<'de> for Span {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        parsed(deserializer)
    }
}

impl From<u64> for Span {
    fn from(ms: u64) -> Self {
        Span(ms)
    }
}

impl From<Span> for u64 {
    fn from(span: Span) -> Self {
        span.0
    }
}

/// A 32-byte key, in hex in the file.
#[derive(Clone, Copy, Debug)]
struct Key([u8; 32]);

impl FromStr for Key {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, String> {
        hex::decode(text.trim())
            .ok()
            .and_then(|bytes| bytes.try_into().ok())
            .map(Key)
            .ok_or_else(|| "not 32 bytes of hex".into())
    }
}

impl<'de> Deserialize<'de> for Key {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        parsed(deserializer)
    }
}

fn parsed<'de, T: FromStr<Err = String>, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<T, D::Error> {
    String::deserialize(deserializer)?
        .parse()
        .map_err(de::Error::custom)
}

/// The key in `path`, its seed in hex as a node's `operator.key`. A file its
/// group or others may read or write is refused, as the gateway refuses its
/// own.
pub fn key_file(path: &Path) -> Result<SigningKey, String> {
    use std::os::unix::fs::PermissionsExt;
    let at = |error: String| format!("{}: {error}", path.display());
    let text = std::fs::read_to_string(path).map_err(|error| at(error.to_string()))?;
    let mode = std::fs::metadata(path)
        .map_err(|error| at(error.to_string()))?
        .permissions()
        .mode();
    if mode & 0o077 != 0 {
        return Err(at(format!(
            "a key file its group or others may read (mode {:o}): chmod 600 it",
            mode & 0o777
        )));
    }
    let Key(seed) = text.parse().map_err(at)?;
    Ok(SigningKey::from_bytes(&seed))
}

/// The policy's keys: each [`Policy`] field under its name in the file, as
/// the type the file gives it in.
macro_rules! policy {
    ($($key:ident: $kind:ty => $field:ident,)*) => {
        #[derive(Debug, Default, Deserialize)]
        #[serde(deny_unknown_fields)]
        struct PolicyFile {
            $($key: Option<$kind>,)*
        }

        impl PolicyFile {
            /// The policy, `Policy::DEFAULT` where the file names nothing.
            fn policy(&self) -> Policy {
                Policy {
                    $($field: self.$key.map_or(Policy::DEFAULT.$field, Into::into),)*
                }
            }
        }

        /// Each value `wanted` gives otherwise than `held`, by its key.
        pub(crate) fn policy_differences(held: &Policy, wanted: &Policy) -> Vec<String> {
            let mut differences = Vec::new();
            $(if held.$field != wanted.$field {
                differences.push(format!(
                    "{}: {} at the home, {} in the file",
                    stringify!($key),
                    <$kind>::from(held.$field),
                    <$kind>::from(wanted.$field),
                ));
            })*
            differences
        }
    };
}

policy! {
    operation_delay: Span => operation_delay_ms,
    kit_delay: Span => kit_delay_ms,
    probation: Span => probation_ms,
    seasoning: Span => seasoning_ms,
    confirm_window: Span => confirm_window_ms,
    lease: Span => lease_ms,
    bytes_new: u64 => bytes_new,
    bytes_full: u64 => bytes_full,
    envelopes_per_day: u32 => envelopes_per_day,
    commits_per_day: u32 => commits_per_day,
    kit_operations_per_day: u32 => kit_operations_per_day,
    inbox_items: u32 => inbox_items,
    inbox_item_bytes: u32 => inbox_item_bytes,
    inbox_ttl: Span => inbox_ttl_ms,
    slot_ttl: Span => slot_ttl_ms,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct NodeFile {
    /// `unix:<path>`, `quic://host:port`, or a loopback gateway's
    /// `http://` address.
    address: String,
    /// The node's key, which `quic://` pins.
    key: Option<Key>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct OnionFile {
    key: Key,
    ssh_host_key: Key,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct OpenFile {
    difficulty: u8,
    cap: u32,
    period: Span,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PoolFile {
    size: u32,
    /// Every node listed, if none is named.
    replicas: Option<Vec<u8>>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, default)]
struct InstancesFile {
    credentials: u32,
    homes: u32,
}

impl Default for InstancesFile {
    fn default() -> Self {
        Self {
            credentials: 9,
            homes: 3,
        }
    }
}

/// A home's file.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HomeFile {
    /// The operator key's file.
    key: PathBuf,
    /// The file of the key the nodes are reached over QUIC under; the
    /// operator key's, if none is named.
    api_key: Option<PathBuf>,
    /// The home's agent.
    agent: u32,
    /// The directory of the chips' packages.
    programs: PathBuf,
    handle: Option<Key>,
    /// The home's nodes, in the order of their numbers from 1.
    node: Vec<NodeFile>,
    onion: Vec<OnionFile>,
    open: OpenFile,
    pool: PoolFile,
    #[serde(default)]
    policy: PolicyFile,
    #[serde(default)]
    instances: InstancesFile,
    /// The file's directory.
    #[serde(skip)]
    directory: PathBuf,
}

impl HomeFile {
    pub fn read(path: &Path) -> Result<Self, String> {
        let at = |error: String| format!("{}: {error}", path.display());
        let text = std::fs::read_to_string(path).map_err(|error| at(error.to_string()))?;
        let directory = path.parent().unwrap_or(Path::new(""));
        Self::parse(&text, directory).map_err(at)
    }

    /// The file holding `text`, in `directory`. Refused: replicas that are
    /// none, repeated, or of no node listed.
    pub fn parse(text: &str, directory: &Path) -> Result<Self, String> {
        let mut file: Self = toml::from_str(text).map_err(|error| error.to_string())?;
        file.directory = directory.to_owned();
        let replicas = file.replicas();
        let mut each = replicas.clone();
        each.sort_unstable();
        each.dedup();
        let listed = |number: &u8| (1..=file.node.len()).contains(&usize::from(*number));
        if each.is_empty() || each.len() != replicas.len() || !each.iter().all(listed) {
            return Err(format!(
                "the pool's replicas {replicas:?}: each of the {} nodes at most once, by its \
                 number from 1",
                file.node.len()
            ));
        }
        Ok(file)
    }

    fn replicas(&self) -> Vec<u8> {
        match &self.pool.replicas {
            Some(replicas) => replicas.clone(),
            None => (1..=self.node.len()).map(|number| number as u8).collect(),
        }
    }

    /// The home's keeper, its nodes reached.
    pub fn keeper(&self) -> Result<Keeper, String> {
        let key = key_file(&self.directory.join(&self.key))?;
        let api_key = match &self.api_key {
            Some(path) => key_file(&self.directory.join(path))?,
            None => key.clone(),
        };
        let targets = self
            .node
            .iter()
            .map(|node| self.target(node, &api_key))
            .collect::<Result<Vec<_>, _>>()?;
        let live = Live::connect(&targets, key).map_err(|error| error.to_string())?;
        Ok(Keeper::over(live, self.home(), self.replicas()))
    }

    /// `node`'s target; over QUIC, `key` is the client's.
    fn target(&self, node: &NodeFile, key: &SigningKey) -> Result<Target, String> {
        let address = node.address.as_str();
        let target = match (address.strip_prefix("unix:"), &node.key) {
            (Some(path), _) => Ok(Target::socket(self.directory.join(path))),
            (None, Some(Key(node))) if address.starts_with("quic://") => {
                Target::quic(address, *node, key.to_bytes())
            }
            (None, None) if address.starts_with("quic://") => {
                return Err(format!("{address}: a quic:// node's `key` is to be named"));
            }
            _ => Target::new(address, Trust::Loopback),
        };
        target.map_err(|error| error.to_string())
    }

    pub fn home(&self) -> Home {
        Home {
            agent: AgentId(self.agent),
            homes: InstanceId(self.instances.homes),
            personal: PERSONAL,
        }
    }

    pub fn founding(&self) -> Founding {
        Founding {
            credentials: InstanceId(self.instances.credentials),
            handle: self.handle.map(|Key(handle)| handle),
            onions: self
                .onion
                .iter()
                .map(|onion| Onion {
                    key: onion.key.0,
                    ssh_host_key: onion.ssh_host_key.0,
                })
                .collect(),
            opening: Opening {
                difficulty: self.open.difficulty,
                cap: self.open.cap,
                period_ms: self.open.period.0,
            },
            policy: self.policy.policy(),
            pool: self.pool.size,
        }
    }

    /// `name`'s package in the programs' directory.
    fn package(&self, name: &str) -> Result<Vec<u8>, String> {
        let path = self
            .directory
            .join(&self.programs)
            .join(format!("{name}.elf"));
        std::fs::read(&path).map_err(|error| format!("{}: {error}", path.display()))
    }

    pub fn packages(&self) -> Result<Packages, String> {
        Ok(Packages {
            credentials: self.package("vos-credentials")?,
            homes: self.package("vos-homes")?,
            personal: self.package("vos-personal")?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LEAST: &str = r#"
        key = "operator.key"
        agent = 16777216
        programs = "programs"

        [[node]]
        address = "unix:api.sock"

        [[onion]]
        key = "0404040404040404040404040404040404040404040404040404040404040404"
        ssh_host_key = "0505050505050505050505050505050505050505050505050505050505050505"

        [open]
        difficulty = 20
        cap = 100
        period = "1d"

        [pool]
        size = 8
    "#;

    fn parse(text: &str) -> Result<HomeFile, String> {
        HomeFile::parse(text, Path::new("/home"))
    }

    #[test]
    fn a_file_names_what_it_must_and_the_rest_is_the_default() {
        let file = parse(LEAST).unwrap();
        let founding = file.founding();
        assert_eq!(founding.policy, Policy::DEFAULT);
        assert_eq!(founding.handle, None);
        assert_eq!(founding.onions[0].ssh_host_key, [5; 32]);
        assert_eq!(founding.opening.period_ms, 86_400_000);
        assert_eq!(file.replicas(), [1]);
        assert_eq!(file.home().personal, PERSONAL);

        let set = format!("{LEAST}\n[policy]\nlease = \"30d\"\nbytes_new = 1024\n");
        let policy = parse(&set).unwrap().founding().policy;
        let expected = Policy {
            lease_ms: 30 * 86_400_000,
            bytes_new: 1024,
            ..Policy::DEFAULT
        };
        assert_eq!(policy, expected);
        assert_eq!(
            policy_differences(&Policy::DEFAULT, &policy),
            [
                "lease: 395d at the home, 30d in the file",
                "bytes_new: 8388608 at the home, 1024 in the file",
            ]
        );
    }

    #[test]
    fn a_file_with_an_unknown_key_or_a_wrong_value_is_refused() {
        for wrong in [
            format!("colour = 1\n{LEAST}"),
            format!("{LEAST}\n[policy]\nlease_ms = 1\n"),
            format!("{LEAST}\n[policy]\nlease = 30\n"),
            format!("{LEAST}\nreplicas = []\n"),
            format!("{LEAST}\nreplicas = [1, 1]\n"),
            format!("{LEAST}\nreplicas = [2]\n"),
            LEAST.replace("0404", "04"),
            LEAST.replace("1d", "1 day"),
            LEAST.replace("cap = 100", ""),
        ] {
            assert!(parse(&wrong).is_err(), "{wrong}");
        }
    }

    #[test]
    fn a_node_over_quic_is_pinned_by_its_key() {
        let key = SigningKey::from_bytes(&[7; 32]);
        let over = |node: &str| {
            let file = parse(&LEAST.replace("\"unix:api.sock\"", node)).unwrap();
            let target = file.target(&file.node[0], &key);
            target.map(|target| target.authority().to_owned())
        };
        let node = format!("\"quic://10.0.0.1:7803\"\nkey = \"{}\"", "0a".repeat(32));
        assert_eq!(over(&node).as_deref(), Ok("10.0.0.1:7803"));
        assert!(over("\"quic://10.0.0.1:7803\"").is_err());
        assert_eq!(
            over("\"unix:api.sock\"").as_deref(),
            Ok("/home/api.sock"),
            "a path from the file's directory"
        );
    }

    #[test]
    fn a_key_file_others_may_read_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let path = std::env::temp_dir().join(format!("vos-keeper-key-{}", std::process::id()));
        std::fs::write(&path, "07".repeat(32)).unwrap();
        let read = |mode| {
            std::fs::set_permissions(&path, PermissionsExt::from_mode(mode)).unwrap();
            key_file(&path)
        };
        let (shared, owned) = (read(0o640), read(0o600));
        std::fs::remove_file(&path).unwrap();
        assert!(shared.unwrap_err().ends_with("(mode 640): chmod 600 it"));
        assert_eq!(owned.unwrap().to_bytes(), [7; 32]);
    }

    #[test]
    fn a_length_of_time_reads_as_it_is_shown() {
        for (text, ms) in [("90s", 90_000), ("10m", 600_000), ("36h", 129_600_000)] {
            assert_eq!(text.parse(), Ok(Span(ms)));
            assert_eq!(Span(ms).to_string(), text);
        }
        assert_eq!(Span(72 * 3_600_000).to_string(), "3d");
        assert_eq!(Span(0).to_string(), "0s");
        for text in ["", "5", "h", "1.5h", "-1h", "99999999999999999d"] {
            assert!(text.parse::<Span>().is_err(), "{text}");
        }
    }
}
