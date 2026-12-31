//! `vos node run --config`: the node's settings from a TOML file, each
//! optional, over the defaults.

use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::Deserialize;
use vos_node::Config;

use crate::at;

/// The settings a node's TOML file may give.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    /// Executor threads for PVM work.
    executors: Option<usize>,
    /// The store's block cache's most bytes.
    store_cache: Option<u64>,
    /// The store's flushing and compacting threads.
    store_workers: Option<usize>,
    /// The bytes of sealed journals the store keeps: 64 MiB at least.
    store_journals: Option<u64>,
    /// The idle machines kept for the chips' programs, across them.
    idle_machines: Option<usize>,
    /// The idle machines kept for one program.
    idle_machines_per_program: Option<usize>,
    /// The bytes of its log's latest entries each agent keeps in memory.
    log_cache: Option<usize>,
    /// Client requests an agent queues before a call answers busy.
    queue: Option<usize>,
    /// The most inputs in one batch.
    max_inputs: Option<usize>,
    /// The most argument bytes in one batch.
    max_bytes: Option<usize>,
    /// The most batches an agent's leader has in flight.
    in_flight: Option<usize>,
    /// The most campaigns the node's groups run at once.
    campaigns: Option<usize>,
    /// How long a leader waits for more inputs after the first.
    linger_ms: Option<u64>,
    /// A group's election timeout, drawn between its two ends.
    election_timeout_ms: Option<(u64, u64)>,
    /// How often a group's leader sends heartbeats.
    heartbeat_ms: Option<u64>,
    /// Where the node API's unix socket is made: `api.sock` in the data
    /// directory by default.
    api_socket: Option<PathBuf>,
    /// The socket file's mode: 0o660 by default, the node's user and
    /// group.
    api_socket_mode: Option<u32>,
    /// The most connections the node API holds open on each transport.
    api_connections: Option<usize>,
    /// The most requests in flight on one connection of the node API.
    api_in_flight: Option<usize>,
    /// Where the node API's QUIC endpoint listens: none by default.
    api_listen: Option<std::net::SocketAddr>,
    /// The keys, in hex, the QUIC endpoint admits: gateways, drivers and
    /// remote tools, no authority among them.
    gateways: Option<Vec<String>>,
    /// The operator keys, in hex, whose signed requests the node runs.
    operators: Option<Vec<String>>,
    /// Whether the node lists the operator key in its data directory too:
    /// true by default.
    local_operator: Option<bool>,
    /// What the space asks of the gateway's onion mark, alike on every node
    /// of it: `"any"` by default, `"anonymous"` for its proven calls only
    /// through the onion, `"all"` for an onion-only space.
    onion: Option<Onion>,
}

/// [`vos_node::OnionPolicy`] as the file names it.
#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Onion {
    Any,
    Anonymous,
    All,
}

/// The keys `listed` names in hex, each named `what` when it is not one.
fn keys(what: &str, listed: Option<Vec<String>>) -> Result<Vec<[u8; 32]>, String> {
    listed
        .unwrap_or_default()
        .iter()
        .map(|key| crate::key_bytes(key).map_err(|why| format!("{what} key {key}: {why}")))
        .collect()
}

/// The node API's socket by default, in the data directory.
pub const API_SOCKET: &str = "api.sock";
/// The socket file's mode by default: the node's user and group.
const API_SOCKET_MODE: u32 = 0o660;

/// Where the node serves its API, as the file gives it.
#[derive(Debug, Default)]
pub struct Fronts {
    /// The socket's path, if not the default.
    pub api_socket: Option<PathBuf>,
    pub api_socket_mode: u32,
    /// The QUIC endpoint's address, if it serves one.
    pub api_listen: Option<std::net::SocketAddr>,
    /// The keys the QUIC endpoint admits.
    pub gateways: Vec<[u8; 32]>,
}

impl Settings {
    pub fn read(path: &Path) -> Result<Self, String> {
        let text = std::fs::read_to_string(path).map_err(at(path))?;
        toml::from_str(&text).map_err(at(path))
    }

    /// Set what the file gives on `config`. Refused: an election timeout
    /// whose ends are out of order or that a heartbeat does not fit in, and
    /// a zero for a count of executors, store threads, queued requests,
    /// batch inputs or bytes, batches in flight, campaigns, or connections,
    /// and sealed journals under the store's least.
    pub fn apply(self, config: &mut Config) -> Result<Fronts, String> {
        let set = |value: Option<usize>, field: &mut usize| *field = value.unwrap_or(*field);
        set(self.api_connections, &mut config.api_connections);
        set(self.api_in_flight, &mut config.api_in_flight);
        set(self.executors, &mut config.executors);
        set(self.store_workers, &mut config.store_workers);
        set(self.idle_machines, &mut config.idle_machines);
        set(
            self.idle_machines_per_program,
            &mut config.idle_machines_per_program,
        );
        set(self.log_cache, &mut config.log_cache);
        config.store_cache = self.store_cache.unwrap_or(config.store_cache);
        config.store_journals = self.store_journals.unwrap_or(config.store_journals);
        set(self.queue, &mut config.queue);
        set(self.max_inputs, &mut config.max_inputs);
        set(self.max_bytes, &mut config.max_bytes);
        set(self.in_flight, &mut config.in_flight);
        set(self.campaigns, &mut config.campaigns);
        if let Some(linger) = self.linger_ms {
            config.linger = Duration::from_millis(linger);
        }
        if let Some(timeout) = self.election_timeout_ms {
            config.election_timeout_ms = timeout;
        }
        if let Some(heartbeat) = self.heartbeat_ms {
            config.heartbeat_ms = heartbeat;
        }
        let (low, high) = config.election_timeout_ms;
        if low == 0 || low > high {
            return Err(format!("an election timeout of {low}..{high} ms"));
        }
        if config.heartbeat_ms == 0 || config.heartbeat_ms >= low {
            return Err(format!(
                "a heartbeat of {} ms, not under the election timeout's {low} ms",
                config.heartbeat_ms
            ));
        }
        for (name, value) in [
            ("executors", config.executors),
            ("store_workers", config.store_workers),
            ("queue", config.queue),
            ("max_inputs", config.max_inputs),
            ("max_bytes", config.max_bytes),
            ("in_flight", config.in_flight),
            ("campaigns", config.campaigns),
            ("api_connections", config.api_connections),
            ("api_in_flight", config.api_in_flight),
        ] {
            if value == 0 {
                return Err(format!("{name} of 0: a node takes no work"));
            }
        }
        if config.store_journals < Config::MIN_STORE_JOURNALS {
            return Err(format!(
                "store_journals of {}: {} at least",
                config.store_journals,
                Config::MIN_STORE_JOURNALS
            ));
        }
        let mode = self.api_socket_mode.unwrap_or(API_SOCKET_MODE);
        if mode & !0o777 != 0 {
            return Err(format!(
                "an api_socket_mode of {mode:#o}: a file mode is 0o777 at most"
            ));
        }
        config.operators = keys("an operator's", self.operators)?;
        config.local_operator = self.local_operator.unwrap_or(config.local_operator);
        if let Some(onion) = self.onion {
            config.onion = match onion {
                Onion::Any => vos_node::OnionPolicy::Any,
                Onion::Anonymous => vos_node::OnionPolicy::Anonymous,
                Onion::All => vos_node::OnionPolicy::All,
            };
        }
        let gateways = keys("a gateway's", self.gateways)?;
        Ok(Fronts {
            api_socket: self.api_socket,
            api_socket_mode: mode,
            api_listen: self.api_listen,
            gateways,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::Settings;
    use vos_node::Config;

    fn applied(text: &str) -> Result<Config, String> {
        let mut config = Config::new(Vec::new());
        toml::from_str::<Settings>(text)
            .map_err(|error| error.to_string())?
            .apply(&mut config)?;
        Ok(config)
    }

    #[test]
    fn a_file_sets_what_it_names_and_keeps_the_rest() {
        let config = applied(
            "executors = 3\nlinger_ms = 5\nelection_timeout_ms = [1000, 2000]\nheartbeat_ms = 200\n\
             in_flight = 2\ncampaigns = 64\nstore_cache = 16777216\nstore_workers = 1\n\
             store_journals = 67108864\nidle_machines = 8\nidle_machines_per_program = 2\n\
             log_cache = 1048576\n",
        )
        .unwrap();
        assert_eq!((config.in_flight, config.campaigns), (2, 64));
        let defaults = Config::new(Vec::new());
        assert_eq!(config.executors, 3);
        assert_eq!((config.store_cache, config.store_workers), (16 << 20, 1));
        assert_eq!(config.store_journals, 64 << 20);
        assert_eq!(
            (config.idle_machines, config.idle_machines_per_program),
            (8, 2)
        );
        assert_eq!(config.log_cache, 1 << 20);
        assert!(applied("store_workers = 0\n").is_err());
        let refused = applied("store_journals = 67108863\n").err().unwrap();
        assert!(refused.contains("67108864"), "{refused}");
        assert_eq!(config.linger.as_millis(), 5);
        assert_eq!(config.election_timeout_ms, (1000, 2000));
        assert_eq!(config.heartbeat_ms, 200);
        assert_eq!(config.queue, defaults.queue);
        assert!(applied("").is_ok());
        let fronts =
            toml::from_str::<Settings>("api_socket = \"/run/vos.sock\"\napi_socket_mode = 0o600\n")
                .unwrap()
                .apply(&mut Config::new(Vec::new()))
                .unwrap();
        assert_eq!(
            fronts.api_socket.as_deref(),
            Some(Path::new("/run/vos.sock"))
        );
        assert_eq!(fronts.api_socket_mode, 0o600);
        assert!(applied("api_socket_mode = 0o1777\n").is_err());
        let fronts = toml::from_str::<Settings>(&format!(
            "api_listen = \"127.0.0.1:7710\"\ngateways = [\"{}\"]\n",
            "ab".repeat(32)
        ))
        .unwrap()
        .apply(&mut Config::new(Vec::new()))
        .unwrap();
        assert_eq!(fronts.api_listen, Some("127.0.0.1:7710".parse().unwrap()));
        assert_eq!(fronts.gateways, vec![[0xab; 32]]);
        assert!(applied("gateways = [\"ab\"]\n").is_err());
        let config = applied(&format!(
            "operators = [\"{}\"]\nlocal_operator = false\n",
            "cd".repeat(32)
        ))
        .unwrap();
        assert_eq!(config.operators, vec![[0xcd; 32]]);
        assert!(!config.local_operator);
        assert_eq!(defaults.onion, vos_node::OnionPolicy::Any);
        assert_eq!(
            applied("onion = \"anonymous\"\n").unwrap().onion,
            vos_node::OnionPolicy::Anonymous
        );
        assert_eq!(
            applied("onion = \"all\"\n").unwrap().onion,
            vos_node::OnionPolicy::All
        );
        assert!(applied("onion = \"clearnet\"\n").is_err());
    }

    #[test]
    fn unknown_names_and_unsound_timings_are_refused() {
        assert!(applied("executor = 3\n").is_err());
        assert!(applied("election_timeout_ms = [3000, 1000]\n").is_err());
        assert!(applied("heartbeat_ms = 1500\n").is_err());
        for zero in [
            "executors",
            "queue",
            "max_inputs",
            "max_bytes",
            "in_flight",
            "campaigns",
            "api_connections",
            "api_in_flight",
        ] {
            let refused = applied(&format!("{zero} = 0\n")).err();
            assert!(refused.is_some_and(|error| error.contains(zero)), "{zero}");
        }
    }
}
