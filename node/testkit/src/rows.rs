//! A replica's rows, as a node's store holds them: what tests compare
//! between replicas and with what the clients were answered.

use std::collections::BTreeMap;

use vos_agent_abi::ids::AgentId;
use vos_agent_abi::records::unstored;
use vos_agent_abi::{Decode, keys};
use vos_node::store::{Fjall, Snapshot};

/// A value of `agent`'s applied state in `store`, decoded: `None` while
/// it holds none.
pub fn applied<T: Decode>(store: &Fjall, agent: AgentId, key: &[u8]) -> Option<T> {
    let bytes = store.snapshot().get(agent, key).unwrap()?;
    Some(
        T::decode(unstored(&bytes).expect("a stored value"))
            .unwrap()
            .0,
    )
}

/// A pair's mark, or any count `agent`'s applied state in `store` keeps:
/// 0 while it holds none.
pub fn mark(store: &Fjall, agent: AgentId, key: &[u8]) -> u64 {
    applied(store, agent, key).unwrap_or(0)
}

/// The owner bytes of an agent's state rows: the agent's own, its
/// instances' and their committed maps', all but the root builder's
/// (`0x02`).
pub const STATE_PREFIXES: [[u8; 1]; 3] = [[0x00], [0x01], [0x03]];

/// Every row of `agent`'s applied state in `snapshot`, under each of
/// [`STATE_PREFIXES`] in turn.
pub fn state_rows(snapshot: &Snapshot, agent: AgentId) -> Vec<(Vec<u8>, Vec<u8>)> {
    STATE_PREFIXES
        .iter()
        .flat_map(|prefix| snapshot.scan(agent, prefix, None).map(Result::unwrap))
        .collect()
}

/// `agent`'s replicated rows in `snapshot` ([`keys::is_replicated`]).
pub fn replicated(snapshot: &Snapshot, agent: AgentId) -> Vec<(Vec<u8>, Vec<u8>)> {
    state_rows(snapshot, agent)
        .into_iter()
        .filter(|(key, _)| keys::is_replicated(key))
        .collect()
}

/// The cuts `snapshot` holds of `agent`: each window's cut version.
pub fn cuts(snapshot: &Snapshot, agent: AgentId) -> BTreeMap<u64, u64> {
    snapshot
        .scan(agent, &keys::cuts(), None)
        .map(|row| {
            let (key, value) = row.unwrap();
            let window = keys::cut_entry(&key).expect("a cut row");
            let version = u64::decode_exact(unstored(&value).unwrap()).unwrap();
            (window, version)
        })
        .collect()
}
