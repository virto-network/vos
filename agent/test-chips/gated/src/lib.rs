//! A chip whose agent admits a session only from a key it holds and a
//! request only through the onion (`#[chip(known_keys, onion_only)]`).
//! The `door` chip admits a key to it by message.
use vos_chip::prelude::*;

#[chip(known_keys, onion_only)]
pub struct Gated {
    count: Datum<u64>,
    /// The keys ingress admits to create a session.
    admitted: Table<[u8; 32], ()>,
}

#[messages]
impl Gated {
    /// Admit `key` to create a session.
    #[msg]
    pub async fn admit(&mut self, key: [u8; 32]) {
        self.admitted.insert(&key, &());
    }

    /// Admit `key` no more: a session it holds goes on.
    #[msg]
    pub async fn revoke(&mut self, key: [u8; 32]) {
        self.admitted.remove(&key);
    }

    #[msg]
    pub async fn bump(&mut self) -> u64 {
        self.count.set(&(self.count.get_or_default() + 1));
        self.count.get_or_default()
    }

    #[msg]
    pub async fn count(&self) -> u64 {
        self.count.get_or_default()
    }
}
