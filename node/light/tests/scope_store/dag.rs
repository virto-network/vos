//! Signed DAGs for the scope store's suite: a generator of authors'
//! histories, a CRDT whose result does not depend on the order concurrent
//! nodes arrive in and that catches a node applied twice, the full replay
//! of a set of nodes a replica is checked against, and a server that pages
//! nodes as it accepted them.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use ed25519_dalek::SigningKey;
use merkle_crdt::{Author, Event, Hasher, MAX_PARENTS, Node, Replica, Rows, Scope, Store};
use vos_light::sync::Blake2b256;

pub type H = Blake2b256;
pub type Cid = merkle_crdt::Cid<H>;
/// The scope every generated node is signed for.
pub const SCOPE: Scope = Scope([7; 16]);
/// A node's operations: (key, value) pairs.
pub type Ops = Vec<(u64, u64)>;

pub fn key(index: u8) -> SigningKey {
    SigningKey::from_bytes(&[index.wrapping_add(1); 32])
}

/// A node of `ops` at `seq` in `key`'s chain of [`SCOPE`], after `parents`.
pub fn node(
    key: &SigningKey,
    seq: u64,
    ops: Ops,
    parents: impl IntoIterator<Item = Cid>,
) -> Node<H, Ops> {
    Node::sign(key, &SCOPE, seq, ops, parents.into_iter().collect())
}

/// The CRDT: per key, the sum of every value (so a node applied twice
/// shows) and the last writer by (seq, author, index, value), the value
/// ordering an equivocation's two writes; and a row per node applied,
/// which a second apply would find and panic on.
pub fn crdt(event: Event<'_, H, Ops>, rows: &mut dyn Rows) {
    let applied = [b"n/".as_slice(), event.cid.as_ref()].concat();
    assert!(rows.read(&applied).is_none(), "a node applied twice");
    rows.write(&applied, Some(&[]));
    for (index, (key, value)) in event.ops.iter().enumerate() {
        let sum_key = [b"s/".as_slice(), &key.to_be_bytes()].concat();
        let sum = rows
            .read(&sum_key)
            .map_or(0, |bytes| u64::from_le_bytes(bytes.try_into().unwrap()));
        rows.write(&sum_key, Some(&sum.wrapping_add(*value).to_le_bytes()));

        let lww_key = [b"w/".as_slice(), &key.to_be_bytes()].concat();
        let mut write = Vec::with_capacity(56);
        write.extend_from_slice(&event.seq.to_be_bytes());
        write.extend_from_slice(&event.author.0);
        write.extend_from_slice(&(index as u64).to_be_bytes());
        write.extend_from_slice(&value.to_le_bytes());
        if rows.read(&lww_key).is_none_or(|old| old < write) {
            rows.write(&lww_key, Some(&write));
        }
    }
}

/// One step of a generated history.
pub enum Step {
    /// `author` records `ops` after the heads of its view picked by `pick`'s
    /// bits, and its own previous node.
    Record { author: u8, ops: Ops, pick: u64 },
    /// `to` learns everything `from` has seen.
    Learn { from: u8, to: u8 },
    /// `author` signs a second node at its latest sequence number.
    Equivocate { author: u8, value: u64 },
}

/// The bytes of every node of the history `steps` of `authors` authors,
/// in the order they were signed.
pub fn generate(authors: u8, steps: &[Step]) -> Vec<Vec<u8>> {
    let keys: Vec<SigningKey> = (0..authors).map(key).collect();
    let mut views: Vec<BTreeSet<Cid>> = vec![BTreeSet::new(); authors as usize];
    let mut latest: Vec<Option<(u64, Cid)>> = vec![None; authors as usize];
    let mut parents_of: BTreeMap<Cid, BTreeSet<Cid>> = BTreeMap::new();
    let mut nodes = Vec::new();
    let heads = |view: &BTreeSet<Cid>, parents_of: &BTreeMap<Cid, BTreeSet<Cid>>| {
        let cited: BTreeSet<&Cid> = view.iter().flat_map(|c| &parents_of[c]).collect();
        view.iter()
            .filter(|c| !cited.contains(c))
            .cloned()
            .collect::<Vec<_>>()
    };
    let mut add = |node: Node<H, Ops>, parents_of: &mut BTreeMap<_, _>| {
        let bytes = node.to_bytes();
        let cid = merkle_crdt::Cid(H::hash(&bytes));
        parents_of.insert(cid.clone(), node.parents.clone());
        nodes.push(bytes);
        cid
    };
    for step in steps {
        match step {
            Step::Record { author, ops, pick } => {
                let a = (*author % authors) as usize;
                let mut parents: BTreeSet<Cid> = heads(&views[a], &parents_of)
                    .into_iter()
                    .enumerate()
                    .filter(|(i, _)| pick >> (i % 64) & 1 == 1)
                    .map(|(_, c)| c)
                    .take(MAX_PARENTS - 1)
                    .collect();
                let seq = match &latest[a] {
                    Some((seq, previous)) => {
                        parents.insert(previous.clone());
                        seq + 1
                    }
                    None => 0,
                };
                let cid = add(node(&keys[a], seq, ops.clone(), parents), &mut parents_of);
                views[a].insert(cid.clone());
                latest[a] = Some((seq, cid));
            }
            Step::Learn { from, to } => {
                let (from, to) = ((*from % authors) as usize, (*to % authors) as usize);
                let learned = views[from].clone();
                views[to].extend(learned);
            }
            Step::Equivocate { author, value } => {
                let a = (*author % authors) as usize;
                let Some((seq, cid)) = latest[a].clone() else {
                    continue;
                };
                let parents = parents_of[&cid].clone();
                let twin = add(
                    node(&keys[a], seq, vec![(0, *value)], parents),
                    &mut parents_of,
                );
                if twin != cid {
                    views[a].insert(twin);
                }
            }
        }
    }
    nodes
}

/// A small deterministic generator for delivery orders.
pub struct Rng(pub u64);

impl Rng {
    pub fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    pub fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }

    pub fn shuffle<T>(&mut self, items: &mut [T]) {
        for i in (1..items.len()).rev() {
            let j = self.below(i + 1);
            items.swap(i, j);
        }
    }
}

/// What a whole set of nodes yields, replayed from nothing.
pub struct Replayed {
    /// The rows the CRDT wrote.
    pub rows: BTreeMap<Vec<u8>, Vec<u8>>,
    /// The heads, each with its author and sequence number.
    pub heads: BTreeMap<Cid, (Author, u64)>,
    /// The (author, sequence number) pairs signed more than once.
    pub equivocations: BTreeSet<(Author, u64)>,
}

/// Rows in memory, starting empty.
#[derive(Default)]
struct Fresh(BTreeMap<Vec<u8>, Option<Vec<u8>>>);

impl Rows for Fresh {
    fn read(&mut self, key: &[u8]) -> Option<Vec<u8>> {
        self.0.get(key).cloned().flatten()
    }
    fn write(&mut self, key: &[u8], value: Option<&[u8]>) {
        self.0.insert(key.to_vec(), value.map(<[u8]>::to_vec));
    }
}

/// The full validation and replay of `nodes`, the applied nodes of a
/// store by CID: each checked as an ingest would (its CID the hash of its
/// bytes, canonical bytes, signature in [`SCOPE`], every parent among
/// them, its author's chain), all applied in causal order onto empty rows.
/// Panics on a node a replica should not have applied.
pub fn replay(nodes: impl IntoIterator<Item = (Cid, Vec<u8>)>) -> Replayed {
    let mut all = BTreeMap::new();
    for (stored, bytes) in nodes {
        let (cid, node) = merkle_crdt::validate::<H, Ops>(&SCOPE, &bytes).expect("a valid node");
        assert_eq!(cid, stored, "a node stored under another CID");
        all.insert(cid, node);
    }
    let mut remaining: BTreeMap<Cid, usize> = BTreeMap::new();
    let mut children: BTreeMap<Cid, Vec<Cid>> = BTreeMap::new();
    for (cid, node) in &all {
        for parent in &node.parents {
            assert!(all.contains_key(parent), "a parent is missing");
            children
                .entry(parent.clone())
                .or_default()
                .push(cid.clone());
        }
        remaining.insert(cid.clone(), node.parents.len());
    }
    let mut ready: VecDeque<Cid> = remaining
        .iter()
        .filter(|(_, count)| **count == 0)
        .map(|(cid, _)| cid.clone())
        .collect();
    let mut rows = Fresh::default();
    let mut authored: BTreeMap<(Author, u64), Vec<Cid>> = BTreeMap::new();
    let mut replayed = Replayed {
        rows: BTreeMap::new(),
        heads: BTreeMap::new(),
        equivocations: BTreeSet::new(),
    };
    let mut count = 0;
    while let Some(cid) = ready.pop_front() {
        let node = &all[&cid];
        if node.seq > 0 {
            let previous = authored.get(&(node.author, node.seq - 1));
            assert!(
                previous
                    .into_iter()
                    .flatten()
                    .any(|cid| node.parents.contains(cid)),
                "a broken chain"
            );
        }
        let same = authored.entry((node.author, node.seq)).or_default();
        let equivocation = !same.is_empty();
        if equivocation {
            replayed.equivocations.insert((node.author, node.seq));
        }
        same.push(cid.clone());
        for parent in &node.parents {
            replayed.heads.remove(parent);
        }
        replayed.heads.insert(cid.clone(), (node.author, node.seq));
        let event = Event {
            cid: &cid,
            author: &node.author,
            seq: node.seq,
            parents: &node.parents,
            ops: &node.ops,
            equivocation,
        };
        crdt(event, &mut rows);
        count += 1;
        for child in children.get(&cid).into_iter().flatten() {
            let left = remaining.get_mut(child).unwrap();
            *left -= 1;
            if *left == 0 {
                ready.push_back(child.clone());
            }
        }
    }
    assert_eq!(count, all.len(), "a cycle");
    replayed.rows = rows
        .0
        .into_iter()
        .filter_map(|(key, value)| Some((key, value?)))
        .collect();
    replayed
}

/// A server that numbers nodes as it accepted them and serves a page of
/// at most `page` after a position.
pub struct Server {
    pub items: Vec<(u64, Vec<u8>)>,
    pub page: usize,
}

impl Server {
    pub fn new(items: &[(u64, Vec<u8>)], page: usize) -> Self {
        Server {
            items: items.to_vec(),
            page,
        }
    }

    /// The page after `position`, and whether more follow.
    pub fn since(&mut self, position: Option<u64>) -> (Vec<(u64, Vec<u8>)>, bool) {
        let start = self
            .items
            .iter()
            .position(|(at, _)| position.is_none_or(|p| *at > p))
            .unwrap_or(self.items.len());
        let end = (start + self.page).min(self.items.len());
        (self.items[start..end].to_vec(), end < self.items.len())
    }
}

/// Read `server` from `replica`'s cursor to its end, a page a commit.
pub fn read<S: Store<H>>(replica: &mut Replica<H, Ops, S>, server: &mut Server) {
    loop {
        let (items, more) = server.since(replica.cursor());
        let Some(last) = items.last().map(|(position, _)| *position) else {
            return;
        };
        replica
            .ingest(
                items.into_iter().map(|(_, bytes)| bytes),
                Some(last),
                &mut crdt,
            )
            .unwrap();
        if !more {
            return;
        }
    }
}
