//! What the device keeps of its personal space, and its rows: of the light
//! node's store, in its group keyspace under `p/`, each written in the
//! batch of the change it describes (a claim's, a pairing's group, a
//! restore's split), so no reconciliation is needed after a crash. Their
//! encoding is the store's layout's ([`crate::store::LAYOUT`]): a store of
//! another layout is refused whole, and a change to a row is a new layout.

use vos_agent_abi::{Decode, Encode};
use vos_chip::context::Message;
use vos_credentials::wire::Onion;
use vos_personal::msg as personal;
use vos_personal::wire::{Attached, KitKind, NewDevice, NewKit, Op};
use vos_wire::ingress::CallMessage;

use super::{AdminKey, Error, Keys, KnownHome};
use crate::group::Unplaced;
use crate::kit::KitKey;
use crate::route::OnionSet;
use crate::store::{Change, Store};

/// What the device keeps of its personal space, as its rows hold it.
#[derive(Clone, Default)]
pub(super) struct State {
    /// The home its agent is at.
    pub(super) home: Option<KnownHome>,
    /// The agent and its identity.
    pub(super) agent: Option<(u32, [u8; 32])>,
    /// The secret source's key the device proves with at its homes and
    /// derives its handles in offered spaces from.
    pub(super) source: Option<Vec<u8>>,
    /// The admin key's public half and its attestation, as its key in the
    /// UI's keystore answered them.
    pub(super) admin: Option<AdminKey>,
    pub(super) label: String,
    /// The admin keys offered to replace this device's, the newest last,
    /// until the set shows one of them.
    pub(super) next_admin: Vec<AdminKey>,
    /// A restore opened, from before its call until it matures.
    pub(super) restoring: Option<Restoring>,
    /// A joiner's acknowledgement of its pairing's handover, kept before
    /// it is put in the slot, until it is.
    pub(super) acked: Option<Acked>,
    /// The kit's calls as signed, kept before they leave until the log
    /// holds their evidence, or settled them or passed them by.
    pub(super) kit_calls: Vec<KitCall>,
    /// The home's onion set's last read from its registrar.
    pub(super) onions: Option<Refreshed>,
    /// A claim's new kit is being shown, and no claim holds it yet: a
    /// claim started while it is so says the words shown are void.
    pub(super) kit_shown: bool,
}

/// The home's onion set as last read from its registrar (the current set
/// is the kept home's): when, and the onions it no longer named, still
/// pinned beside it until `until` ([`OnionSet`]). Of the home whose handle
/// it names alone.
#[derive(Clone, Debug, Default, PartialEq, Eq, Encode, Decode)]
pub(super) struct Refreshed {
    pub(super) handle: [u8; 32],
    pub(super) at: u64,
    pub(super) previous: Vec<Onion>,
    pub(super) until: u64,
}

/// A kit's call on the device set at the agent `identity`, as signed.
#[derive(Clone, Encode, Decode)]
pub(super) struct KitCall {
    pub(super) identity: [u8; 32],
    pub(super) message: Vec<u8>,
    pub(super) signature: [u8; 64],
}

impl KitCall {
    /// Whether `other` is this call signed again: the evidence of either is
    /// the other's.
    pub(super) fn is_as(&self, other: &Self) -> bool {
        let signed = |call: &Self| {
            CallMessage::parse(&call.message)
                .map(|signed| (signed.session.key, signed.method, signed.arguments))
        };
        self.identity == other.identity && signed(self) == signed(other)
    }
}

/// A restore opened at the agent of `home`: the kind of kit it began with,
/// which ends it; the next kit's key and its `R`'s hash; the call's
/// arguments (this device, the kit split for it); and the `R2` its evidence
/// carries, half of the `R` the device's archive holds as long. The call as
/// signed is among the kit's ([`KitCall`]).
#[derive(Clone, Encode, Decode)]
pub(super) struct Restoring {
    pub(super) kit: KitKind,
    pub(super) next: KitKey,
    pub(super) r_hash: [u8; 32],
    pub(super) arguments: Vec<u8>,
    pub(super) r2: [u8; 32],
    /// When it matures uncontested, once the agent's log showed it.
    pub(super) matures: u64,
}

impl Restoring {
    /// A restore of `device` begun with a kit of kind `old`, with `kit`,
    /// split for the next kit `next`.
    pub(super) fn new(
        old: KitKind,
        device: &NewDevice,
        kit: &NewKit,
        next: KitKey,
        r2: [u8; 32],
    ) -> Self {
        let asked = Op::Restore {
            device: device.clone(),
            kit: kit.clone(),
        };
        Self {
            kit: old,
            next,
            r_hash: kit.r_hash,
            arguments: Unplaced::from(asked).arguments,
            r2,
            matures: 0,
        }
    }

    /// Whether `call` is its admin call.
    pub(super) fn is(&self, call: &Unplaced) -> bool {
        call.method == personal::Restore::ID && call.arguments == self.arguments
    }

    /// Its admin call.
    pub(super) fn call(&self) -> Unplaced {
        Unplaced {
            method: personal::Restore::ID,
            arguments: self.arguments.clone(),
        }
    }
}

/// A joiner's acknowledgement, and what its put in the slot takes of the
/// code scanned: the home's handle and onions, the agent, the slot key's
/// seed and the slot's expiry (ms). Nothing else of the code is kept.
#[derive(Clone, Encode, Decode)]
pub(super) struct Acked {
    pub(super) handle: [u8; 32],
    pub(super) onions: Vec<Onion>,
    pub(super) agent: (u32, [u8; 32]),
    pub(super) slot: [u8; 32],
    pub(super) expires: u64,
    pub(super) ack: Vec<u8>,
}

impl State {
    /// What the evidence of the kit's `call` carries beside it: a restore's
    /// `R2`.
    pub(super) fn attached(&self, call: &Unplaced) -> Attached {
        let restore = self
            .restoring
            .as_ref()
            .filter(|restoring| restoring.is(call));
        Attached {
            welcome: None,
            r2: restore.map(|restoring| restoring.r2),
        }
    }

    /// The restore kept for the home whose handle is `home`, and its agent.
    pub(super) fn restoring_at(&self, home: &[u8; 32]) -> Option<(&Restoring, (u32, [u8; 32]))> {
        let at = self.home.as_ref()?;
        (at.home.handle == *home).then_some((self.restoring.as_ref()?, self.agent?))
    }

    /// The kept home, and its onions as its reads left them.
    pub(super) fn homed(&self) -> Option<(KnownHome, OnionSet)> {
        let kept = self.home.clone()?;
        let mut set = OnionSet::new(kept.onions.clone());
        let read = self
            .onions
            .as_ref()
            .filter(|read| read.handle == kept.home.handle);
        if let Some(read) = read {
            set.dropped = read.previous.clone();
            set.until = read.until;
        }
        Some((kept, set))
    }

    /// The keys of the app's keystore it names.
    pub(super) fn keys(&self) -> Keys {
        let offered = self.next_admin.iter();
        Keys {
            admins: self.admin.iter().chain(offered).map(|a| a.key).collect(),
            source: self.source.clone(),
        }
    }

    /// The offered admin key `key`, if it is one.
    pub(super) fn next_admin(&self, key: &[u8; 32]) -> Option<AdminKey> {
        self.next_admin
            .iter()
            .find(|next| next.key == *key)
            .copied()
    }

    /// `next` offered too: any key offered may be the one signed in, so
    /// the last few are kept: the one that gives way.
    pub(super) fn set_next_admin(&mut self, next: AdminKey) -> Option<AdminKey> {
        const KEPT: usize = 4;
        self.next_admin.push(next);
        (self.next_admin.len() > KEPT).then(|| self.next_admin.remove(0))
    }
}

/// The home the device's agent is at and the agent, written in the batch
/// that makes them the device's: the claim's, the pairing's group's, the
/// restore's split's.
const HOME: &[u8] = b"p/home";
/// The secret source's key, written the moment it is made.
const SOURCE: &[u8] = b"p/source";
/// The admin key's public half and its attestation.
const ADMIN: &[u8] = b"p/admin";
/// The admin keys offered to replace this device's, the newest last.
const NEXT_ADMIN: &[u8] = b"p/next-admin";
/// The device's label.
const LABEL: &[u8] = b"p/label";
/// A restore opened, from before its call until it matures.
const RESTORING: &[u8] = b"p/restoring";
/// A joiner's acknowledgement, until it is put in its slot.
const ACKED: &[u8] = b"p/acked";
/// The kit's calls as signed, until the log holds their evidence.
const KIT_CALLS: &[u8] = b"p/kit-calls";
/// The home's onion set's last read from its registrar.
const ONIONS: &[u8] = b"p/onions";
/// Present while a claim's new kit is shown and no claim holds it.
const KIT_SHOWN: &[u8] = b"p/kit-shown";
/// Written in a store's first batch: the store is the device's from then
/// on ([`super::Personal::open`] refuses one that does not hold it).
const READY: &[u8] = b"p/ready";

fn row<T: Decode>(store: &Store, key: &[u8]) -> Result<Option<T>, Error> {
    match store.group_row(key).map_err(super::store_failed)? {
        None => Ok(None),
        Some(bytes) => T::decode_exact(&bytes).map(Some).ok_or_else(|| {
            Error::NeedsRepair(format!("its row {} does not decode", key.escape_ascii()))
        }),
    }
}

impl State {
    /// What `store` keeps.
    pub(super) fn read(store: &Store) -> Result<Self, Error> {
        let (home, agent) =
            row::<(Option<KnownHome>, Option<(u32, [u8; 32])>)>(store, HOME)?.unwrap_or_default();
        Ok(Self {
            home,
            agent,
            source: row(store, SOURCE)?,
            admin: row(store, ADMIN)?,
            label: row(store, LABEL)?.unwrap_or_default(),
            next_admin: row(store, NEXT_ADMIN)?.unwrap_or_default(),
            restoring: row::<Restoring>(store, RESTORING)?,
            acked: row::<Acked>(store, ACKED)?,
            kit_calls: row(store, KIT_CALLS)?.unwrap_or_default(),
            onions: row::<Refreshed>(store, ONIONS)?,
            kit_shown: store
                .group_row(KIT_SHOWN)
                .map_err(super::store_failed)?
                .is_some(),
        })
    }

    /// Every row of what the device keeps, one absent deleted.
    pub(super) fn rows(&self) -> Vec<Change> {
        fn some<T: Encode>(value: &Option<T>) -> Option<Vec<u8>> {
            value.as_ref().map(Encode::encode)
        }
        let home = (self.home.is_some() || self.agent.is_some())
            .then(|| (self.home.clone(), self.agent).encode());
        vec![
            (HOME.to_vec(), home),
            (SOURCE.to_vec(), some(&self.source)),
            (ADMIN.to_vec(), some(&self.admin)),
            (LABEL.to_vec(), Some(self.label.encode())),
            (
                NEXT_ADMIN.to_vec(),
                (!self.next_admin.is_empty()).then(|| self.next_admin.encode()),
            ),
            (RESTORING.to_vec(), some(&self.restoring)),
            (ACKED.to_vec(), some(&self.acked)),
            (
                KIT_CALLS.to_vec(),
                (!self.kit_calls.is_empty()).then(|| self.kit_calls.encode()),
            ),
            (ONIONS.to_vec(), some(&self.onions)),
            (KIT_SHOWN.to_vec(), self.kit_shown.then(Vec::new)),
        ]
    }

    /// The rows of a store made the device's: what it keeps, and its mark.
    pub(super) fn first_rows(&self) -> Vec<Change> {
        let mut rows = self.rows();
        rows.push((READY.to_vec(), Some(Vec::new())));
        rows
    }
}

/// Whether `store` was made the device's.
pub(super) fn ready(store: &Store) -> Result<bool, Error> {
    Ok(store
        .group_row(READY)
        .map_err(super::store_failed)?
        .is_some())
}
