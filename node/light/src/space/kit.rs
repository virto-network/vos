//! The kit's own calls on the device set, from any install (a fresh one
//! too): the set read, a device removed (a lost phone left powered, whose
//! background `alive` would cancel every restore, §3.5 rule 7), and a
//! contest resolved (rule 5); and how every call of the kit's is made, a
//! restore's too ([`super::restore`]). Each is signed by the kit entered at
//! the agent the kit's index names, its evidence posted under the kit's
//! key; the call as signed is kept before it leaves, so a call whose
//! evidence was lost has it posted when the kit calls again.

use ed25519_dalek::Signer as _;
use vos_agent_abi::ids::MethodId;
use vos_personal::msg;
use vos_personal::wire::{
    AdminClass, Body, DeviceView, Entry, KitKind, Op, OpState, Place, Recorded, Standing,
};
use vos_wire::ingress::CallMessage;

use super::link::{AgentLink, Key, Signer, answer};
use super::prompts::entered_kit;
use super::set::{Device, call_placed, post_logged};
use super::state::KitCall;
use super::stop::Stop;
use super::{
    Error, Host, KnownHome, Personal, Posted, Prompts, answered, evidenced, logged, store_failed,
};
use crate::archive::Archive;
use crate::group::{Evidence, Unplaced, admin_call, signs};
use crate::home::Home;
use crate::job::{Kind, Notice};
use crate::kit::KitSecret;
use crate::label;
use crate::route::Purpose;

/// The kit calls a device keeps whose evidence it has yet to post.
const KIT_CALLS: usize = 4;

/// The device set as the kit reads it: each device, and the operations
/// open, as the chrome raises them: the agent's word, which the kit checks
/// no evidence of, so each is told unconfirmed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KitView {
    pub devices: Vec<Device>,
    pub operations: Vec<Notice>,
}

impl<H: Host> Personal<H> {
    /// The device set and its open operations at the agent `home`'s
    /// `Homes` names for the kit of `kind` entered: what a fresh install
    /// shows before the kit removes a device or resolves a contest. A label
    /// opens on a device of that space alone: the kit opens none. It waits
    /// for no flow under way but another of the kit's.
    pub fn kit_view(
        &self,
        prompts: &dyn Prompts,
        home: KnownHome,
        kind: KitKind,
    ) -> Result<KitView, Error> {
        let stop = &self.stops.begin();
        self.flow(prompts, stop, |prompts| {
            let kit = entered_kit(prompts, kind)?;
            self.viewed(stop, home, &kit)
        })
    }

    fn viewed(&self, stop: &Stop, home: KnownHome, kit: &KitSecret) -> Result<KitView, Error> {
        let (views, open) = self.with_kit(stop, &home, kit, None, |link, _| {
            answered(link.settle())?;
            let views = answered(link.query(&msg::Devices {}))?;
            let open = answered(link.query(&msg::Operations { after: None }))?;
            Ok((views, open))
        })?;
        // From the store, read beside whatever holds the space: the view
        // waits for no flow, and a flow's prompt may ask it.
        let store = self
            .owed
            .0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let archive = store.archive().map_err(store_failed)?;
        Ok(KitView {
            devices: views
                .into_iter()
                .map(|view| device(view, &archive))
                .collect(),
            operations: open
                .into_iter()
                .map(|(index, operation)| {
                    let contested = operation.state == OpState::Contested;
                    Notice::Operation {
                        index,
                        by: operation.by,
                        kind: Kind::of(&operation.op),
                        target: Kind::target(&operation.op),
                        matures: operation.matures,
                        contested,
                        rival: None,
                        at: Some(operation.at),
                        // The kit that reads this resolves it.
                        cannot_resolve: false,
                        kit_only: contested,
                        verified: false,
                    }
                })
                .collect(),
        })
    }

    /// `device` removed by the kit of `kind` entered, at the agent
    /// `home`'s `Homes` names for it: it matures after the kit's delay
    /// unless that device vetoes it with its admin key, and its sync key
    /// alone cannot. Called again for a removal whose evidence was lost,
    /// the evidence is posted and the removal answered.
    pub fn remove_by_kit(
        &self,
        prompts: &dyn Prompts,
        home: KnownHome,
        kind: KitKind,
        device: u32,
    ) -> Result<Posted, Error> {
        let remove = Op::Remove(device).into();
        self.by_kit(prompts, home, kind, &remove)
    }

    /// The contest of the operation at `index` resolved by the kit of
    /// `kind` entered, at once: `upheld`, it matures and its rival is
    /// dropped; else the reverse. What fell due is settled first, so a
    /// contest a removal lifted meanwhile is refused `Uncontested`.
    pub fn resolve_by_kit(
        &self,
        prompts: &dyn Prompts,
        home: KnownHome,
        kind: KitKind,
        index: u64,
        upheld: bool,
    ) -> Result<Posted, Error> {
        let resolve = Unplaced::of(|place| msg::Resolve {
            place,
            op: index,
            upheld,
        });
        self.by_kit(prompts, home, kind, &resolve)
    }

    /// The kit's `call` ([`Personal::kit_call`]), the kit of `kind` entered.
    fn by_kit(
        &self,
        prompts: &dyn Prompts,
        home: KnownHome,
        kind: KitKind,
        call: &Unplaced,
    ) -> Result<Posted, Error> {
        let stop = &self.stops.begin();
        self.flow(prompts, stop, |prompts| {
            let kit = entered_kit(prompts, kind)?;
            self.kit_call(stop, &kit, home, None, call)
        })
    }

    /// [`Personal::by_kit`] with the kit entered already, at `agent` when
    /// the device knows it: the call as the log holds it, the last one made
    /// unless it was cancelled, or one signed now.
    pub(super) fn kit_call(
        &self,
        stop: &Stop,
        kit: &KitSecret,
        home: KnownHome,
        agent: Option<(u32, [u8; 32])>,
        call: &Unplaced,
    ) -> Result<Posted, Error> {
        self.with_kit(stop, &home, kit, agent, |link, identity| {
            answered(link.settle())?;
            let (entries, made) = self.made_by_kit(link, kit, identity, call)?;
            let logged = match made {
                Asked::Logged(logged) => logged,
                Asked::New | Asked::Cancelled => {
                    self.sign_by_kit(link, kit, identity, &entries, call)?
                }
            };
            Ok(logged.posted)
        })
    }

    /// The log of the agent `identity`, and what became there of `kit`'s
    /// last `call`: read once the evidence it lacked of the kit's calls kept
    /// is posted, which the agent may answer by cancelling a call it came
    /// too late for.
    pub(super) fn made_by_kit(
        &self,
        link: &mut AgentLink<'_, H>,
        kit: &KitSecret,
        identity: [u8; 32],
        call: &Unplaced,
    ) -> Result<(Vec<(u64, Entry)>, Asked), Error> {
        let origin = kit.signing().verifying_key().to_bytes();
        let mut entries = logged(link, 0)?;
        let asked = last_call(&entries, &origin, call).map(|(index, _)| *index);
        self.post_kept(link, identity, &mut entries, origin, asked)?;
        let made = match last_call(&entries, &origin, call) {
            Some((index, _)) if cancelled(&entries, *index) => Asked::Cancelled,
            Some((index, entry)) if took(&entries, *index, &entry.body) => {
                Asked::Logged(Logged::at(*index, entry))
            }
            _ => Asked::New,
        };
        Ok((entries, made))
    }

    /// `kit`'s `call` at the agent `identity`, whose log is `entries`,
    /// signed and kept before it leaves, and its evidence posted: the call
    /// as the log holds it.
    pub(super) fn sign_by_kit(
        &self,
        link: &mut AgentLink<'_, H>,
        kit: &KitSecret,
        identity: [u8; 32],
        entries: &[(u64, Entry)],
        call: &Unplaced,
    ) -> Result<Logged, Error> {
        let signing = kit.signing();
        let sign = |message: &[u8]| Ok(signing.sign(message).to_bytes());
        let mut signer = Signer::new(signing.verifying_key().to_bytes());
        // Each signature kept, refused or not: a refusal may be the route's,
        // and the next kit call posts the evidence of the one the log holds
        // and drops the others.
        let mut hold = |message: &[u8], signature: &[u8; 64]| {
            self.keep_kit_call(identity, None, Some((message, signature)))
        };
        // Placed at the log's head as the agent answers it: the log just
        // read, then its overview for a call signed again.
        let mut read = Some(head(entries));
        let called = call_placed(
            link,
            &mut Key::Lent(&mut signer, &sign),
            call,
            None,
            &mut |link| match read.take() {
                Some(place) => Ok(place),
                None => overview_head(link),
            },
            &mut hold,
        )?;
        let Recorded { index, .. } = answer(&called.outcome)?.map_err(Error::AgentRefused)?;
        let evidence = Evidence {
            index,
            message: called.message.clone(),
            signature: called.signature,
            attached: self.held()?.state.attached(call),
        };
        let entries = post_logged(link, evidence)?;
        self.keep_kit_call(identity, Some(called.message), None)?;
        entries
            .iter()
            .find(|(at, _)| *at == index)
            .map(|(_, entry)| Logged::at(index, entry))
            .ok_or_else(|| Error::Unreachable("the agent's log does not hold the call".into()))
    }

    /// The evidence of each call the kit's key `origin` made at the agent
    /// `identity` that the log `entries` hold open without it, posted, and
    /// the log read again from there. A call is kept until the log holds
    /// its evidence, or settled it, or passed the place it names, where the
    /// agent takes it no more: until then one the log lacks may be on its
    /// way. A refusal of the evidence of the one at `asked` alone is the
    /// caller's.
    fn post_kept(
        &self,
        link: &mut AgentLink<'_, H>,
        identity: [u8; 32],
        entries: &mut Vec<(u64, Entry)>,
        origin: [u8; 32],
        asked: Option<u64>,
    ) -> Result<(), Error> {
        let kept = self.held()?.state.kit_calls.clone();
        for call in kept {
            // The calls this kit's key made there: another entry's key
            // posts none of them.
            let Some(signed) = CallMessage::parse(&call.message)
                .filter(|signed| call.identity == identity && signed.session.key == origin)
            else {
                continue;
            };
            let Some((place, unplaced)) = Unplaced::split(signed.method, &signed.arguments) else {
                continue;
            };
            // As it was signed, its place included: another with the same
            // arguments is not this one.
            let found = entries
                .iter()
                .find(|(_, entry)| admin_call(&entry.body).is_some_and(|at| signs(&signed, at)))
                .map(|(index, _)| *index);
            match found {
                None if !passed(entries, place) => continue,
                Some(index) if open(entries, index) && !evidenced(entries, index) => {
                    let evidence = Evidence {
                        index,
                        message: call.message.clone(),
                        signature: call.signature,
                        attached: self.held()?.state.attached(&unplaced),
                    };
                    match post_logged(link, evidence) {
                        Ok(read) => {
                            entries.retain(|(at, _)| *at < index);
                            entries.extend(read);
                        }
                        // Another call's, refused: the rest go on.
                        Err(Error::AgentRefused(_)) if asked != Some(index) => continue,
                        Err(error) => return Err(error),
                    }
                }
                _ => {}
            }
            self.keep_kit_call(identity, Some(call.message), None)?;
        }
        Ok(())
    }

    /// The kit calls kept at the agent `identity`: `drop` kept no more,
    /// `add` kept as signed, in place of one signed before at the same
    /// place with the same arguments, whose evidence either is.
    fn keep_kit_call(
        &self,
        identity: [u8; 32],
        drop: Option<Vec<u8>>,
        add: Option<(&[u8], &[u8; 64])>,
    ) -> Result<(), Error> {
        let mut held = self.held()?;
        let calls = &mut held.state.kit_calls;
        if let Some(message) = drop {
            calls.retain(|call| call.message != message);
        }
        if let Some((message, signature)) = add {
            let call = KitCall {
                identity,
                message: message.to_vec(),
                signature: *signature,
            };
            calls.retain(|kept| !kept.is_as(&call));
            if calls.len() >= KIT_CALLS {
                calls.remove(0);
            }
            calls.push(call);
        }
        let state = held.state.clone();
        self.keep(&held.light, &state)
    }

    /// The agent `home`'s `Homes` names for `kit`, and its identity.
    pub(super) fn agent_of(
        &self,
        stop: &Stop,
        home: &Home,
        kit: &KitSecret,
    ) -> Result<(u32, [u8; 32]), Error> {
        let index = kit.index();
        let found = self.homes_query(stop, home, &vos_homes::msg::Find { index })?;
        let agent = found.ok_or(Error::NoAgentForKit)?;
        Ok((agent, self.identity(stop, home, agent)?))
    }

    /// `f` over a link to `agent`, or to the agent `home`'s `Homes` names
    /// for `kit` when it is not given, under the kit's key; given the
    /// agent's identity.
    pub(super) fn with_kit<T>(
        &self,
        stop: &Stop,
        home: &KnownHome,
        kit: &KitSecret,
        agent: Option<(u32, [u8; 32])>,
        f: impl FnOnce(&mut AgentLink<'_, H>, [u8; 32]) -> Result<T, Error>,
    ) -> Result<T, Error> {
        // One flow of the kit's at a time: another's calls, on their way,
        // are not in the log this one reads.
        let _one = self.kit.lock().unwrap_or_else(|e| e.into_inner());
        stop.check()?;
        self.pin(home);
        let (agent, identity) = match agent {
            Some(agent) => agent,
            None => self.agent_of(stop, &home.home, kit)?,
        };
        let signing = kit.signing();
        let mut session = Signer::new(signing.verifying_key().to_bytes());
        let mut link = self.link(
            stop,
            home,
            Purpose::Personal,
            (agent, identity),
            &signing,
            &mut session,
        );
        f(&mut link, identity)
    }
}

/// A call of the kit's as the log holds it: its place, and when it matures
/// (none for a resolution, which waits for nothing).
#[derive(Clone, Copy)]
pub(super) struct Logged {
    pub(super) posted: Posted,
    pub(super) matures: Option<u64>,
}

impl Logged {
    fn at(index: u64, entry: &Entry) -> Self {
        Self {
            posted: Posted {
                index,
                at: entry.at,
            },
            matures: match entry.body {
                Body::Operation { matures, .. } => Some(matures),
                _ => None,
            },
        }
    }
}

/// What the log shows of a call the kit is asked for.
pub(super) enum Asked {
    /// Not made, or not with effect: its evidence not to be had, or a
    /// resolution that came when its contest had been lifted.
    New,
    Cancelled,
    /// Made, its evidence in the log.
    Logged(Logged),
}

/// The last `call`, wherever it was placed, that `origin` made, as the log
/// `entries` hold it.
fn last_call<'a>(
    entries: &'a [(u64, Entry)],
    origin: &[u8; 32],
    call: &Unplaced,
) -> Option<&'a (u64, Entry)> {
    entries.iter().rev().find(|(_, entry)| {
        admin_call(&entry.body).is_some_and(|logged| {
            logged.origin == *origin && call.is(MethodId(logged.method), &logged.arguments)
        })
    })
}

/// Where the call at `index` is, as the log `entries` show it last: a
/// contest lifted leaves it pending again.
fn state(entries: &[(u64, Entry)], index: u64) -> OpState {
    let last = entries
        .iter()
        .rev()
        .find_map(|(_, entry)| match &entry.body {
            Body::Settled { op, state } if *op == index => Some(*state),
            _ => None,
        });
    last.unwrap_or(OpState::Pending)
}

/// Whether the call at `index` still waits to take effect, as the log
/// `entries` show it.
pub(super) fn open(entries: &[(u64, Entry)], index: u64) -> bool {
    matches!(state(entries, index), OpState::Pending | OpState::Contested)
}

/// Whether the log `entries` passed `place`: an admin call logged at or
/// after it, past which the agent takes none that names it.
pub(super) fn passed(entries: &[(u64, Entry)], place: Place) -> bool {
    entries
        .iter()
        .any(|(index, entry)| *index >= place.next && admin_call(&entry.body).is_some())
}

/// Whether the call at `index`, `body`, took effect or waits to, its
/// evidence in the log `entries`: for a resolution, whether its contest
/// still stood as the evidence came.
pub(super) fn took(entries: &[(u64, Entry)], index: u64, body: &Body) -> bool {
    let evidence = entries.iter().position(
        |(_, entry)| matches!(entry.body, Body::Evidence { index: of, .. } if of == index),
    );
    evidence.is_some_and(|at| match body {
        Body::Resolve { op, .. } => state(&entries[..at], *op) == OpState::Contested,
        _ => true,
    })
}

/// Whether the operation at `index` was cancelled, as the log `entries`
/// show it.
pub(super) fn cancelled(entries: &[(u64, Entry)], index: u64) -> bool {
    matches!(state(entries, index), OpState::Cancelled { .. })
}

/// The head of the log `entries` read from its start: where a call made
/// now takes its place.
fn head(entries: &[(u64, Entry)]) -> Place {
    entries.last().map_or(
        Place {
            next: 0,
            chain: [0; 32],
        },
        |(index, entry)| Place {
            next: index + 1,
            chain: entry.chain,
        },
    )
}

/// The log's head as the agent's overview answers it.
fn overview_head<H: Host>(link: &mut AgentLink<'_, H>) -> Result<Place, Error> {
    let overview = answered(link.query(&msg::Overview {}))?;
    Ok(Place {
        next: overview.next,
        chain: overview.chain,
    })
}

/// A device of the set as the kit's screen lists it, its label opened with
/// `archive`.
fn device(view: DeviceView, archive: &Archive) -> Device {
    let keys = &view.device.keys;
    Device {
        id: view.id,
        label: label::open(archive, &keys.sync, &keys.label),
        strong: keys.class == AdminClass::Strong,
        standing: view.standing,
        seen: view.seen,
        removed: view.removal.is_some() || view.standing == Standing::Removed,
        me: false,
        // The kit reads no device group.
        adding: false,
    }
}
