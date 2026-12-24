// SPDX-FileCopyrightText: 2026 Virto
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The device's personal space (VOS's `light-node.md` §3), as the
//! facility serves it: `vos_light::space`'s flows over the facility's
//! client, prover and enrollments ([`Reach`]), the chrome's prompts in
//! their forms ([`Asked`]), the interface's types converted at the
//! boundary and each flow's error a [`Refusal`]. The orchestration is
//! `vos-light`'s; nothing of it is here.

mod asked;
pub mod contract;
mod sitting;
mod stage;

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use vos_agent_abi::ids::InstanceId;
use vos_light::group::Alarm;
use vos_light::route::{Purpose, Route};
use vos_light::space::{self, Enrolled, Error, Host, Proof};

use vos_credentials::wire::Onion;

use crate::job::{Passed, Personal};
use crate::net::Pinned;
use crate::node::Prompts;
use crate::session::{Inner, Kernel};
use crate::source::Reference;
use crate::{Code, Facility};
use asked::Asked;
use sitting::{Kit, Sitting, Sittings};

pub use asked::{CHECK_PHRASE, ENTER_PHRASE};
pub use contract::{
    Claim, Claimed, Device, Home, KitKind, KitView, MAX_LABEL, Membership, Notice, Owed, PairCode,
    Paired, Pending, PersonalStatus, Phase, Posted, Refused, Synced, Tor, Why, label,
};
pub use sitting::KIT_LIFE_MS;
pub use vos_light::space::{AdminOffer, Artifacts, CREDENTIAL_BOOK, DEVICE_BOOK, LIGHT, PERSONAL};

/// The light node's artifacts this crate embeds (`just facility-release`):
/// the agent kernel's program, and the local chips' packages.
pub fn embedded() -> Artifacts {
    Artifacts {
        agent: include_bytes!("../../release/agent.program").to_vec(),
        books: vec![
            (
                CREDENTIAL_BOOK,
                include_bytes!("../../release/credential-book.package").to_vec(),
            ),
            (
                DEVICE_BOOK,
                include_bytes!("../../release/device-book.package").to_vec(),
            ),
        ],
    }
}

/// The facility as the personal space's host: requests over its client on
/// its runtime, proofs on its prover one at a time, its enrollments.
pub struct Reach {
    facility: Facility,
    runtime: tokio::runtime::Handle,
}

impl Host for Reach {
    fn request(
        &self,
        space: &[u8; 32],
        purpose: Purpose,
        request: &[u8],
    ) -> Result<Vec<u8>, String> {
        self.runtime
            .block_on(self.facility.net().request(*space, purpose, request))
    }

    fn requests(
        &self,
        space: &[u8; 32],
        purpose: Purpose,
        requests: &[Vec<u8>],
    ) -> Vec<Result<Vec<u8>, String>> {
        self.runtime
            .block_on(self.facility.net().requests(*space, purpose, requests))
    }

    fn fetch_timed(
        &self,
        space: &[u8; 32],
        query: &mut dyn FnMut(u64) -> Result<Vec<u8>, String>,
    ) -> Result<Vec<u8>, String> {
        self.runtime
            .block_on(self.facility.net().client().fetch_timed(*space, |now| {
                query(now).map_err(vos_light::tor::Error::Query)
            }))
            .map(|(_, body)| body)
            .map_err(|error| error.to_string())
    }

    fn prepare(&self, space: &[u8; 32], purpose: Purpose) {
        let (client, space) = (self.facility.net().client().clone(), *space);
        self.runtime.spawn(async move {
            let _ = client.prepare(space, purpose).await;
        });
    }

    fn pin(&self, home: &[u8; 32], onions: &[Onion], dropped: &[Onion]) {
        self.facility.net().pin(
            *home,
            Pinned {
                onions: onions.to_vec(),
                dropped: dropped.to_vec(),
                clearnet: None,
                onion_only: true,
            },
        );
    }

    fn route(&self, space: &[u8; 32], purpose: Purpose) -> Route {
        match self.facility.net().client().routes(space) {
            Some(routes) => routes.route(purpose).unwrap_or(Route::Clearnet),
            None => Route::Clearnet,
        }
    }

    fn prove(&self, proof: Proof) -> Result<Vec<u8>, Error> {
        let inner = Arc::clone(self.facility.inner());
        let proved = match proof {
            Proof::Home {
                secret,
                witness,
                call,
            } => self.runtime.block_on(Inner::prove(
                &inner,
                Kernel::Auth,
                call,
                move |prover, program, call| {
                    let proof = prover.prove_home(&secret, &witness, call, program);
                    drop(secret);
                    proof
                },
            )),
            Proof::Owner { secret, call } => self.runtime.block_on(Inner::prove(
                &inner,
                Kernel::Owner,
                call,
                move |prover, program, call| {
                    let proof = prover.prove_owner(&secret, call, program);
                    drop(secret);
                    proof
                },
            )),
        };
        proved.map_err(|refusal| match refusal.code {
            Code::Refused => Error::Update,
            _ => Error::Prove(refusal.message),
        })
    }

    fn enrollments(&self) -> Result<Vec<Enrolled>, String> {
        Ok(self
            .facility
            .inner()
            .store
            .all()?
            .into_iter()
            .map(|enrollment| Enrolled {
                space: enrollment.space,
                handle: enrollment.handle,
                member: enrollment.member,
                owner: enrollment.owner,
                source: enrollment.source.to_bytes(),
                credentials: (
                    enrollment.credentials.agent,
                    enrollment.credentials.instance,
                ),
                agents: enrollment
                    .agents
                    .iter()
                    .map(|agent| (agent.agent, agent.identity))
                    .collect(),
            })
            .collect())
    }

    fn now(&self) -> u64 {
        crate::job::now_ms()
    }
}

impl From<space::Phase> for Phase {
    fn from(phase: space::Phase) -> Self {
        match phase {
            space::Phase::None => Self::None,
            space::Phase::Claiming => Self::Claiming,
            space::Phase::Joining => Self::Joining,
            space::Phase::Held => Self::Held,
            space::Phase::Restoring { .. } => Self::Restoring,
            space::Phase::Removed => Self::Removed,
            space::Phase::Stuck => Self::Stuck,
        }
    }
}

/// Why `error`, as the screens branch on it: its kind, a time or a
/// device it names, and the inner error's name or the failure's detail.
impl From<Error> for Refused {
    fn from(error: Error) -> Self {
        let why = |why| Refused {
            why,
            ..Refused::default()
        };
        let detailed = |kind, detail: String| Refused {
            why: kind,
            detail,
            ..Refused::default()
        };
        match error {
            Error::NoSpace => why(Why::NoSpace),
            Error::AlreadyHeld => why(Why::AlreadyHeld),
            Error::HoldsKeys => why(Why::HoldsKeys),
            Error::ClaimElsewhere { home } => detailed(Why::ClaimElsewhere, hex::encode(home)),
            Error::AtThatHome => why(Why::AtThatHome),
            Error::NoRestore => why(Why::NoRestore),
            Error::NoPairing => why(Why::NoPairing),
            Error::NeedsRepair(detail) => detailed(Why::NeedsRepair, detail),
            Error::Declined => why(Why::Declined),
            Error::Cancelled => why(Why::Cancelled),
            Error::KitNotWritten => why(Why::KitNotWritten),
            Error::NotAKit => why(Why::NotAKit),
            Error::WrongKit => why(Why::WrongKit),
            Error::NotAPairingCode => why(Why::NotAPairingCode),
            Error::NotAnOffer => why(Why::NotAnOffer),
            Error::StaleOffer => why(Why::StaleOffer),
            Error::OwnKey => why(Why::OwnKey),
            Error::NotInSet => why(Why::NotInSet),
            Error::Source(detail) => detailed(Why::Source, detail),
            Error::NoOpenClaim => why(Why::NoOpenClaim),
            Error::OpenClaimRefused(detail) => detailed(Why::OpenClaimRefused, detail),
            Error::NoAgentToGive => why(Why::NoAgentToGive),
            Error::NoAgentForKit => why(Why::NoAgentForKit),
            Error::HoldsAgentThere => why(Why::HoldsAgentThere),
            Error::UnknownAgent => why(Why::UnknownAgent),
            Error::NoLeaf => why(Why::NoLeaf),
            Error::HomeRefused(error) => detailed(Why::HomeRefused, format!("{error:?}")),
            Error::Update => why(Why::Update),
            Error::Rejected(detail) => detailed(Why::Rejected, detail),
            Error::AgentRefused(error) => detailed(Why::AgentRefused, format!("{error:?}")),
            Error::NotTakenYet => why(Why::NotTakenYet),
            Error::NotJoinedYet => why(Why::NotJoinedYet),
            Error::AwaitsVotes => why(Why::AwaitsVotes),
            Error::Undecided => why(Why::Undecided),
            Error::CommitVoid => why(Why::CommitVoid),
            Error::CommittedMeanwhile => why(Why::CommittedMeanwhile),
            Error::SlotExpired => why(Why::SlotExpired),
            Error::PairingDeclined => why(Why::PairingDeclined),
            Error::InSetAlready => why(Why::InSetAlready),
            Error::NotInAgentSet => why(Why::NotInAgentSet),
            Error::Regrouped { by } => Refused {
                why: Why::Regrouped,
                device: by,
                ..Refused::default()
            },
            Error::DelayedAdmin => why(Why::DelayedAdmin),
            Error::NotEnrolled => why(Why::NotEnrolled),
            Error::NothingOwed => why(Why::NothingOwed),
            Error::Spent => why(Why::Spent),
            Error::RegistrarRefused(error) => detailed(
                Why::RegistrarRefused,
                error.map(|error| format!("{error:?}")).unwrap_or_default(),
            ),
            // Every flow's requests go to the home, but a membership's.
            Error::Unreachable(detail) => {
                detailed(Why::Unreachable, format!("your home: {detail}"))
            }
            Error::Prove(detail) => detailed(Why::Prove, detail),
            Error::Store(detail) => detailed(Why::Store, detail),
            Error::Failed(detail) => detailed(Why::Failed, detail),
        }
    }
}

/// A membership flow's error, its requests the other spaces'.
fn elsewhere(error: Error) -> Refused {
    match error {
        Error::Unreachable(detail) => Refused {
            why: Why::Unreachable,
            detail: format!("that space: {detail}"),
            ..Refused::default()
        },
        error => error.into(),
    }
}

impl From<KitKind> for vos_personal::wire::KitKind {
    fn from(kind: KitKind) -> Self {
        match kind {
            KitKind::Phrase => Self::Phrase,
            KitKind::SecurityKey => Self::SecurityKey,
        }
    }
}

impl From<vos_personal::wire::KitKind> for KitKind {
    fn from(kind: vos_personal::wire::KitKind) -> Self {
        match kind {
            vos_personal::wire::KitKind::Phrase => Self::Phrase,
            vos_personal::wire::KitKind::SecurityKey => Self::SecurityKey,
        }
    }
}

/// A claim as the chrome makes it, checked, as the personal space takes it.
fn claim(request: Claim) -> Result<space::ClaimRequest, Refused> {
    let request = request.check()?;
    Ok(space::ClaimRequest {
        home: request.home.into(),
        kit: request.kit.into(),
        label: request.label,
    })
}

/// A home as the chrome names it, checked ([`Home::check`]): as the
/// personal space reaches it.
impl From<Home> for space::KnownHome {
    fn from(home: Home) -> Self {
        Self {
            home: vos_light::home::Home {
                space: home.space,
                handle: home.handle,
                agent: home.agent,
                identity: home.identity,
                homes: InstanceId(home.homes),
                credentials: InstanceId(home.credentials),
            },
            onions: crate::net::onions(&home.onions),
        }
    }
}

/// A kept home as the chrome names it.
impl From<space::KnownHome> for Home {
    fn from(kept: space::KnownHome) -> Self {
        Self {
            space: kept.home.space,
            handle: kept.home.handle,
            agent: kept.home.agent,
            identity: kept.home.identity,
            homes: kept.home.homes.0,
            credentials: kept.home.credentials.0,
            onions: kept
                .onions
                .iter()
                .map(|onion| s4_credential_contract::Onion {
                    key: onion.key,
                    ssh_host_key: onion.ssh_host_key,
                })
                .collect(),
        }
    }
}

impl From<space::Device> for Device {
    fn from(device: space::Device) -> Self {
        Self {
            id: device.id,
            label: device.label,
            strong: device.strong,
            standing: device.standing as u8,
            seen: device.seen,
            removed: device.removed,
            me: device.me,
            adding: device.adding,
        }
    }
}

impl From<space::Claimed> for Claimed {
    fn from(claimed: space::Claimed) -> Self {
        Self {
            agent: claimed.agent,
            device: claimed.device,
        }
    }
}

impl From<space::Paired> for Paired {
    fn from(paired: space::Paired) -> Self {
        Self {
            device: paired.device,
            memberships: paired.memberships,
        }
    }
}

impl From<space::Posted> for Posted {
    fn from(posted: space::Posted) -> Self {
        Self {
            index: posted.index,
            at: posted.at,
        }
    }
}

impl From<space::Membership> for Membership {
    fn from(membership: space::Membership) -> Self {
        Self {
            space: membership.space,
            handle: membership.handle,
            agent: membership.agent,
            instance: membership.instance,
            owed: match membership.owed {
                space::Owed::Enroll { .. } => Owed::Enroll,
                space::Owed::Confirm => Owed::Confirm,
            },
            device: match membership.owed {
                space::Owed::Enroll { device } => device,
                space::Owed::Confirm => 0,
            },
            enrolled: false,
            name: String::new(),
        }
    }
}

impl From<Membership> for space::Membership {
    fn from(membership: Membership) -> Self {
        Self {
            space: membership.space,
            handle: membership.handle,
            agent: membership.agent,
            instance: membership.instance,
            owed: match membership.owed {
                Owed::Enroll => space::Owed::Enroll {
                    device: membership.device,
                },
                Owed::Confirm => space::Owed::Confirm,
            },
        }
    }
}

/// The device's personal space, as the facility serves it: its flows, and
/// the sitting of the screen that takes the kit.
pub struct Space {
    personal: space::Personal<Reach>,
    sittings: Sittings,
}

/// The prompts a flow is lent.
pub type Lent<'a> = &'a dyn Prompts;

impl Space {
    /// The personal space under `directory` (the facility's), its light
    /// node opened from `artifacts`, its homes' routes told to the
    /// facility's client. One this build does not read is refused as in
    /// need of repair, and left as it is.
    pub fn open(
        directory: &Path,
        artifacts: &Artifacts,
        facility: Facility,
        runtime: tokio::runtime::Handle,
    ) -> Result<Self, Refused> {
        let personal = space::Personal::open(directory, artifacts, Reach { facility, runtime })?;
        Ok(Space {
            personal,
            sittings: Sittings::default(),
        })
    }

    /// A kit screen's sitting opened: the kit entered in its flows held
    /// until [`Space::forget_kit`], the app in the background, or its life's
    /// end.
    pub fn hold_kit(&self) {
        self.sittings.open();
    }

    /// The sitting closed, the kit it held zeroized.
    pub fn forget_kit(&self) {
        self.sittings.close();
    }

    /// Whether the sitting holds a kit now.
    #[doc(hidden)]
    pub fn kit_held(&self) -> bool {
        self.sittings.now().holding()
    }

    /// The life of a kit a sitting holds, from this one on, in ms.
    #[doc(hidden)]
    pub fn set_kit_life(&self, ms: u64) {
        self.sittings.now().set_life(Duration::from_millis(ms));
    }

    /// `prompts`, as a flow of the sitting now asks them.
    fn within<'a>(&self, prompts: Lent<'a>) -> Asked<'a> {
        Asked::within(prompts, self.sittings.now())
    }

    /// `flow` within its sitting: the kit it entered held after, unless it
    /// is not a kit or not this space's, which is wiped, or its life from
    /// the entry ended while the flow ran; its wipe timed from the entry.
    fn with_kit<T>(
        &self,
        asked: Asked<'_>,
        flow: impl FnOnce(&Asked<'_>) -> Result<T, Error>,
    ) -> Result<T, Refused> {
        let done = flow(&asked);
        if let Some(sitting) = asked.sitting() {
            match (&done, asked.entered()) {
                (Err(Error::NotAKit | Error::WrongKit | Error::NoAgentForKit), _) => sitting.wipe(),
                (_, Some(kit)) => self.hold(sitting, kit),
                (_, None) => {}
            }
        }
        done.map_err(|error| asked.refused(error))
    }

    /// `kit` held by `sitting`, its wipe timed from its entry.
    fn hold(&self, sitting: &Arc<Sitting>, kit: Kit) {
        let at = kit.at;
        let Some(left) = sitting.keep(kit) else {
            return;
        };
        let sitting = Arc::clone(sitting);
        self.personal.host().runtime.spawn(async move {
            tokio::time::sleep(left).await;
            sitting.expire(at);
        });
    }

    pub fn grouped(&self) -> bool {
        self.personal.grouped()
    }

    /// Whether a flow returned with follows left for after it.
    pub fn behind(&self) -> bool {
        self.personal.behind()
    }

    /// The follows a flow left for after it returned.
    pub fn follow_behind(&self) -> Result<(), Refused> {
        Ok(self.personal.follow_behind()?)
    }

    /// The follows left for after a flow dropped: the next pass makes
    /// them.
    pub fn drop_behind(&self) {
        self.personal.drop_behind();
    }

    /// The personal space's state as the device holds it, the facility's
    /// parts (Tor, the notices standing) left for the node to fill.
    pub fn status(&self) -> Result<PersonalStatus, Refused> {
        let status = self.personal.status()?;
        let (matures, known) = match status.phase {
            space::Phase::Restoring { matures, kit } => (matures, Some(kit)),
            _ => (0, status.kit),
        };
        let known = known.map(KitKind::from);
        let home = status.home.map_or_else(Home::default, Home::from);
        let (kit, kit_known) = (known.unwrap_or_default(), known.is_some());
        Ok(PersonalStatus {
            phase: status.phase.into(),
            matures,
            home,
            owed: status.owed,
            kit,
            kit_known,
            delayed: status.delayed,
            ..PersonalStatus::default()
        })
    }

    /// The device's phase and the agent it is at, by its home's handle and
    /// its number there (0 with none), if they read.
    pub(crate) fn place(&self) -> Option<(Phase, ([u8; 32], u32))> {
        let status = self.personal.status().ok()?;
        let handle = status.home.map_or([0; 32], |known| known.home.handle);
        let agent = status.agent.map_or(0, |(agent, _)| agent);
        Some((status.phase.into(), (handle, agent)))
    }

    #[doc(hidden)]
    pub fn set_wait(&self, ms: u64) {
        self.personal.set_wait(ms);
    }

    /// The route a request of `purpose` to the device's home takes now.
    #[doc(hidden)]
    pub fn home_route(
        &self,
        purpose: vos_light::route::Purpose,
    ) -> Option<vos_light::route::Route> {
        let kept = self.personal.home()?;
        let routes = self
            .personal
            .host()
            .facility
            .net()
            .client()
            .routes(&vos_light::route::home(&kept.home.handle))?;
        routes.route(purpose).ok()
    }

    pub fn scope_key(&self, name: &[u8]) -> Result<[u8; 32], Refused> {
        Ok(self.personal.scope_key(name)?)
    }

    #[doc(hidden)]
    pub fn recorded(&self, device: u32) -> usize {
        self.personal.recorded(device)
    }

    pub fn sync_key(&self) -> [u8; 32] {
        self.personal.sync_key()
    }

    pub fn claim(&self, prompts: Lent<'_>, request: Claim) -> Result<Claimed, Refused> {
        let request = claim(request)?;
        Ok(self.personal.claim(&Asked::new(prompts), request)?.into())
    }

    pub fn pair_offer(&self, _prompts: Lent<'_>) -> Result<PairCode, Refused> {
        let code = self.personal.pair_offer()?;
        Ok(PairCode {
            code: code.code,
            expires_ms: code.expires_ms,
        })
    }

    pub fn pair_await(&self, prompts: Lent<'_>) -> Result<Paired, Refused> {
        Ok(self.personal.pair_await(&Asked::opener(prompts))?.into())
    }

    pub fn pair_cancel(&self) {
        self.personal.pair_cancel();
    }

    pub fn pair_join(
        &self,
        prompts: Lent<'_>,
        code: &[u8],
        label: &str,
    ) -> Result<Paired, Refused> {
        contract::label(label)?;
        Ok(self
            .personal
            .pair_join(&Asked::new(prompts), code, label)?
            .into())
    }

    /// The memberships owed, each named as this device's enrollment there
    /// names its space, once it has one.
    pub fn memberships(&self) -> Result<Vec<Membership>, Refused> {
        let all = self.personal.memberships()?;
        let enrollments = self
            .personal
            .host()
            .facility
            .inner()
            .store
            .all()
            // Unread, the memberships are listed unnamed.
            .unwrap_or_default();
        Ok(all
            .into_iter()
            .map(|owed| {
                let mut membership = Membership::from(owed);
                if let Some(enrollment) = enrollments
                    .iter()
                    .find(|enrollment| enrollment.handle == membership.handle)
                {
                    membership.enrolled = true;
                    membership.name = if enrollment.application.is_empty() {
                        format!("{}:{}", enrollment.host, enrollment.port)
                    } else {
                        enrollment.application.clone()
                    };
                }
                membership
            })
            .collect())
    }

    pub fn enroll_device(&self, prompts: Lent<'_>, owed: Membership) -> Result<(), Refused> {
        self.personal
            .enroll_device(&Asked::new(prompts), owed.into())
            .map_err(elsewhere)
    }

    pub fn confirm_device(&self, prompts: Lent<'_>, owed: Membership) -> Result<(), Refused> {
        self.personal
            .confirm_device(&Asked::new(prompts), owed.into())
            .map_err(elsewhere)
    }

    pub fn drop_enrollment(&self, owed: Membership) -> Result<(), Refused> {
        Ok(self.personal.drop_enrollment(owed.into())?)
    }

    /// Each space's leaf of the removed `device` revoked.
    pub fn revoke(&self, prompts: Lent<'_>, device: u32) -> Result<u32, Refused> {
        self.personal
            .revoke(&Asked::new(prompts), device)
            .map_err(elsewhere)
    }

    pub fn devices(&self) -> Result<Vec<Device>, Refused> {
        let all = self.personal.devices()?;
        Ok(all.into_iter().map(Into::into).collect())
    }

    pub fn kit_view(
        &self,
        prompts: Lent<'_>,
        home: Home,
        kind: KitKind,
    ) -> Result<KitView, Refused> {
        let home = home.check()?;
        let view = self.with_kit(self.within(prompts), |asked| {
            self.personal.kit_view(asked, home.into(), kind.into())
        })?;
        Ok(KitView {
            devices: view.devices.into_iter().map(Into::into).collect(),
            operations: view
                .operations
                .into_iter()
                .map(crate::job::notice)
                .collect(),
        })
    }

    pub fn remove_by_kit(
        &self,
        prompts: Lent<'_>,
        home: Home,
        kind: KitKind,
        device: u32,
    ) -> Result<Posted, Refused> {
        let home = home.check()?;
        self.with_kit(self.within(prompts), |asked| {
            self.personal
                .remove_by_kit(asked, home.into(), kind.into(), device)
        })
        .map(Into::into)
    }

    pub fn resolve_by_kit(
        &self,
        prompts: Lent<'_>,
        home: Home,
        kind: KitKind,
        index: u64,
        upheld: bool,
    ) -> Result<Posted, Refused> {
        let home = home.check()?;
        self.with_kit(self.within(prompts), |asked| {
            self.personal
                .resolve_by_kit(asked, home.into(), kind.into(), index, upheld)
        })
        .map(Into::into)
    }

    pub fn operations(&self) -> Result<Vec<Notice>, Refused> {
        let open = self.personal.operations()?;
        Ok(open.into_iter().map(crate::job::notice).collect())
    }

    pub fn remove(&self, prompts: Lent<'_>, device: u32) -> Result<Posted, Refused> {
        Ok(self.personal.remove(&Asked::new(prompts), device)?.into())
    }

    pub fn veto(&self, prompts: Lent<'_>, index: u64) -> Result<Posted, Refused> {
        Ok(self.personal.veto(&Asked::new(prompts), index)?.into())
    }

    pub fn cosign(&self, prompts: Lent<'_>, index: u64) -> Result<Posted, Refused> {
        Ok(self.personal.cosign(&Asked::new(prompts), index)?.into())
    }

    pub fn resolve(&self, prompts: Lent<'_>, index: u64, upheld: bool) -> Result<Posted, Refused> {
        Ok(self
            .personal
            .resolve(&Asked::new(prompts), index, upheld)?
            .into())
    }

    pub fn rotate_kit(&self, prompts: Lent<'_>, kind: KitKind) -> Result<Posted, Refused> {
        Ok(self
            .personal
            .rotate_kit(&Asked::new(prompts), kind.into())?
            .into())
    }

    pub fn replace_admin(&self, prompts: Lent<'_>, kind: KitKind) -> Result<Posted, Refused> {
        Ok(self
            .personal
            .replace_admin(&Asked::new(prompts), kind.into())?
            .into())
    }

    pub fn admin_offer(&self, prompts: Lent<'_>) -> Result<Vec<u8>, Refused> {
        Ok(self.personal.admin_offer(&Asked::new(prompts))?)
    }

    pub fn replace_admin_of(&self, prompts: Lent<'_>, code: &[u8]) -> Result<Posted, Refused> {
        Ok(self
            .personal
            .replace_admin_of(&Asked::new(prompts), code)?
            .into())
    }

    pub fn regroup(&self, prompts: Lent<'_>) -> Result<Posted, Refused> {
        Ok(self.personal.regroup(&Asked::new(prompts))?.into())
    }

    pub fn update(&self, prompts: Lent<'_>) -> Result<(), Refused> {
        self.personal.update(&Asked::new(prompts))?;
        Ok(())
    }

    pub fn leave(&self, prompts: Lent<'_>) -> Result<(), Refused> {
        self.personal.leave(&Asked::new(prompts))?;
        Ok(())
    }

    /// The commit a matured removal's notice asks for, then each device it
    /// carried out revoked in every space its handles name, none after a
    /// regroup: how many revokes. A revoke refused leaves the commit made, and the device
    /// listed removed, its revoke the Devices screen's.
    pub fn commit_removals(&self, prompts: Lent<'_>) -> Result<u32, Refused> {
        let carried = self.personal.update(&Asked::new(prompts))?;
        let mut revoked = 0;
        for device in carried {
            revoked += self
                .personal
                .revoke(&Asked::new(prompts), device)
                .map_err(elsewhere)?;
        }
        Ok(revoked)
    }

    pub fn restore(
        &self,
        prompts: Lent<'_>,
        request: Claim,
        old: KitKind,
    ) -> Result<Posted, Refused> {
        let request = claim(request)?;
        // The kit taken from the sitting has half its life left, at
        // least, for the new kit's words to be written down within it.
        let asked = Asked::within_reserving(prompts, self.sittings.now());
        Ok(self
            .with_kit(asked, |asked| {
                self.personal.restore(asked, request, old.into())
            })?
            .into())
    }

    pub fn restored(&self, prompts: Lent<'_>) -> Result<Claimed, Refused> {
        Ok(self
            .with_kit(self.within(prompts), |asked| self.personal.restored(asked))?
            .into())
    }

    pub fn move_home(
        &self,
        prompts: Lent<'_>,
        home: Home,
        kit: KitKind,
    ) -> Result<Claimed, Refused> {
        let home = home.check()?;
        Ok(self
            .personal
            .move_home(&Asked::new(prompts), home.into(), kit.into())?
            .into())
    }
}

impl Personal for Space {
    fn held(&self) -> bool {
        self.grouped()
    }

    fn pass(&self, now: u64) -> Result<Passed, String> {
        let passed = self.personal.pass(now).map_err(|error| error.to_string())?;
        Ok(Passed {
            notices: passed.notices.into_iter().map(crate::job::notice).collect(),
            alarms: passed.alarms,
            stopped: passed.stopped,
        })
    }

    fn acknowledge(&self, alarms: &[Alarm]) -> Result<(), String> {
        self.personal
            .acknowledge_alarms(alarms)
            .map_err(|error| error.to_string())
    }
}

impl crate::session::PersonalLink for Space {
    fn owed_source(&self, handle: &[u8; 32]) -> Result<Option<Reference>, String> {
        match self
            .personal
            .owed_source(handle)
            .map_err(|error| error.to_string())?
        {
            None => Ok(None),
            Some(bytes) => Reference::from_bytes(&bytes)
                .map(Some)
                .ok_or_else(|| "a confirmation is owed with no source kept".into()),
        }
    }

    fn enrolled(&self) {
        self.personal.enrolled();
    }

    fn home(&self) -> Option<([u8; 32], [u8; 32], Vec<vos_credentials::wire::Onion>)> {
        self.personal
            .home()
            .map(|kept| (kept.home.handle, kept.home.space, kept.onions))
    }
}
