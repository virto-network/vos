//! The node API (`docs/design/node-api.md`): one handler for every kind,
//! whichever transport brought it, given the frame's mark. Signed calls run
//! in their sessions' sequences (as `calls` says), signed queries and
//! owners' reads of their workflows are checked here, and operator kinds
//! run the operator's commands. An agent's admission (`admission`) is
//! checked before any signature or proof.

use std::collections::HashSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use vos_agent_abi::describe::Description;
use vos_agent_abi::ids::{AgentId, InstanceId, Principal};
use vos_agent_abi::schema::Schema;
use vos_agent_abi::{Decode, Encode};
use vos_api::{Kind, Mark};
use vos_wire::ingress::{
    AdmissionRefusal, AgentInfo, QueryCall, Rejection, Response, WorkflowRead,
    workflow_read_horizon,
};

use crate::node::Inner;
use crate::queries::Asked;
use crate::signature::verify;

pub(crate) mod local;
mod operator;
pub(crate) mod quic;
pub(crate) mod socket;

pub(crate) use operator::{Nonces, listed};
pub use operator::{OPERATOR_KEY, OPERATOR_PUB};

/// How far ahead a query's `not_after` may be.
const QUERY_HORIZON_MS: u64 = 300_000;
/// Large bodies ([`vos_api::LARGE`], an install's) held at once, from
/// every transport together: past them, the socket reads a large frame's
/// body only as one ends, and QUIC answers `Unavailable`.
const LARGE_BODIES: usize = 4;

pub(crate) struct Api {
    pub(crate) inner: Arc<Inner>,
    /// Owners' reads of workflows waiting now.
    waiting: AtomicUsize,
    /// The operator keys the node lists.
    operators: HashSet<[u8; 32]>,
    /// The operators' commands' nonces, until their expiries.
    nonces: Nonces,
    /// Requests the API's transports brought.
    pub(crate) frames: AtomicU64,
    /// The large bodies' places: installs', and credentialed calls'.
    pub(crate) large: Places,
    pub(crate) credentialed: Places,
}

/// A pool of large bodies' places, and how many are held.
pub(crate) struct Places {
    places: Arc<smol::lock::Semaphore>,
    held: Arc<AtomicUsize>,
    #[cfg(any(test, feature = "dump"))]
    most: usize,
}

/// A place taken from [`Places`], given back when dropped.
pub(crate) struct Place {
    _place: smol::lock::SemaphoreGuardArc,
    held: Arc<AtomicUsize>,
}

impl Drop for Place {
    fn drop(&mut self) {
        self.held.fetch_sub(1, Ordering::SeqCst);
    }
}

impl Places {
    fn new(most: usize) -> Self {
        Self {
            places: Arc::new(smol::lock::Semaphore::new(most)),
            held: Arc::new(AtomicUsize::new(0)),
            #[cfg(any(test, feature = "dump"))]
            most,
        }
    }

    fn held(&self, place: smol::lock::SemaphoreGuardArc) -> Place {
        self.held.fetch_add(1, Ordering::SeqCst);
        Place {
            _place: place,
            held: Arc::clone(&self.held),
        }
    }

    /// A place, if one is free now.
    pub(crate) fn try_take(&self) -> Option<Place> {
        self.places.try_acquire_arc().map(|place| self.held(place))
    }

    /// A place, once one is free.
    pub(crate) async fn take(&self) -> Place {
        let place = self.places.acquire_arc().await;
        self.held(place)
    }

    /// The places free now, without taking one.
    #[cfg(any(test, feature = "dump"))]
    fn free(&self) -> usize {
        self.most.saturating_sub(self.held.load(Ordering::SeqCst))
    }
}

/// Credentialed calls' bodies past a call's limit held at once, from
/// every transport together, apart from the installs' large bodies. A
/// credentialed call gives its place back once its proof is verified, so
/// they bound proofs held and verified, not calls waiting to apply: about
/// 100 MiB of them at their largest, as many as a gateway's HTTP holds
/// (`vos_http::CREDENTIALED_LARGE`).
pub const CREDENTIALED_BODIES: usize = 64;

/// A large body's place among those its kind's pool holds, given back when
/// dropped: by the transport once the answer is out, or by a credentialed
/// call once its proof is verified.
pub(crate) type LargePlace = Box<dyn Send>;

/// Which large bodies' pool a request of `kind` with a body of `body`
/// bytes takes a place in, if any: an install's past
/// [`vos_api::LARGE`], a credentialed call's past a call's limit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Large {
    Install,
    Credentialed,
}

fn large(kind: Kind, body: u32) -> Option<Large> {
    match kind {
        Kind::Install if body > vos_api::LARGE => Some(Large::Install),
        Kind::Credentialed if body > Kind::Call.limit() => Some(Large::Credentialed),
        _ => None,
    }
}

impl Api {
    /// The places the frame `reader` has part read takes one of, if its
    /// body is large.
    fn large_places(&self, reader: &vos_api::Reader, framing: vos_api::Framing) -> Option<&Places> {
        let header = reader.header()?;
        let body = header.body(framing)?;
        self.places(Kind::from_u16(header.kind)?, body)
    }

    /// The places a request of `kind` with a body of `body` bytes takes one
    /// of, if its body is large.
    fn places(&self, kind: Kind, body: u32) -> Option<&Places> {
        match large(kind, body)? {
            Large::Install => Some(&self.large),
            Large::Credentialed => Some(&self.credentialed),
        }
    }

    /// The credentialed calls' places free now.
    #[cfg(any(test, feature = "dump"))]
    pub(crate) fn credentialed_free(&self) -> usize {
        self.credentialed.free()
    }
}

fn decode<T: Decode>(body: &[u8]) -> Result<T, Response> {
    T::decode_exact(body).ok_or(Response::Rejected(Rejection::Malformed))
}

impl Api {
    pub(crate) fn new(inner: Arc<Inner>, operators: HashSet<[u8; 32]>, nonces: Nonces) -> Self {
        Self {
            inner,
            waiting: AtomicUsize::new(0),
            operators,
            nonces,
            frames: AtomicU64::new(0),
            large: Places::new(LARGE_BODIES),
            credentialed: Places::new(CREDENTIALED_BODIES),
        }
    }

    /// The answer to a request of `kind` marked `mark` holding `body`,
    /// which came by a transport holding `large`, its body's place if it is
    /// large, in SCALE. The mark is a gateway's word, trusted as any API
    /// client is; an unmarked request counts as clearnet.
    pub(crate) async fn handle(
        &self,
        kind: Kind,
        mark: Mark,
        body: Vec<u8>,
        large: Option<LargePlace>,
    ) -> Vec<u8> {
        self.frames.fetch_add(1, Ordering::Relaxed);
        // The space's own, from the header: no body decoded.
        if !self.inner.settings.onion.admits(kind, mark) {
            return match kind {
                Kind::Schema | Kind::Devices | Kind::Description => Option::<Schema>::None.encode(),
                _ => Response::Rejected(Rejection::Admission(AdmissionRefusal::OnionOnly)).encode(),
            };
        }
        match kind {
            Kind::NodeKey => self.inner.node_id.encode(),
            Kind::Time => (self.inner.clock)().encode(),
            Kind::AgentInfo => AgentId::decode_exact(&body)
                .and_then(|agent| self.agent_info(agent))
                .encode(),
            // An onion-only agent's schema is read through the onion alone.
            Kind::Schema => <(AgentId, InstanceId)>::decode_exact(&body)
                .filter(|(agent, _)| self.inner.admits(*agent, mark, None).is_ok())
                .and_then(|(agent, instance)| self.schema(agent, instance))
                .encode(),
            Kind::Description => match <(AgentId, InstanceId)>::decode_exact(&body)
                .filter(|(agent, _)| self.inner.admits(*agent, mark, None).is_ok())
                .and_then(|(agent, instance)| self.description(agent, instance))
            {
                Some(description) => [&[1], &description[..]].concat(),
                None => vec![0],
            },
            // A device window computes the programs it names the first time:
            // on an executor, once a release.
            Kind::Devices => match <(AgentId, InstanceId)>::decode_exact(&body)
                .filter(|(agent, _)| self.inner.admits(*agent, mark, None).is_ok())
            {
                Some((agent, instance)) => self.inner.device_window(agent, instance).await,
                None => None,
            }
            .encode(),
            _ => self.respond(kind, mark, body, large).await.encode(),
        }
    }

    /// The answer to a kind answering a [`Response`].
    async fn respond(
        &self,
        kind: Kind,
        mark: Mark,
        body: Vec<u8>,
        large: Option<LargePlace>,
    ) -> Response {
        if kind.operator() {
            return self.operated(kind, body).await;
        }
        match kind {
            Kind::Call => match decode(&body) {
                Ok((agent, call)) => self.inner.client_call(agent, mark, call).await,
                Err(answer) => answer,
            },
            Kind::Query => match decode(&body) {
                Ok((agent, query)) => self.query(agent, mark, query).await,
                Err(answer) => answer,
            },
            Kind::Workflow => match decode(&body) {
                Ok((agent, read)) => self.workflow(agent, mark, read).await,
                Err(answer) => answer,
            },
            // The body goes once decoded; the proof and the place go once
            // the proof is verified.
            Kind::Credentialed => match decode(&body) {
                Ok((agent, call)) => {
                    drop(body);
                    if let Err(answer) = self.inner.admits(agent, mark, None) {
                        return answer;
                    }
                    self.inner.credentialed(agent, call, large).await
                }
                Err(answer) => answer,
            },
            _ => Response::Rejected(Rejection::Malformed),
        }
    }

    /// Agent `agent`'s creation record and replicas, when this node knows
    /// of it.
    fn agent_info(&self, agent: AgentId) -> Option<AgentInfo> {
        let known = self.inner.directory.get(agent)?;
        let replicas = known
            .placement
            .replicas
            .iter()
            .filter_map(|replica| self.inner.contact(*replica))
            .collect();
        Some(AgentInfo {
            record: known.record.clone(),
            replicas,
        })
    }

    async fn query(&self, agent: AgentId, mark: Mark, query: QueryCall) -> Response {
        let run = match self.inner.present(agent) {
            Ok(run) => run,
            Err(error) => return error.into(),
        };
        if let Err(answer) = self.inner.admits(agent, mark, None) {
            return answer;
        }
        let message = query.message(&run.shared.identity);
        if let Err(answer) = self
            .signed(
                query.key,
                message,
                query.signature,
                query.not_after,
                QUERY_HORIZON_MS,
            )
            .await
        {
            return answer;
        }
        let asked = Asked {
            caller: Principal::Client(query.key),
            instance: query.instance,
            method: query.method,
            arguments: query.arguments,
        };
        self.inner
            .client_query(agent, asked, query.consistency)
            .await
    }

    /// An owner's read of a workflow's status, waiting for it to end, as
    /// long as it asks and the node allows, and only while fewer reads than
    /// the node allows wait: past them, it answers at once.
    async fn workflow(&self, agent: AgentId, mark: Mark, read: WorkflowRead) -> Response {
        let run = match self.inner.present(agent) {
            Ok(run) => run,
            Err(error) => return error.into(),
        };
        if let Err(answer) = self.inner.admits(agent, mark, None) {
            return answer;
        }
        let message = read.message(&run.shared.identity);
        let horizon = workflow_read_horizon(read.wait_ms);
        if let Err(answer) = self
            .signed(read.key, message, read.signature, read.not_after, horizon)
            .await
        {
            return answer;
        }
        let settings = &self.inner.settings;
        let place = (read.wait_ms > 0)
            .then(|| crate::Held::take(&self.waiting, settings.workflow_waits))
            .flatten();
        let wait = match place {
            Some(_) => Duration::from_millis(read.wait_ms).min(settings.workflow_wait),
            None => Duration::ZERO,
        };
        let answer = self
            .inner
            .client_workflow(agent, read.key, read.workflow, read.consistency, wait)
            .await;
        drop(place);
        answer
    }

    /// That `key` signed `message`, good until `not_after`, at most
    /// `horizon` ms past the node's time: checked off the leaders' thread,
    /// then against the node's clock.
    async fn signed(
        &self,
        key: [u8; 32],
        message: Vec<u8>,
        signature: [u8; 64],
        not_after: u64,
        horizon: u64,
    ) -> Result<(), Response> {
        let signed = self
            .inner
            .offload({
                let stats = Arc::clone(&self.inner.stats);
                move || {
                    let started = Instant::now();
                    let signed = verify(&key, &message, &signature);
                    stats.verify.took(started.elapsed());
                    signed
                }
            })
            .await;
        match signed {
            Some(true) => {}
            Some(false) => return Err(Response::Rejected(Rejection::BadSignature)),
            None => return Err(Response::Unavailable),
        }
        let now = (self.inner.clock)();
        if not_after < now || not_after > now.saturating_add(horizon) {
            return Err(Response::Rejected(Rejection::StaleQuery { now }));
        }
        Ok(())
    }

    /// An installed instance's schema, so clients call methods by name.
    fn schema(&self, agent: AgentId, instance: InstanceId) -> Option<Schema> {
        self.inner
            .installed(agent, instance)
            .map(|installed| installed.schema)
    }

    /// What this node kept of an installed instance's package, of the ELF
    /// installed and no other, and only while its methods are the installed
    /// schema's, whatever wrote it.
    fn description(&self, agent: AgentId, instance: InstanceId) -> Option<Vec<u8>> {
        let installed = self.inner.installed(agent, instance)?;
        let elf = installed.derivation.elf;
        let kept = self.inner.store.description(agent, instance, &elf);
        let kept = kept.unwrap_or_else(|error| {
            tracing::warn!("a chip's description was not read: {error:?}");
            None
        })?;
        let agrees = matches!(
            Description::read(&kept),
            Ok(Some(description)) if description.is_of(&installed.schema)
        );
        if !agrees {
            tracing::warn!("a chip's description is not of its schema's methods: not answered");
        }
        agrees.then_some(kept)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An install takes an install's place past [`vos_api::LARGE`], a
    /// credentialed call a credentialed call's past a call's limit, and no
    /// other kind takes one at any size.
    #[test]
    fn large_bodies_take_their_kinds_places() {
        let call = Kind::Call.limit();
        assert_eq!(large(Kind::Install, vos_api::LARGE), None);
        assert_eq!(
            large(Kind::Install, vos_api::LARGE + 1),
            Some(Large::Install)
        );
        assert_eq!(large(Kind::Credentialed, call), None);
        assert_eq!(
            large(Kind::Credentialed, call + 1),
            Some(Large::Credentialed)
        );
        assert_eq!(
            large(Kind::Credentialed, Kind::Credentialed.limit()),
            Some(Large::Credentialed)
        );
        for kind in [Kind::Call, Kind::Query, Kind::Workflow, Kind::Grant] {
            assert_eq!(large(kind, kind.limit()), None, "{kind:?}");
            assert_eq!(large(kind, u32::MAX), None, "{kind:?}");
        }
    }
}
