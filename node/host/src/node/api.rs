//! The node's own API: its counters, its agents created, replaced and
//! called, their state, and its API served on a socket and over QUIC.

use std::future::Future;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Instant;

use vos_agent_abi::ids::{AgentId, InstanceId, MethodId, Principal, Session};
use vos_agent_abi::records::unstored;
use vos_agent_abi::result::Outcome;
use vos_agent_abi::{Decode, keys};
use vos_wire::batch::{Admin, Message, Request};
use vos_wire::ingress::{Grant, NodeId};
use vos_wire::peer::{NodeNumber, Placement};
use vraft::Role;

use super::{CallError, Error, Inner, Node, Pending, ReplaceError, Reply};
use crate::asking::PAUSE;
use crate::lock;
use crate::queries::Asked;
use crate::store::Snapshot;

impl Inner {
    /// This node's replica of `agent`, if it runs one: its Raft state, or
    /// `Unavailable` if the store cannot be read.
    pub(crate) fn replica_status(&self, agent: AgentId) -> vos_wire::ingress::Response {
        use vos_wire::ingress::Response;
        let Some(run) = self.run(agent) else {
            return Response::NoAgent;
        };
        let state = run.shared.state();
        let snapshot = self.store.snapshot();
        // No count is none held; one that does not read is no answer.
        let sessions = match snapshot.get(agent, &vos_agent_abi::keys::live_sessions()) {
            Ok(None) => Some(0),
            Ok(Some(bytes)) => unstored(&bytes)
                .and_then(|bytes| u64::decode(bytes).ok())
                .map(|(live, _)| live),
            Err(_) => None,
        };
        let outbox = snapshot
            .scan(agent, &vos_agent_abi::keys::outbox_prefix(), None)
            .try_fold(0u64, |count, row| row.map(|_| count + 1));
        let (Ok(rows), Ok(last), Some(sessions), Ok(outbox)) = (
            self.store.agent_rows(agent),
            self.store.last_log_index(agent),
            sessions,
            outbox,
        ) else {
            return Response::Unavailable;
        };
        let last = last.unwrap_or(0);
        Response::Status(vos_wire::ingress::ReplicaStatus {
            term: state.term,
            leads: state.role == Role::Leader,
            leader: state.leader,
            commit: state.commit,
            applied: state.applied,
            log_start: rows.log_start,
            last_index: last.max(rows.log_start),
            halted: self.halted.load(Ordering::SeqCst),
            sessions,
            outbox,
            placement_term: self.placement(agent).map_or(0, |placement| placement.term),
        })
    }
}

/// A row of `what` that does not read.
fn unreadable(what: &str) -> CallError {
    CallError::Failed(format!("{what}'s row does not read"))
}

impl Inner {
    /// A snapshot of `agent`'s state holding every call answered before:
    /// its replica here leads it, as a read index confirms, once it applied
    /// what was committed, however long the disk takes.
    pub(super) async fn confirmed(&self, agent: AgentId) -> Result<Snapshot, CallError> {
        loop {
            let read = async {
                self.leading(agent).await?;
                self.read_index(agent).await
            };
            match read.await {
                // Not yet: it has more to apply.
                Err(CallError::Failed(_)) => smol::Timer::after(PAUSE).await,
                read => return read.map(|_| self.store.snapshot()),
            };
        }
    }
}

impl Node {
    /// The node's identity, its public key, which its TLS presents.
    pub fn id(&self) -> NodeId {
        self.inner.node_id
    }

    /// Create an agent running the node's agent program, replicated on
    /// this node alone. Blocks until its record is durable.
    pub fn create_agent(&self) -> Result<AgentId, CallError> {
        self.create_replicated(Vec::new())
    }

    /// Create an agent replicated on `replicas`. Blocks until a majority
    /// of them hold its record.
    pub fn create_replicated(&self, replicas: Vec<NodeNumber>) -> Result<AgentId, CallError> {
        smol::block_on(self.creating(replicas))
    }

    /// [`Node::create_agent`], awaited. The creation goes on to its end though
    /// this is dropped.
    pub fn create_agent_async(&self) -> impl Future<Output = Result<AgentId, CallError>> + use<> {
        self.creating(Vec::new())
    }

    fn creating(
        &self,
        replicas: Vec<NodeNumber>,
    ) -> impl Future<Output = Result<AgentId, CallError>> + use<> {
        let inner = Arc::clone(&self.inner);
        let created = async move { inner.create_agent(replicas).await };
        let created = self.inner.run_whole(created);
        async move { created.await.unwrap_or(Err(CallError::Stopped)) }
    }

    /// Create the space's representative replicated on `replicas`: on the
    /// space's first founding node alone, once. Blocks until a majority of
    /// them hold its record.
    pub fn create_representative(&self, replicas: Vec<NodeNumber>) -> Result<AgentId, CallError> {
        let inner = Arc::clone(&self.inner);
        smol::block_on(
            self.inner
                .runtime
                .spawn(async move { inner.create_representative(replicas).await }),
        )
    }

    /// The space's representative, when the space has a genesis.
    pub fn representative(&self) -> Option<AgentId> {
        self.inner.representative()
    }

    /// The alerts the representative's leaders here raised about its
    /// anchors, oldest first, the latest few.
    pub fn anchor_alerts(&self) -> Vec<crate::AnchorAlert> {
        self.inner.anchor_alerts()
    }

    /// The space's registration at `venue`, signed as a founder: this
    /// node's key and its signature over the registration digest of the
    /// space and `controller` (`vos_anchor::register_digest`). None when
    /// the node is of no space, or its genesis does not name this node's
    /// key: only a founding node signs one.
    pub fn sign_registration(
        &self,
        venue: &vos_agent_abi::vos_anchor::VenueId,
        controller: &[u8; 32],
    ) -> Option<([u8; 32], [u8; 64])> {
        use ed25519_dalek::Signer;
        let key = &self.inner.node_key;
        let public = key.verifying_key().to_bytes();
        let genesis = self.inner.genesis()?;
        if !genesis.nodes.iter().any(|(_, founder)| *founder == public) {
            return None;
        }
        let space = vos_agent_abi::vos_anchor::space_id(genesis);
        let digest = vos_agent_abi::vos_anchor::register_digest(venue, &space, controller);
        Some((public, key.sign(&digest).to_bytes()))
    }

    /// Replace `agent`'s replica `remove` by node `add`: the replicas once
    /// the change committed.
    pub fn replace(
        &self,
        agent: AgentId,
        remove: NodeNumber,
        add: NodeNumber,
    ) -> Result<Vec<NodeNumber>, ReplaceError> {
        let inner = Arc::clone(&self.inner);
        smol::block_on(
            self.inner
                .runtime
                .spawn(async move { inner.replace(agent, remove, add).await }),
        )
    }

    /// Where `agent` runs, as this node last heard.
    pub fn placement(&self, agent: AgentId) -> Option<Placement> {
        self.inner.placement(agent)
    }

    /// This node's replica of `agent`, as the operator's status route
    /// reports it, if it runs one.
    pub fn replica(&self, agent: AgentId) -> Option<vos_wire::ingress::ReplicaStatus> {
        match self.inner.replica_status(agent) {
            vos_wire::ingress::Response::Status(status) => Some(status),
            _ => None,
        }
    }

    /// Whether this node's replica leads `agent`'s group.
    pub fn leads(&self, agent: AgentId) -> bool {
        self.inner
            .run(agent)
            .is_some_and(|run| run.shared.state().role == Role::Leader)
    }

    /// The prover worker's backlog as its last step left it: none while no
    /// worker runs, or before its first step.
    #[cfg(feature = "proofs")]
    pub fn prover_backlog(&self) -> Option<vos_node_prover::Backlog> {
        *crate::lock(&self.inner.backlog)
    }

    /// Every agent this node knows of, in the order of their ids: one made
    /// under another agent program than the node's is among them, and has
    /// no replica here ([`Node::applied`]).
    pub fn agents(&self) -> Vec<AgentId> {
        let mut agents: Vec<AgentId> = lock(&self.inner.directory.known).keys().copied().collect();
        agents.sort_unstable();
        agents
    }

    /// Whether `agent` was made under the agent program this node runs, and
    /// may run here: none for an agent it does not know.
    pub fn runs(&self, agent: AgentId) -> Option<bool> {
        let known = self.inner.directory.get(agent)?;
        Some(known.record.program == self.inner.program_hash)
    }

    /// Whether nothing answers for `agent` here any more, until the node
    /// starts again: the store or the node's thread failed, or the agent's
    /// replica or its leader loop stopped for good. True too of an agent being
    /// deleted, and of one this node does not run ([`Node::runs`]). Read from
    /// memory, at once.
    pub fn stopped(&self, agent: AgentId) -> bool {
        let thread = self.runtime.as_ref();
        if self.inner.storage.failed()
            || self.inner.halted.load(Ordering::SeqCst)
            || thread.is_none_or(|thread| thread.is_finished())
        {
            return true;
        }
        self.inner
            .run(agent)
            .is_none_or(|run| run.shared.state().stopped || self.inner.leaderless(&run.shared))
    }

    /// When the oldest of the writes the store has yet to take was queued, of
    /// whichever agent: none while it has none to take. Read from memory, at
    /// once.
    pub fn writing_since(&self) -> Option<Instant> {
        self.inner.storage.oldest()
    }

    /// The instances installed in `agent`, in order, on state holding every
    /// call answered before: from this node's replica, which must lead it.
    pub fn instances(
        &self,
        agent: AgentId,
    ) -> impl Future<Output = Result<Vec<InstanceId>, CallError>> + use<> {
        let inner = Arc::clone(&self.inner);
        async move {
            let prefix = keys::installed_prefix();
            let snapshot = inner.confirmed(agent).await?;
            snapshot
                .scan(agent, &prefix, None)
                .map(|row| {
                    let (key, _) = row.map_err(|_| unreadable("an install"))?;
                    let instance = key[prefix.len()..].try_into();
                    let instance = instance.map_err(|_| unreadable("an install"))?;
                    Ok(InstanceId(u32::from_be_bytes(instance)))
                })
                .collect()
        }
    }

    /// The version of `agent`'s state: how many work results it applied.
    /// Each may hold several calls, installs, timers' steps and messages,
    /// and counts though none changed what a chip keeps: a refused call and
    /// a sweep of old sessions do. On state holding every call answered
    /// before: from this node's replica, which must lead it.
    pub fn version(&self, agent: AgentId) -> impl Future<Output = Result<u64, CallError>> + use<> {
        let inner = Arc::clone(&self.inner);
        async move {
            let snapshot = inner.confirmed(agent).await?;
            crate::fault::read::<u64>(&snapshot, agent, &keys::version())
                .map(|version| version.unwrap_or(0))
                .map_err(|fault| CallError::Failed(fault.message().to_string()))
        }
    }

    /// The session client `key` last called `agent` in, as the agent holds
    /// it, its next sequence the one after the last consumed: for the
    /// key's one client to go on in ([`crate::client::Client::resume`])
    /// when none of its calls is under way, as after this node started, if
    /// the key calls through it alone. None once the agent holds none. With
    /// it, the agent's time there, in milliseconds: its last batch's. On
    /// state holding every call answered before: from this node's replica,
    /// which must lead it.
    pub fn session(
        &self,
        agent: AgentId,
        key: [u8; 32],
    ) -> impl Future<Output = Result<(Option<crate::client::Kept>, u64), CallError>> + use<> {
        let inner = Arc::clone(&self.inner);
        async move {
            let snapshot = inner.confirmed(agent).await?;
            let unread = |_: crate::fault::Fault| unreadable("a session");
            // A key's sessions sit together, by their names and times.
            let mut prefix = keys::session_index(&Session {
                key,
                name: [0; 16],
                t0: 0,
            });
            prefix.truncate(prefix.len() - 16 - 8);
            let mut last: Option<(u64, crate::client::Kept)> = None;
            for row in snapshot.scan(agent, &prefix, None) {
                let (row, _) = row.map_err(|_| unreadable("a session"))?;
                let (name, t0) = row[prefix.len()..]
                    .split_first_chunk::<16>()
                    .ok_or_else(|| unreadable("a session"))?;
                let t0 = t0.try_into().map_err(|_| unreadable("a session"))?;
                let session = Session {
                    key,
                    name: *name,
                    t0: u64::from_be_bytes(t0),
                };
                let mark =
                    crate::calls::session_mark(&snapshot, agent, &session).map_err(unread)?;
                let Some((_, Some(mark))) = mark else {
                    continue;
                };
                if last.is_none_or(|(time, _)| mark.time >= time) {
                    let kept = crate::client::Kept {
                        name: session.name,
                        t0: session.t0,
                        next: mark.sequence + 1,
                    };
                    last = Some((mark.time, kept));
                }
            }
            let time = crate::fault::read::<u64>(&snapshot, agent, &keys::batch_time())
                .map_err(|_| unreadable("the time"))?;
            Ok((last.map(|(_, kept)| kept), time.unwrap_or(0)))
        }
    }

    /// The clients `agent` gives a role, by their keys, on state holding
    /// every call answered before: from this node's replica, which must lead
    /// it.
    pub fn members(
        &self,
        agent: AgentId,
    ) -> impl Future<Output = Result<Vec<[u8; 32]>, CallError>> + use<> {
        let inner = Arc::clone(&self.inner);
        async move {
            // A client's row ends with its key.
            let mut prefix = keys::member(&Principal::Client([0; 32]));
            prefix.truncate(prefix.len() - 32);
            let snapshot = inner.confirmed(agent).await?;
            snapshot
                .scan(agent, &prefix, None)
                .map(|row| {
                    let (key, _) = row.map_err(|_| unreadable("a role"))?;
                    let client = key[prefix.len()..].try_into();
                    client.map_err(|_| unreadable("a role"))
                })
                .collect()
        }
    }

    /// The last index this node's replica of `agent` applied.
    pub fn applied(&self, agent: AgentId) -> Option<u64> {
        Some(self.inner.run(agent)?.shared.state().applied)
    }

    /// Install a package as `instance` of `agent`: the ELF its chip's
    /// crate built, from which the node derives its programs, stored and
    /// pooled, and its roles' bytes. The install is queued and answered
    /// with its derivation, encoded.
    pub fn install(
        &self,
        agent: AgentId,
        instance: InstanceId,
        elf: &[u8],
        roles: Vec<(Vec<u8>, u8)>,
    ) -> impl Future<Output = Result<Reply, CallError>> + use<> {
        let inner = Arc::clone(&self.inner);
        let elf = elf.to_vec();
        // On the node's thread, as every queueing is.
        self.inner.runtime.spawn(async move {
            inner
                .install(agent, instance, elf, roles)
                .await
                .map(|answered| answered.reply)
        })
    }

    /// The names of the extensions the node has ([`crate::Config::extensions`]).
    pub fn extensions(&self) -> Vec<String> {
        self.inner.host.extensions.names()
    }

    /// Let the chip at `instance` of `agent` ask the extension called `name`,
    /// or, not `granted`, no more: from its next request on. Refused where this
    /// node has applied no chip's install. It is of this node alone, and of the
    /// program there: an install over it, of the same one too, takes it back as
    /// this node applies it, and so does [`Node::retire`]. It goes with the
    /// agent's replica, and when that catches up by a snapshot; no file of the
    /// agent has it. Answered once it is on the disk, written though this is
    /// dropped.
    pub fn grant(
        &self,
        agent: AgentId,
        instance: InstanceId,
        name: &str,
        granted: bool,
    ) -> impl Future<Output = Result<(), CallError>> + use<> {
        let (inner, name) = (Arc::clone(&self.inner), name.to_string());
        let written = async move { inner.grant(agent, instance, name, granted).await };
        let written = self.inner.run_whole(written);
        async move { written.await.unwrap_or(Err(CallError::Stopped)) }
    }

    /// The requests of `agent`'s chips that extensions hold here, those
    /// nobody waits for any more among them: 16 at most. Read from memory, at
    /// once.
    pub fn held_by_extensions(&self, agent: AgentId) -> usize {
        let run = self.inner.run(agent);
        run.map_or(0, |run| {
            run.agent.held_by_extensions.load(Ordering::Relaxed)
        })
    }

    /// The names of the extensions the chip at `instance` of `agent` may
    /// ask, in order, those the node does not have among them.
    pub fn grants(&self, agent: AgentId, instance: InstanceId) -> Result<Vec<String>, CallError> {
        self.inner.present(agent)?;
        let grants = self.inner.store.grants(agent, instance);
        grants.map_err(|error| CallError::Failed(error.to_string()))
    }

    /// Grant `principal` a role in `agent`, or (`None`) revoke it.
    pub fn set_role(
        &self,
        agent: AgentId,
        principal: Principal,
        role: Option<u8>,
    ) -> impl Future<Output = Result<Reply, CallError>> + use<> {
        let inner = Arc::clone(&self.inner);
        self.inner.runtime.spawn(async move {
            inner
                .admin(agent, Admin::SetRole(Grant { principal, role }))
                .await
                .map(|answered| answered.reply)
        })
    }

    /// Have `agent` record its cut, and report its root there, at every
    /// window (`true`), as an issuer does, or only at the windows a read
    /// waits on (`false`).
    pub fn report_every_window(
        &self,
        agent: AgentId,
        every: bool,
    ) -> impl Future<Output = Result<Reply, CallError>> + use<> {
        let inner = Arc::clone(&self.inner);
        self.inner.runtime.spawn(async move {
            inner
                .admin(agent, Admin::ReportEveryWindow(every))
                .await
                .map(|answered| answered.reply)
        })
    }

    /// Retire device kernel `method`'s previous release in `instance` of
    /// `agent` at `at_ms`, if that is earlier than its date (now included):
    /// answered with the date kept, if one is, encoded.
    pub fn retire(
        &self,
        agent: AgentId,
        instance: InstanceId,
        method: MethodId,
        at_ms: u64,
    ) -> impl Future<Output = Result<Reply, CallError>> + use<> {
        let inner = Arc::clone(&self.inner);
        self.inner.runtime.spawn(async move {
            inner
                .admin(
                    agent,
                    Admin::Retire {
                        instance,
                        method,
                        at_ms,
                    },
                )
                .await
                .map(|answered| answered.reply)
        })
    }

    /// Retire device format `format` in `agent` at `at_ms`, if that is
    /// earlier than its date (now included), through the agent's log, so
    /// every replica refuses its proofs: answered with the date kept,
    /// encoded; a format the release does not admit fails `Unknown`.
    pub fn retire_format(
        &self,
        agent: AgentId,
        format: u32,
        at_ms: u64,
    ) -> impl Future<Output = Result<Reply, CallError>> + use<> {
        let inner = Arc::clone(&self.inner);
        self.inner.runtime.spawn(async move {
            inner
                .admin(agent, Admin::RetireFormat { format, at_ms })
                .await
                .map(|answered| answered.reply)
        })
    }

    /// A client request to `agent`, answered once its step is applied here.
    pub fn call(
        &self,
        agent: AgentId,
        request: Request,
    ) -> impl Future<Output = Result<Reply, CallError>> + use<> {
        let call = self.inner.call(agent, request);
        async move { call.await.map(|answered| answered.reply) }
    }

    /// Run a query handler on `agent`'s applied state. It never enters the
    /// log; its time and seed are the last applied work result's.
    pub fn query(
        &self,
        agent: AgentId,
        caller: Principal,
        instance: InstanceId,
        method: MethodId,
        arguments: Vec<u8>,
    ) -> impl Future<Output = Result<Outcome, CallError>> + use<> {
        let inner = Arc::clone(&self.inner);
        let asked = Asked {
            caller,
            instance,
            method,
            arguments,
        };
        async move { inner.query(agent, asked).await }
    }

    /// Queue a message for `target` as delivery from its sender would.
    /// Delivery orders each pair's messages; this does not, so a test can
    /// deliver out of order.
    pub fn deliver(&self, target: AgentId, message: Message) -> Result<(), CallError> {
        self.inner.push(target, Pending::Message(message))
    }

    /// How long its stages took since it started, as its operator's stats
    /// route reports them.
    pub fn stats(&self) -> vos_wire::ingress::Stats {
        self.inner.stats()
    }

    /// Serve the node API to a client in this process: its end, which
    /// holds nothing of the node.
    pub(crate) fn serve_local(&self) -> crate::api::local::Local {
        let (requests, served) = smol::channel::unbounded();
        let (stop, stopped) = smol::channel::bounded(1);
        let task = self.inner.runtime.spawn(crate::api::local::serve(
            Arc::clone(&self.api),
            served,
            stopped,
        ));
        let mut fronts = lock(&self.fronts);
        // Those whose clients are gone have ended.
        fronts.retain(|(task, _)| !task.is_finished());
        fronts.push((task, stop));
        crate::api::local::Local { requests }
    }

    /// Serve the node API on a unix socket at `path`, its file given
    /// `mode`: whoever may write to it may send any request. A stale
    /// socket file is replaced; a lock file beside it refuses a second node
    /// given the same path.
    pub fn serve_socket(&self, path: &Path, mode: u32) -> Result<(), Error> {
        let bound = crate::api::socket::bind(path, mode).map_err(Error::Data)?;
        let settings = &self.inner.settings;
        let (stop, stopped) = smol::channel::bounded(1);
        let task = self.inner.runtime.spawn(crate::api::socket::serve(
            Arc::clone(&self.api),
            bound,
            settings.api_connections,
            settings.api_in_flight,
            settings.api_frame_deadline,
            stopped,
        ));
        lock(&self.fronts).push((task, stop));
        Ok(())
    }

    /// Serve the node API over QUIC on `listen` (`127.0.0.1:0` picks a
    /// port), to the clients whose keys `gateways` lists, checked at the
    /// handshake: the address it listens on. A listed key is a transport's
    /// admission, no authority.
    pub fn serve_quic(
        &self,
        listen: SocketAddr,
        gateways: Vec<[u8; 32]>,
    ) -> Result<SocketAddr, Error> {
        let settings = &self.inner.settings;
        let limits = crate::api::quic::Limits {
            connections: settings.api_connections,
            in_flight: settings.api_in_flight,
            deadline: settings.api_frame_deadline,
        };
        let served = crate::api::quic::serve(
            Arc::clone(&self.api),
            &self.secret,
            listen,
            gateways,
            limits,
        )
        .map_err(|error| Error::Data(format!("{listen}: {error}")))?;
        let local = served
            .local_addr()
            .map_err(|error| Error::Data(error.to_string()))?;
        *lock(&self.quic_api) = Some(served);
        Ok(local)
    }
}
