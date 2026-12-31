//! A node's start and stop: its data directory, its store and blobs, its
//! threads, and its space's network.

use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread::JoinHandle;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use ed25519_dalek::SigningKey;
use vnet::{Arrivals, Network};
use vos_agent_abi::ids::AgentId;
use vos_agent_abi::ids::ProgramHash;
use vos_pvm::PvmBackend;
use vos_pvm::pool::{CodeHash, MachinePool, OuterMachines, PoolError};
use vos_wire::ingress::NodeId;
use vos_wire::peer::{CreationRecord, NodeNumber, Placement};
use vos_wire::reserves;

use super::{Config, Counters, Directory, Error, Inner, Node, Peers, Run, Settings, Tasks};
use crate::blobs::Blobs;
use crate::executor::Executors;
use crate::net::{self, Driving, Numbered};
use crate::pvm::Machines;
use crate::storage::StorageThread;
use crate::store::{Fjall, PersistMode};
use crate::{lock, random};

/// The node's data directory: its store, its keys and its API's socket. A
/// stopped node's store may be opened at `STORE` in it.
pub const STORE: &str = "store";
const BLOBS: &str = "blobs";
/// The node's public key, in hex, in its data directory: for operator
/// commands on the node's host to sign for it, and to pin its QUIC by.
pub const NODE_KEY: &str = "node.key";

impl Node {
    /// Open the node's data directory `data` (its store and its keys),
    /// join its space and start every agent it replicates.
    pub fn open(data: impl AsRef<Path>, config: Config) -> Result<Self, Error> {
        // Decided once for the process and logged; the agent program's
        // machines run on it.
        vos_pvm::backend::backend_choice().map_err(Error::Backend)?;
        if config.refine_gas < reserves::min_refine_gas(config.max_inputs.max(1)) {
            return Err(Error::Gas);
        }
        let devices = crate::credentialed::DevicePrograms::admitting(&config.device_formats)
            .ok_or(Error::Formats)?;
        let data = data.as_ref().to_path_buf();
        private_dir(&data).map_err(Error::Data)?;
        let store =
            Fjall::open_tuned(data.join(STORE), config.store_tuning()).map_err(|error| {
                match crate::store::LayoutMismatch::of(&error) {
                    Some(mismatch) => Error::Data(mismatch.to_string()),
                    None => Error::Store(error),
                }
            })?;
        let secret = node_secret(&store)?;
        let operators = crate::api::listed(&data, &config.operators, config.local_operator)
            .map_err(Error::Data)?;
        let nonces = crate::api::Nonces::load(&store, (config.clock)(), config.operator_nonces)?;
        // Each run's pair heartbeat outranks the last run's, whatever the
        // clock did between them.
        let incarnation = crate::liveness::next_incarnation(store.incarnation()?);
        let mut batch = store.batch();
        batch.incarnation(incarnation);
        batch.commit(PersistMode::SyncAll)?;
        let node_id = NodeId(SigningKey::from_bytes(&secret).verifying_key().to_bytes());
        let hex = hex::encode(node_id.0);
        std::fs::write(data.join(NODE_KEY), &hex)
            .map_err(|error| Error::Data(error.to_string()))?;
        let number = match &config.space {
            Some(space) => {
                space
                    .by_key(&node_id.0)
                    .ok_or_else(|| {
                        Error::Data(format!("this node's key, {hex}, is not in its space"))
                    })?
                    .number
            }
            None => 0,
        };
        let blobs = Blobs::open(data.join(BLOBS), &store)?;
        let pool = load_pool(&blobs, &config)?;
        // The agent program runs only on executors, one run at a time on
        // each: keep as many machines idle as can run at once.
        let program =
            OuterMachines::with_idle_limit(&config.agent, PvmBackend::Default, config.executors)
                .map_err(|error| match error {
                    PoolError::ServiceTooBig => Error::ServiceTooBig,
                    PoolError::InvalidProgram => {
                        Error::Program("the agent is not a standard program".into())
                    }
                    PoolError::Backend => Error::Program("the agent's backend failed".into()),
                })?;
        let program_hash = ProgramHash(CodeHash::of(&config.agent).0);
        let records = store.agents()?;
        let placements = store.placements()?;
        let gone = store.gone()?;
        super::unit::Spool::clear(&data);
        let (network, arrivals) = connect(&config, number, secret)?.unzip();
        let runtime = Arc::new(smol::Executor::new());
        let (stop, stopped) = smol::channel::bounded::<()>(1);
        // One thread runs the node's tasks: its groups' drivers, leader and
        // apply loops, its ingress and its peers' messages. Calls keep their
        // lane's order by it (see `calls`).
        let stats = Arc::<crate::stats::Stats>::default();
        let thread = {
            let runtime = Arc::clone(&runtime);
            let stats = Arc::clone(&stats);
            std::thread::Builder::new()
                .name("vos-node".into())
                .spawn(move || {
                    smol::block_on(crate::stats::run(stats, runtime.run(stopped.recv())))
                        .unwrap_or(())
                })
                .expect("the node's thread starts")
        };
        // A deleted agent's number names no other.
        let next = records
            .iter()
            .map(|record| record.agent)
            .chain(gone.keys().copied())
            .filter(|agent| agent.creator() == number)
            .map(|agent| agent.serial() + 1)
            .max()
            .unwrap_or(1);
        let settings = Settings::of(&config);
        let calls = crate::calls::Calls::admitting(devices);
        let inner = Arc::new(Inner {
            storage: StorageThread::spawn_with(
                store.clone(),
                Arc::clone(&config.hooks),
                config.stall_bound(),
            ),
            store,
            machines: Machines {
                program: Arc::new(program),
                pool,
                programs: Arc::new(blobs.clone()),
            },
            blobs,
            executors: Executors::spawn(config.executors),
            unwritten: Arc::default(),
            program_hash,
            settings,
            hooks: config.hooks,
            clock: config.clock,
            looks: event_listener::Event::new(),
            node_id,
            node_key: SigningKey::from_bytes(&secret),
            #[cfg(feature = "proofs")]
            venue: config.venue,
            number,
            numbers: config
                .space
                .as_ref()
                .map(|space| space.numbers().into())
                .unwrap_or_default(),
            space: config.space,
            network,
            directory: Directory::without(gone),
            dropping: Mutex::new(HashMap::new()),
            runs: Mutex::new(HashMap::new()),
            leaders: Mutex::new(HashSet::new()),
            dry_runs: Mutex::new(HashMap::new()),
            wanted: Mutex::new(HashMap::new()),
            drops: crate::peer::Drops::default(),
            next_agent: smol::lock::Mutex::new(next),
            runtime,
            tasks: Mutex::new(Tasks::default()),
            recording: Default::default(),
            placing: Default::default(),
            units: Default::default(),
            data,
            calls,
            reads: crate::asking::Waits::default(),
            floor_waits: std::sync::atomic::AtomicUsize::new(0),
            anchor_rows: crate::asking::Waits::default(),
            anchor_alerts: Mutex::default(),
            #[cfg(feature = "proofs")]
            anchor_handed: Mutex::default(),
            turn: AtomicU64::new(0),
            counters: Counters::default(),
            stats,
            closing: AtomicBool::new(false),
            retiring: Mutex::new(HashSet::new()),
            halted: AtomicBool::new(false),
            liveness: crate::liveness::Liveness::new(incarnation),
            campaigns: crate::group::Campaigns::new(settings.campaigns),
            unrecorded: crate::prover::Unrecorded::default(),
            #[cfg(feature = "proofs")]
            backlog: Mutex::new(None),
        });
        let waking = Arc::downgrade(&inner);
        inner.campaigns.waking(Box::new(move |agent| {
            waking
                .upgrade()
                .is_some_and(|inner| inner.to_group(agent, crate::group::Local::Wake))
        }));
        super::recording::start(&inner);
        inner.resume(records, placements);
        inner.spawn(Arc::clone(&inner).finish_units());
        let liveness = arrivals.map(|arrivals| start_liveness(&inner, arrivals));
        inner.spawn(crate::stats::probe(Arc::clone(&inner.stats)));
        // One start for both: they are due at the same instants.
        let start = Instant::now();
        inner.spawn(super::directory::resend_records(Arc::clone(&inner), start));
        inner.spawn(crate::steps::watch(Arc::clone(&inner), start));
        let collector = Some(start_collector(&inner));
        #[cfg(feature = "proofs")]
        let prover = config
            .prover
            .and_then(|prover| crate::prover::start(&inner, prover, config.prover_options));
        let api = crate::api::Api::new(Arc::clone(&inner), operators, nonces);
        Ok(Self {
            api: Arc::new(api),
            inner,
            secret,
            fronts: Mutex::new(Vec::new()),
            hung_up: smol::channel::bounded(1),
            quic_api: Mutex::new(None),
            stop: Some(stop),
            runtime: Some(thread),
            liveness,
            collector,
            #[cfg(feature = "proofs")]
            prover,
        })
    }

    /// Stop every agent after its batch in flight, then the threads.
    /// Requests queued but not yet in a batch are not durable: their callers
    /// see `Stopped` and resend.
    pub fn shutdown(mut self) {
        self.stop_all();
    }

    fn stop_all(&mut self) {
        // Once is enough: the runtime is gone after it, and nothing it
        // never ran could be awaited.
        if self.runtime.is_none() {
            return;
        }
        {
            let _runs = lock(&self.inner.runs);
            self.inner.closing.store(true, Ordering::SeqCst);
        }
        if let Some((stop, thread)) = self.liveness.take() {
            let _ = stop.try_send(());
            let _ = thread.join();
        }
        // A proof under way ends first, between two of its segments
        // (`closing`): the worker writes its table and the blob store.
        // Marked stopping first, so a proof the operator ends by killing
        // the node meanwhile is not counted against it.
        #[cfg(feature = "proofs")]
        if let Some((stop, thread)) = self.prover.take() {
            if let Err(error) = crate::prover::set_stopping(&self.inner.store, true) {
                tracing::warn!("the prover's stop was not marked: {error}");
            }
            let _ = stop.send(());
            let _ = thread.join();
        }
        // A collection under way ends first: it waits on the writers.
        if let Some((stop, thread)) = self.collector.take() {
            let _ = stop.send(());
            let _ = thread.join();
        }
        // End the API's socket servers and their connections while the
        // runtime still runs them, so none outlives the node holding its
        // store.
        drop(lock(&self.quic_api).take());
        let fronts = std::mem::take(&mut *lock(&self.fronts));
        for (task, stop) in fronts {
            let _ = stop.try_send(());
            smol::block_on(task);
        }
        let tasks = std::mem::take(&mut lock(&self.inner.tasks).list);
        let runs: Vec<Arc<Run>> = lock(&self.inner.runs).drain().map(|(_, run)| run).collect();
        for run in &runs {
            run.close();
        }
        smol::block_on(async {
            for task in tasks {
                task.cancel().await;
            }
            for run in runs {
                run.join().await;
            }
        });
        if let Some(stop) = self.stop.take() {
            stop.close();
        }
        if let Some(runtime) = self.runtime.take() {
            let _ = runtime.join();
        }
        // The jobs left finish here, and what they hold goes with them: no
        // part of the node (its store and its lock among them) outlives it.
        self.inner.executors.close();
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        self.stop_all();
    }
}

impl Inner {
    /// Learn every agent the store records, and act on each: its group
    /// started where its placement names this node, its placement
    /// announced if this node created it and it never moved, and a
    /// retirement a crash cut short finished.
    fn resume(
        self: &Arc<Self>,
        records: Vec<CreationRecord>,
        mut placements: HashMap<AgentId, Option<Placement>>,
    ) {
        for record in records {
            let agent = record.agent;
            let placement = match placements.remove(&agent) {
                Some(Some(placement)) => placement,
                Some(None) => {
                    tracing::error!(
                        agent = agent.0,
                        "an unreadable placement; its agent is not run until a placement comes"
                    );
                    continue;
                }
                None => Placement::created(&record),
            };
            let created = record.creator == self.number && placement.term == 0;
            // A retirement a crash cut short is finished: no group starts
            // for an agent its placement no longer names.
            let unfinished =
                !placement.admits(self.number) && self.holds_replica(agent).unwrap_or(false);
            if unfinished {
                lock(&self.retiring).insert(agent);
            }
            self.learn(record, placement);
            if created {
                self.announce(agent);
            }
            if unfinished {
                let retiring = Arc::clone(self);
                self.spawn(async move { retiring.finish_retirement(agent).await });
            }
        }
    }
}

/// The node's secret, the seed of its key: made, and kept durably, at its
/// first start.
fn node_secret(store: &Fjall) -> Result<[u8; 32], Error> {
    if let Some(secret) = store.node_secret()? {
        return Ok(secret);
    }
    let secret = random();
    let mut batch = store.batch();
    batch.node_secret(&secret);
    batch.commit(PersistMode::SyncAll)?;
    Ok(secret)
}

/// A machine pool that holds every program an agent here pins.
fn load_pool(blobs: &Blobs, config: &Config) -> Result<Arc<MachinePool>, Error> {
    let pool = Arc::new(MachinePool::with_idle_limits(
        config.idle_machines,
        config.idle_machines_per_program,
    ));
    for hash in blobs.pinned()? {
        let blob = blobs
            .get(&hash)?
            .ok_or_else(|| Error::Program("a pinned program's blob is missing".into()))?;
        pool.install(&blob)
            .map_err(|error| Error::Program(format!("{error:?}")))?;
    }
    Ok(pool)
}

/// The network to the other nodes of the space, and what arrives on it.
type Connection = (Numbered, Arrivals);

/// The node's connection to the other nodes of its space, as node
/// `number`: none in a space of one.
fn connect(
    config: &Config,
    number: NodeNumber,
    secret: [u8; 32],
) -> Result<Option<Connection>, Error> {
    let Some(space) = &config.space else {
        return Ok(None);
    };
    let (network, driving, arrivals): (Arc<dyn Network>, _, _) = match &config.peers {
        Peers::Quic if space.nodes().len() > 1 => {
            let heartbeat = std::time::Duration::from_millis(config.heartbeat_ms);
            let listen = config
                .peer_bind
                .unwrap_or_else(|| space.node(number).expect("this node is in its space").peer);
            let (inbox, arrivals) = vnet::arrivals(&net::classes(heartbeat));
            let quic = vnet::quic::Config {
                idle: config.quic_idle,
                streams: config.peer_lanes.max(1).saturating_mul(4),
                ..vnet::quic::Config::new(secret, net::PEER_ALPN.to_vec(), Some(listen))
            };
            let (quic, driver) = vnet::quic::Quic::bind(quic, inbox)
                .map_err(|error| Error::Data(format!("{listen}: {error}")))?;
            quic.set_peers(space.peers());
            let driving = std::thread::Builder::new()
                .name("vnet".into())
                .spawn(move || smol::block_on(driver))
                .map_err(|error| Error::Data(format!("the network's thread: {error}")))?;
            (Arc::new(quic), Driving::new(Some(driving)), arrivals)
        }
        Peers::Hub(hub) => {
            let key = space.node(number).expect("this node is in its space").key;
            let (inbox, arrivals) = vnet::arrivals(&hub.classes());
            let endpoint = hub.join(key, inbox);
            endpoint.set_peers(space.keys());
            (Arc::new(endpoint), Driving::new(None), arrivals)
        }
        Peers::Quic => return Ok(None),
    };
    let nodes = space.nodes().iter().map(|node| (node.number, node.key));
    // Frames of a class a test loses go before they reach the network.
    #[cfg(feature = "faults")]
    let network = match &config.faults {
        Some(faults) => Arc::new(crate::faults::Lossy::new(
            network,
            Arc::clone(faults),
            nodes.clone(),
        )) as Arc<dyn Network>,
        None => network,
    };
    Ok(Some((Numbered::new(network, driving, nodes), arrivals)))
}

/// The pair heartbeat's thread, and what stops it; and the dispatch of
/// every other arrival, on the node's thread.
fn start_liveness(
    inner: &Arc<Inner>,
    arrivals: Arrivals,
) -> (smol::channel::Sender<()>, JoinHandle<()>) {
    let (stop, stopped) = smol::channel::bounded::<()>(1);
    let heard = arrivals.queue(net::LIVENESS).clone();
    let thread = {
        let inner = Arc::clone(inner);
        std::thread::Builder::new()
            .name("vos-liveness".into())
            .spawn(move || crate::liveness::supervise(inner, heard, stopped))
            .expect("the liveness thread starts")
    };
    inner.spawn(crate::dispatch::dispatch(Arc::clone(inner), arrivals));
    (stop, thread)
}

/// The blob collector's thread, and what stops it.
fn start_collector(inner: &Arc<Inner>) -> (mpsc::Sender<()>, JoinHandle<()>) {
    let (stop, stopped) = mpsc::channel::<()>();
    let inner = Arc::clone(inner);
    let thread = std::thread::Builder::new()
        .name("vos-blob-collect".into())
        .spawn(move || collect_blobs(&inner, &stopped))
        .expect("the blob collector's thread starts");
    (stop, thread)
}

/// Collect the blob store every `blob_collect_every` until stopped, on a
/// thread of its own: a collection with a blob to consider reads every
/// live log row, which the node's one runtime thread must not wait on.
fn collect_blobs(inner: &Inner, stopped: &mpsc::Receiver<()>) {
    while let Err(mpsc::RecvTimeoutError::Timeout) =
        stopped.recv_timeout(inner.settings.blob_collect_every)
    {
        let stopping = || inner.closing.load(Ordering::SeqCst);
        match smol::block_on(inner.blobs.collect(
            &inner.storage,
            inner.settings.blob_horizons,
            &stopping,
        )) {
            Ok(collected) => {
                if collected.removed + collected.moved + collected.segments_deleted > 0 {
                    tracing::info!(
                        removed = collected.removed,
                        moved = collected.moved,
                        segments_deleted = collected.segments_deleted,
                        "blobs collected"
                    );
                }
            }
            Err(error) => tracing::warn!("a blob collection failed: {error}"),
        }
    }
}

/// Write a secret, the operator's key, in hex, readable by its
/// owner only.
pub(crate) fn write_private(path: &Path, secret: &[u8; 32]) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let hex = hex::encode(secret);
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(hex.as_bytes())?;
    file.sync_all()
}

/// Make `dir` if it is missing, readable by its owner only: it holds the
/// node's secret, in files its store makes without a mode of their own.
/// An empty directory, or a node's, that others can reach is made its
/// owner's alone; any other directory others can reach is refused, not
/// changed (it may be `/tmp`, or a home).
fn private_dir(dir: &Path) -> Result<(), String> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    let failed = |error: std::io::Error| format!("{}: {error}", dir.display());
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .map_err(failed)?;
    let mode = std::fs::metadata(dir).map_err(failed)?.permissions().mode();
    if mode & 0o077 == 0 {
        return Ok(());
    }
    let empty = std::fs::read_dir(dir).map_err(failed)?.next().is_none();
    if !empty && !dir.join(STORE).exists() {
        return Err(format!(
            "{}: others can reach this directory, and the node's secret would be in it; \
             run `chmod 700 {}`, or give a new directory",
            dir.display(),
            dir.display()
        ));
    }
    tracing::warn!(dir = %dir.display(), mode = format!("{mode:o}"), "taking others' access to the data directory away");
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(mode & 0o700)).map_err(failed)
}

/// Milliseconds since the Unix epoch, by the system clock.
pub fn wall_clock() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_millis() as u64)
}
