//! How long, how many and how much: what the agent, its nodes and its
//! clients count on beside the formats.
//!
//! Every replica applies results by some of them (the sessions' limits and
//! times, [`REPLY_WINDOW`], [`MAX_CUTS`]), and a client expects others of
//! any node: a change is a release's, made on every node at once. Two are
//! where a node's own configuration starts: [`REFINE_GAS`], and
//! [`DEVICE_FORMATS`], which it may narrow. The gas of the agent's own work
//! is [`crate::reserves`]'.

/// Replies kept per (session, agent), so a pipelining client can recover
/// any lost reply.
pub const REPLY_WINDOW: u64 = 64;
/// A session expires after this much work-result time without a
/// request, in milliseconds.
pub const SESSION_EXPIRY_MS: u64 = 60 * 60 * 1000;
/// A new session's creation time must be this close to the work
/// result's time, in milliseconds.
pub const SESSION_SKEW_MS: u64 = 60 * 1000;
/// The expiry index files sessions by their time divided by this, in
/// milliseconds: a session is collected at most this long after it
/// expires.
pub const SESSION_BUCKET_MS: u64 = 5 * 60 * 1000;
/// The most rows of the due index one sweep lists, sessions' and
/// workflows'.
pub const SWEEP_LIMIT: usize = 32;
/// The most credentialed calls one batch runs: as many bindings as a sweep
/// forgets, so the sweeps, one a batch while rows are due, drain them as
/// fast as batches record them, and an agent holds at most this many per
/// batch of the last `CREDENTIAL_HORIZON_MS` and `BINDING_KEPT_MS`. A batch
/// listing more is cut short before the first past it, which the leader
/// sends again.
pub const BATCH_CREDENTIALED: usize = vos_agent_abi::defaults::SWEEP_BINDINGS;
/// The most sessions an agent holds: more are refused until some are
/// collected.
pub const MAX_SESSIONS: u64 = 1 << 16;
/// The most sessions one key holds at an agent.
pub const MAX_KEY_SESSIONS: u64 = 64;
/// The most window cuts one work result records: a result whose time
/// crosses more boundaries cuts the newest this many windows, and the
/// older ones are never cut. A consensus constant, on every host.
pub const MAX_CUTS: u64 = 32;
/// How many windows behind the latest recorded cut the agent keeps its cut
/// and close rows: a cut recording window `w` deletes those of every window
/// before `w − CUT_KEEP`. It covers a read's whole life, to its deadline. A
/// consensus constant, on every host.
pub const CUT_KEEP: u64 = vos_agent_abi::defaults::READ_WINDOWS;
/// The most paths one of the representative's closes sends, a message
/// each, within every target's messages a step
/// ([`vos_agent_abi::abi::cap::Limits::messages`]): a window whose agents asked for
/// more goes in several.
pub const CLOSE_PATHS: usize = 8;

// A close's paths, a message each, fit a step on every target.
const _: () = assert!(CLOSE_PATHS <= vos_agent_abi::abi::cap::JAM.messages);

// An expired session's batch time is past its t0 plus the skew: it was
// created within the skew of t0, so a collected session can never be
// created again.
const _: () = assert!(SESSION_EXPIRY_MS >= 2 * SESSION_SKEW_MS);
/// A refine's gas budget: a hundred handlers at their default limit.
pub const REFINE_GAS: u64 = 1_000_000_000;

/// The most outbox entries one acknowledgement clears, bounding an ack
/// step's accumulate work, far inside its gas; the node acks again for
/// the rest.
pub const ACK_LIMIT: u64 = 1024;

/// The period of a device's timer for reading the credential tree's feed,
/// in milliseconds (`vos_light::TreeKeeper`): each read is drawn between
/// half and one and a half periods after the last, so an honest keeper's
/// reads are at most 45 s apart.
pub const FEED_PERIOD_MS: u64 = 30_000;

/// How long a credential chip's root stays accepted after a write
/// superseded it, in milliseconds ([`crate::credentials::Ring::accepts`],
/// at ingress by the node's clock, at apply at
/// [`crate::credentials::judged_at`]): two of the feed timer's longest
/// gaps (`light-node.md` §6.7), one for a keeper that has not yet read the
/// change, one for the proof it made just before, proved and carried to
/// the node, with the read's own trip, a replica's lag and clock skew. So a
/// revocation binds every replica within it and [`CREDENTIAL_HORIZON_MS`],
/// and a gateway that ends a device's feed answers early at a root the ring
/// holds marks the device's proofs for no longer; unless the ring's 64 later
/// roots push the root out first.
/// Not the venues' `MaxRootAge`.
pub const ROOT_GRACE_MS: u64 = 2 * (FEED_PERIOD_MS + FEED_PERIOD_MS / 2);

/// How far ahead of the node's clock a credentialed call's `expires_ms` may
/// be, in milliseconds: a proof is good at ingress for this long at most.
pub const CREDENTIAL_HORIZON_MS: u64 = 120_000;

/// The device formats a release admits, newest first, each with the
/// batch time its release retires it at, if any (`light-node.md` §4.4): at
/// most the current and the previous. Apply refuses a proof of any other,
/// or of one past its date, on every replica, so no node's configuration
/// admits it for the space.
pub const DEVICE_FORMATS: &[(u32, Option<u64>)] = &[(47, None)];
const _: () = assert!(matches!(DEVICE_FORMATS.len(), 1 | 2));

/// How long past its `expires_ms` a credentialed call's binding digest stays
/// recorded, in milliseconds of batch time: past it, the sweep forgets it,
/// and the call is long refused as expired.
pub const BINDING_KEPT_MS: u64 = 60_000;

/// The most workflows an agent holds that have not ended: a start past
/// it fails. An ended one, kept for its result until collected, is not
/// among them.
pub const MAX_WORKFLOWS: u64 = 1 << 16;
/// How long an ended workflow's result is kept for its owner to read,
/// in milliseconds of batch time: as long as an idle session lives.
pub const WORKFLOW_KEPT_MS: u64 = SESSION_EXPIRY_MS;
// A node's default batch restores any workflow's snapshot.
const _: () = assert!(crate::reserves::min_refine_gas(256) <= REFINE_GAS);
