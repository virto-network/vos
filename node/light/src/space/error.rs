//! Why a flow of the personal space stopped: each case the state it names,
//! so a UI branches on it and words it itself. [`Error`]'s `Display` is
//! the plain sentence a log or a test reads.

use vos_credentials::wire::CredentialError;
use vos_homes::wire::HomesError;
use vos_personal::wire::PersonalError;

use super::Membership;

/// Why a flow stopped.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    // ----- what the device holds -----
    /// The device holds no personal space.
    NoSpace,
    /// It holds one already.
    AlreadyHeld,
    /// It holds a personal space's keys already: restore or pair it.
    HoldsKeys,
    /// A claim at the home whose handle this is is under way: claim there
    /// again to finish it.
    ClaimElsewhere { home: [u8; 32] },
    /// The personal space is at that home already.
    AtThatHome,
    /// No restore is pending.
    NoRestore,
    /// No pairing was offered.
    NoPairing,
    /// The personal space's store, or a row of it, is one this build does
    /// not read: kept as it is; sign-in and payments run.
    NeedsRepair(String),

    // ----- the user -----
    /// The user declined a prompt: what every flow answers then, whatever it
    /// was under way at, the admin key's prompt among them.
    Declined,
    /// The user cancelled the pairing.
    Cancelled,
    /// The flow was told to stop ([`Personal::stop`](super::Personal::stop)):
    /// what it held is held still, and called again it goes on from there.
    Stopped,
    /// Called from inside a flow, on the thread of a prompt or a request of
    /// its own: it would wait for itself. Told by the thread alone: a call
    /// from another waits for the flow to end.
    InsideFlow,
    /// The new kit was not written down (its phrase not checked back, its
    /// card not confirmed): nothing changed, and what was shown is void.
    KitNotWritten,
    /// Those are not the kit's 24 words.
    NotAKit,
    /// The kit opens no archive the agent holds.
    WrongKit,
    /// That kit is none of the set's.
    NotTheKit,
    /// The set has no kit.
    NoKit,
    /// Not a pairing code.
    NotAPairingCode,
    /// Not a device's admin-key code.
    NotAnOffer,
    /// An admin-key code not signed by the device it names, or signed
    /// over an admin key the set no longer shows.
    StaleOffer,
    /// A device signs no replacement of its own key.
    OwnKey,
    /// The device named is not in the set as this device read it.
    NotInSet,
    /// The secret source, a security key or the keystore failed: no decline,
    /// and nothing of the network's.
    Source(String),

    // ----- the home -----
    /// The home admits no open claim.
    NoOpenClaim,
    /// The home asks more work of an open claim than this device does
    /// ([`Settings::max_work`](super::Settings::max_work)): none was done.
    TooMuchWork { difficulty: u8 },
    /// The home takes no more open claims in the period it counts them by: one
    /// is for later. No kit was shown.
    NoClaimLeft,
    /// The home's registrar refused the open claim.
    OpenClaimRefused(String),
    /// The home has no agent to give.
    NoAgentToGive,
    /// The home holds no agent for this kit, or its agent does not admit it:
    /// another device's restore replaced it. That is the word of the home's
    /// node, which nothing signs, and a restore this device kept is let go on
    /// it, one it read in the agent's log too
    /// ([`Personal::restore`](super::Personal::restore)). The space is not lost
    /// by it: if that restore matures all the same, its new kit restores the
    /// space, after another delay. So the user keeps the words or the key of
    /// both kits, the one entered and the new one, until one of them has
    /// restored the space. That a restore was kept is read before the call:
    /// [`Phase::Restoring`](super::Phase::Restoring).
    NoAgentForKit,
    /// That home holds an agent under this device's secret source already, of
    /// a space or a claim this device holds no more: it gives no second one
    /// ([`Personal::start_over`](super::Personal::start_over)).
    HoldsAgentThere,
    /// The home's node knows no such agent.
    UnknownAgent,
    /// The home's tree holds no leaf of this device yet.
    NoLeaf,
    /// `Homes` refused the claim.
    HomeRefused(HomesError),
    /// This app and the space are of different versions, so the space takes
    /// none of the app's proofs: the app is to be updated, or the space is, by
    /// whoever runs it.
    Update,
    /// A space's ingress refused a proven call.
    Rejected(String),

    // ----- the personal agent and the device set -----
    /// The agent refused.
    AgentRefused(PersonalError),
    /// The agent has not taken the claim yet.
    NotTakenYet,
    /// The commit adding this device is not confirmed yet.
    NotJoinedYet,
    /// The commit adding the device awaits the other devices' votes.
    AwaitsVotes,
    /// Another device's commit is undecided: pair once the others synced.
    Undecided,
    /// The commit adding the device was void: pair again.
    CommitVoid,
    /// Another device committed during the pairing: pair again.
    CommittedMeanwhile,
    /// The pairing's slot expired.
    SlotExpired,
    /// The other device declined the pairing, as it said over the
    /// pairing's channel.
    PairingDeclined,
    /// The device is in that personal space already.
    InSetAlready,
    /// The agent's set holds no device of this sync key.
    NotInAgentSet,
    /// Device `by`'s regroup starts a new group of it alone: this device
    /// pairs again from it.
    Regrouped { by: u32 },
    /// This device is a delayed admin (its admin key is not
    /// hardware-backed) and not its set's only device, or the set holds no
    /// kit ([`Status::adds`](super::Status::adds) says which): its add
    /// would wait, so it opens no pairing.
    DelayedAdmin,

    // ----- other spaces -----
    /// This device is not enrolled in that space here yet.
    NotEnrolled,
    /// Nothing is owed there.
    NothingOwed,
    /// This device owes these confirmations, which its secret source makes:
    /// it starts over ([`Personal::start_over`](super::Personal::start_over))
    /// once each is made or given up.
    Owes(Vec<Membership>),
    /// The registrar's replacements are spent for the year.
    Spent,
    /// The registrar refused, with its error if it named one.
    RegistrarRefused(Option<CredentialError>),

    // ----- the machinery -----
    /// No answer came.
    Unreachable(String),
    /// An answer came that this build does not read: no network's failure,
    /// and nothing the answer says is known.
    Unreadable(String),
    /// The proof was not made.
    Prove(String),
    /// The light node's store failed.
    Store(String),
    /// Anything else.
    Failed(String),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::NoSpace => f.write_str("this device holds no personal space"),
            Error::AlreadyHeld => f.write_str("this device holds a personal space already"),
            Error::HoldsKeys => {
                f.write_str("this device holds a personal space's keys already: restore or pair it")
            }
            Error::ClaimElsewhere { .. } => {
                f.write_str("a claim at another home is under way: claim there again to finish it")
            }
            Error::AtThatHome => f.write_str("the personal space is at that home already"),
            Error::NoRestore => f.write_str("no restore is pending"),
            Error::NoPairing => f.write_str("no pairing was offered"),
            Error::NeedsRepair(why) => write!(
                f,
                "the personal space needs repair: {why}. Nothing was changed; sign-in and \
                 payments are not affected"
            ),
            Error::Declined => f.write_str("the user declined"),
            Error::Cancelled => f.write_str("the pairing was cancelled"),
            Error::Stopped => f.write_str("stopped as asked: called again, it goes on"),
            Error::InsideFlow => {
                f.write_str("called from inside a flow of the personal space, which holds it")
            }
            Error::KitNotWritten => f.write_str(
                "the new kit was not written down: nothing changed, and what was shown is void",
            ),
            Error::NotAKit => f.write_str("those are not the kit's 24 words"),
            Error::WrongKit => f.write_str("the kit opens no archive the agent holds"),
            Error::NotTheKit => f.write_str("that is not the kit of this space"),
            Error::NoKit => f.write_str("this space has no kit"),
            Error::NotAPairingCode => f.write_str("not a pairing code"),
            Error::NotAnOffer => f.write_str("that is no device's admin-key code"),
            Error::StaleOffer => {
                f.write_str("that admin-key code is not signed by the device it names, or is stale")
            }
            Error::OwnKey => f.write_str(
                "the personal agent refused: Targeted (a device signs no replacement of its own \
                 key)",
            ),
            Error::NotInSet => f.write_str(
                "that device is not in the set as this device has read it: sync and try again",
            ),
            Error::Source(why) => f.write_str(why),
            Error::NoOpenClaim => f.write_str("the home admits no open claim"),
            Error::TooMuchWork { difficulty } => write!(
                f,
                "the home asks for {difficulty} bits of work, more than this device does for one"
            ),
            Error::NoClaimLeft => {
                f.write_str("the home takes no more claims for the moment: claim later")
            }
            Error::OpenClaimRefused(why) => write!(f, "the open claim: {why}"),
            Error::NoAgentToGive => f.write_str("the home has no agent to give"),
            Error::NoAgentForKit => f.write_str("the home holds no agent for this kit"),
            Error::HoldsAgentThere => {
                f.write_str("that home holds an agent of this device already")
            }
            Error::UnknownAgent => f.write_str("the home's node knows no such agent"),
            Error::NoLeaf => f.write_str("the home's tree holds no leaf of this device"),
            Error::HomeRefused(error) => write!(f, "`Homes` refused the claim: {error:?}"),
            Error::Update => f.write_str("this app and the space are of different versions"),
            Error::Rejected(why) => write!(f, "the space's ingress: {why}"),
            Error::AgentRefused(error) => write!(f, "the personal agent refused: {error:?}"),
            Error::NotTakenYet => f.write_str("the agent has not taken the claim yet"),
            Error::NotJoinedYet => f.write_str(
                "the commit adding this device is not confirmed yet: it joins once the other \
                 devices confirm it, unless the device it paired from shows it void",
            ),
            Error::AwaitsVotes => f.write_str(
                "the commit adding the device awaits the other devices' votes: it is the set's \
                 once they confirm it",
            ),
            Error::Undecided => f.write_str(
                "another device's commit is undecided: pair once the other devices have synced",
            ),
            Error::CommitVoid => f.write_str("the commit adding the device was void: pair again"),
            Error::CommittedMeanwhile => {
                f.write_str("another device committed during the pairing: pair again")
            }
            Error::SlotExpired => f.write_str("the pairing's slot expired"),
            Error::PairingDeclined => f.write_str("the other device declined the pairing"),
            Error::InSetAlready => f.write_str("this device is in that personal space already"),
            Error::NotInAgentSet => f.write_str("the agent's set holds no device of this sync key"),
            Error::Regrouped { by } => write!(
                f,
                "device {by}'s regroup starts a new group of it alone: this device pairs again \
                 from it"
            ),
            Error::DelayedAdmin => f.write_str(
                "this device's admin key is not hardware-backed, so it pairs a device only \
                 while it is the only one of its personal space and there is a recovery kit: \
                 pair from a device whose key is, or remove the other device first",
            ),
            Error::NotEnrolled => f.write_str("this device is not enrolled in that space here yet"),
            Error::Owes(owed) => write!(
                f,
                "this device owes {} confirmation(s) in other spaces: make or give up each first",
                owed.len()
            ),
            Error::NothingOwed => f.write_str("nothing is owed there"),
            Error::Spent => f.write_str("replacements spent; next year, or ask the registrar"),
            Error::RegistrarRefused(error) => write!(f, "the registrar refused: {error:?}"),
            Error::Unreachable(why)
            | Error::Unreadable(why)
            | Error::Prove(why)
            | Error::Failed(why) => f.write_str(why),
            Error::Store(why) => write!(f, "the personal space's store: {why}"),
        }
    }
}

impl std::error::Error for Error {}

/// The light node's failure as a flow names it.
pub(crate) fn failed(error: impl std::fmt::Display) -> Error {
    Error::Failed(error.to_string())
}

pub(crate) fn unreached(error: impl std::fmt::Display) -> Error {
    Error::Unreachable(error.to_string())
}

/// A link's answer as a flow names it: the link's failure, then the
/// agent's refusal.
pub(crate) fn answered<T>(answer: crate::sealed_sync::AgentAnswer<T, Error>) -> Result<T, Error> {
    answer?.map_err(Error::AgentRefused)
}

/// The control log from `from` to its head over `link`, read as a pass
/// reads it ([`crate::job::log`]: each page through the onion, past the
/// one before): the agent's refusal, or the link's failure.
pub(crate) fn logged(
    link: &mut impl crate::job::Control<Error = Error>,
    from: u64,
) -> Result<Vec<(u64, vos_personal::wire::Entry)>, Error> {
    crate::job::log(link, from).map_err(synced)
}

/// Whether the log's `entries` hold the evidence of the call at `index`.
pub(crate) fn evidenced(entries: &[(u64, vos_personal::wire::Entry)], index: u64) -> bool {
    use vos_personal::wire::Body;
    let mut bodies = entries.iter().map(|(_, entry)| &entry.body);
    bodies.any(|body| matches!(body, Body::Evidence { index: of, .. } if *of == index))
}

/// What stopped a pass's read or post as a flow names it: the agent's
/// refusal, or the link's failure.
pub(crate) fn synced(error: crate::sealed_sync::SyncError<Error>) -> Error {
    match error {
        crate::sealed_sync::SyncError::Refused(error) => Error::AgentRefused(error),
        crate::sealed_sync::SyncError::Link(error) => error,
        error => unreached(error),
    }
}

/// What stopped a pass: the link's failure or the agent's refusal as it is,
/// the store's, or what failed on this device.
pub(crate) fn passed(error: crate::sealed_sync::SyncError<Error>) -> Error {
    use crate::sealed_sync::SyncError;
    match error {
        SyncError::Link(error) => error,
        SyncError::Refused(error) => Error::AgentRefused(error),
        SyncError::Light(crate::Error::Store(error)) => store_failed(error),
        error => failed(error),
    }
}

pub(crate) fn store_failed(error: impl std::fmt::Display) -> Error {
    Error::Store(error.to_string())
}
