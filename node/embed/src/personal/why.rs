//! Why the person's space did not do what it was asked, by what the app does
//! next.

use std::fmt;

use vos_light::space::Error as Light;

use super::KeyError;
use crate::Error;

/// Why the person's space did not do what it was asked ([`Error::Personal`]),
/// each by what the app does next. A text says what went wrong, for a log.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Why {
    /// The person declined at a prompt of the keystore's: nothing to do.
    Declined,
    /// [`Keys`](super::Keys) failed, as it said: which error it is says what
    /// the person does.
    Keys(KeyError),
    /// The home did not answer, or Tor did not start
    /// ([`Status::network`](super::Status::network) says why): try again later.
    Unreached(String),
    /// The claim was cut short after the words were written, and stands: claim
    /// again at the same home to end it. The words are good.
    Unfinished(String),
    /// The home refuses a claim whose words were written, and it stands: the
    /// words are good. Claim again at the same home later, or
    /// [`forget`](super::Personal::forget) it.
    ClaimRefused(String),
    /// The claim failed after its words were written, as when the home refuses
    /// it, and they are void: tell the person. Claim again for others.
    KitVoid(String),
    /// The home refused: a claim before any words were shown, as when it takes
    /// no more that day, or a reading of the space held. Try later, ask who
    /// runs it, or claim at another.
    HomeRefused(String),
    /// The text is no home's code, or is mistyped: ask for it again.
    NotAHome(String),
    /// The device holds a space or a claim at another home, or one it cannot
    /// follow any more; or the home holds a space this device gave up:
    /// [`forget`](super::Personal::forget) first, which then makes the device a
    /// new one at every home.
    Holds,
    /// The device holds no space: claim one.
    NoSpace,
    /// What forgetting loses is not what the person was shown: ask
    /// [`forget`](super::Personal::forget) again. Nothing was forgotten.
    Changed,
    /// A forgetting was confirmed, and this stopped for it: wait for what that
    /// comes to, then read the status. Words written are void only if it ended
    /// well.
    Stopped,
    /// The app and the home are of different versions, so the home takes none
    /// of the app's proofs: update the app, and if there is no update the home
    /// waits for its own, from who runs it. A claim stands until then, its
    /// words good: claim again after.
    Versions,
    /// A later build of the app is needed: the file of programs, the home's
    /// code or what the directory holds is of another version than this crate
    /// reads.
    Update,
    /// The bytes given are no file of programs, or are damaged.
    Parts(String),
    /// What the device holds of the space does not read: nothing was changed.
    /// [`Device::personal`](crate::Device::personal) has the way off.
    Repair(String),
    /// Anything else, as a disk that fails.
    Failed(String),
}

impl From<Why> for Error {
    fn from(why: Why) -> Self {
        Error::Personal(why)
    }
}

impl fmt::Display for Why {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Why::Declined => f.write_str("the person declined"),
            Why::Keys(why) => write!(f, "the keystore failed: {why}"),
            Why::Unreached(why) => write!(f, "the home was not reached: {why}"),
            Why::Unfinished(why) => write!(
                f,
                "the claim was cut short, and its words are good: claim again to end it: {why}"
            ),
            Why::ClaimRefused(why) => write!(
                f,
                "the home refuses the claim, which stands, its words good: {why}"
            ),
            Why::KitVoid(why) => write!(
                f,
                "the claim failed, and the words written down are void: {why}"
            ),
            Why::HomeRefused(why) => write!(f, "the home refused: {why}"),
            Why::NotAHome(why) => write!(f, "that names no home: {why}"),
            Why::Holds => f.write_str(
                "the device holds a space or a claim, or the home holds one of this device: forget \
                 it first",
            ),
            Why::NoSpace => f.write_str("the device holds no space: claim one"),
            Why::Changed => {
                f.write_str("what forgetting loses changed since it was asked: ask again")
            }
            Why::Stopped => f.write_str("it stopped for the space to be forgotten"),
            Why::Versions => f.write_str("the app and the home are of different versions"),
            Why::Update => f.write_str("the app is to be updated"),
            Why::Parts(why) => write!(f, "the file of programs does not read: {why}"),
            Why::Repair(why) => write!(f, "the space does not read: {why}"),
            Why::Failed(why) => f.write_str(why),
        }
    }
}

/// What the light node's `error` is to the app. Its text goes to the log: what
/// the app is told may be less.
pub(super) fn why(error: Light) -> Why {
    let expected = matches!(
        error,
        Light::Declined | Light::KitNotWritten | Light::Stopped | Light::NoSpace
    );
    if !expected {
        tracing::warn!(%error, "the personal space");
    }
    let text = error.to_string();
    match error {
        Light::NoSpace | Light::NoKit => Why::NoSpace,
        Light::AlreadyHeld
        | Light::HoldsKeys
        | Light::ClaimElsewhere { .. }
        | Light::HoldsAgentThere => Why::Holds,
        Light::NeedsRepair(_) => Why::Repair(text),
        Light::Declined | Light::KitNotWritten => Why::Declined,
        Light::Stopped => Why::Stopped,
        Light::Source(_) => Why::Keys(KeyError::Failed(text)),
        Light::NoOpenClaim
        | Light::NoClaimLeft
        | Light::TooMuchWork { .. }
        | Light::OpenClaimRefused(_)
        | Light::NoAgentToGive
        | Light::HomeRefused(_)
        | Light::Rejected(_)
        | Light::AgentRefused(_)
        | Light::UnknownAgent => Why::HomeRefused(text),
        Light::Update => Why::Versions,
        Light::NoLeaf | Light::NotTakenYet | Light::Unreachable(_) | Light::Unreadable(_) => {
            Why::Unreached(text)
        }
        Light::Prove(_) | Light::Store(_) | Light::Failed(_) | Light::InsideFlow => {
            Why::Failed(text)
        }
        // Of a pairing, a restore, another device and another space: of
        // nothing asked here.
        Light::AtThatHome
        | Light::NoRestore
        | Light::NoPairing
        | Light::Cancelled
        | Light::NotAKit
        | Light::WrongKit
        | Light::NotTheKit
        | Light::NotAPairingCode
        | Light::NotAnOffer
        | Light::StaleOffer
        | Light::OwnKey
        | Light::NotInSet
        | Light::NoAgentForKit
        | Light::NotJoinedYet
        | Light::AwaitsVotes
        | Light::Undecided
        | Light::CommitVoid
        | Light::CommittedMeanwhile
        | Light::SlotExpired
        | Light::PairingDeclined
        | Light::InSetAlready
        | Light::NotInAgentSet
        | Light::Regrouped { .. }
        | Light::DelayedAdmin
        | Light::NotEnrolled
        | Light::NothingOwed
        | Light::Owes(_)
        | Light::Spent
        | Light::RegistrarRefused(_) => Why::Failed(text),
    }
}
