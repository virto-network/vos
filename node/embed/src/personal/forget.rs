//! The space given up, once the person saw what that loses.

use std::fmt;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use vos_light::space::{Error as Light, ForgetCase};

use super::KeyError;
use super::space::Space;
use super::why::why;
use crate::{Error, Pending};

/// What forgetting a space loses, for the person to read before it is
/// ([`Personal::forget`](super::Personal::forget)). Dropped, it forgets
/// nothing.
#[must_use = "nothing is forgotten before it is confirmed"]
pub struct Forgetting {
    space: Arc<Space>,
    loss: Loss,
    of: Of,
}

/// What a device holds, by its sync key: one that forgot has another.
pub(super) type Of = [u8; 32];

/// What is lost. The home is told nothing and keeps what it has.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Loss {
    /// Nothing: the device holds no space, or was taken out of it. Words on
    /// the screen become void.
    Nothing,
    /// This is the only device of the space, which only the recovery words
    /// bring back. Ask the person whether they have them:
    /// [`check_words`](super::Personal::check_words) tells.
    OnlyDevice {
        /// The home's promise to keep the space ended then, so the words bring
        /// it back only while the home still does.
        lapsed: Option<SystemTime>,
    },
    /// A claim the home has not confirmed. Its words are void, unless the home
    /// took it and the answer was lost: then they bring the space back.
    Unconfirmed,
    /// This device's place in a space whose other devices keep it, and list
    /// this one until one of them removes it.
    Place,
    /// A pairing or a restore under way, which this crate does not begin.
    UnderWay,
}

impl Loss {
    pub(super) fn of(case: Option<ForgetCase>) -> Self {
        let Some(case) = case else {
            return Loss::Nothing;
        };
        match case {
            ForgetCase::OnlyDevice { .. } => Loss::OnlyDevice { lapsed: None },
            ForgetCase::LeaseLapsed { since, .. } => Loss::OnlyDevice {
                lapsed: Some(SystemTime::UNIX_EPOCH + Duration::from_millis(since)),
            },
            ForgetCase::ClaimUnconfirmed => Loss::Unconfirmed,
            ForgetCase::Leave { .. } | ForgetCase::HomeSilent { .. } => Loss::Place,
            ForgetCase::Removed { .. } | ForgetCase::RestoreEnded => Loss::Nothing,
            ForgetCase::NeverAdded { .. } | ForgetCase::RestoreOpen { .. } => Loss::UnderWay,
        }
    }
}

pub(super) fn forgetting(space: &Arc<Space>) -> Result<Forgetting, Error> {
    let (of, case) = space.with(|running| (running.sync_key(), running.forget_case()))?;
    let case = match case {
        Ok(case) => Some(case),
        Err(Light::NoSpace) => None,
        Err(error) => return Err(why(error).into()),
    };
    Ok(Forgetting {
        space: Arc::clone(space),
        loss: Loss::of(case),
        of,
    })
}

/// A space forgotten ([`Forgetting::confirm`]).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Forgotten {
    /// Why the keystore may still hold keys of the space, if it may. One it
    /// failed to destroy it is asked for again after the next claim or
    /// forgetting, and as the space opens; one whose name was lost, with the
    /// file `keys` of `personal/`, stays. They are good in the space the home
    /// keeps.
    pub keys_left: Option<KeyError>,
}

impl Forgetting {
    /// What is lost.
    pub fn loss(&self) -> &Loss {
        &self.loss
    }

    /// The person agreed: stop what the space is doing, which then gives
    /// [`Why::Stopped`](super::Why::Stopped), and forget it for good, with no
    /// request made. The device is then a new one at every home, and its keys
    /// are [destroyed](super::Keys::destroy).
    ///
    /// If it is another space by now, or another [`loss`](Self::loss), as when
    /// a claim ended meanwhile, nothing is forgotten, though what was under way
    /// stopped, and this gives [`Why::Changed`](super::Why::Changed).
    ///
    /// The home keeps the space. On this device Tor's own state stays, in
    /// `personal/tor`.
    pub fn confirm(self) -> Pending<Forgotten> {
        self.space.forget(self.loss, self.of)
    }
}

impl fmt::Debug for Forgetting {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Forgetting")
            .field("loss", &self.loss)
            .finish_non_exhaustive()
    }
}
