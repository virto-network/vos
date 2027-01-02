//! The person's space: one set of devices, kept together by an agent at a
//! home, a server that serves it and reads nothing of it. This device claims a
//! space at a home, and from then on reads the home by itself, over Tor.
//!
//! [`Device::personal`] opens it in the device's directory, and
//! [`Personal::claim`] makes this device the first of a space. What is asked
//! of the space runs one at a time, in the order it was asked; its
//! [`Status`] is read from memory at any time.

mod forget;
mod keys;
mod names;
mod parts;
mod space;
mod status;
mod why;

use std::fmt;
use std::str::FromStr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use smol::channel::{Receiver, Sender};
use vos_light::space::{Around, HomeCodeError, KnownHome};

pub use forget::{Forgetting, Forgotten, Loss};
pub use keys::{Act, AdminKey, KeyError, Keys, Prompt};
#[cfg(feature = "parts")]
pub use parts::parts;
pub use status::{
    Admin, Change, ChangeKind, DeviceId, Member, Network, NetworkError, Phase, Stage, Standing,
    Status,
};
pub use why::Why;
pub use zeroize::Zeroizing;

use space::Space;
pub(crate) use space::{Slot, on_its_thread};

use crate::{Device, Error, Pending};

impl Device {
    /// Open the person's space on this device, in `personal/` of its
    /// directory, made at first use. `parts` is the file of programs the app
    /// ships for it, and `keys` the keystore's side ([`Keys`]). It needs no
    /// network, and uses none while the device holds no space.
    ///
    /// Keep what it gives: the space is open until the device closes, and a
    /// second opening gives [`Error::InUse`]. If its handle is dropped, the
    /// space closes again once it is open, and an opening gives
    /// [`Error::InUse`] until then: try again.
    ///
    /// [`Why::Repair`] says that what `personal/` holds does not read, and no
    /// retry helps. The way off is to delete everything in `personal/` but the
    /// file `keys`, and open again: the space is gone from this device, which
    /// only its recovery words or its other devices still reach, and its keys
    /// are destroyed. Without that file the keystore keeps them for good.
    pub fn personal(&self, parts: &[u8], keys: impl Keys) -> Pending<Personal> {
        space::opening(&self.handle, parts, Box::new(keys), None)
    }

    /// [`Device::personal`] with the network and the clocks of `around`.
    #[doc(hidden)]
    pub fn personal_around(
        &self,
        parts: &[u8],
        keys: impl Keys,
        around: Arc<dyn Around>,
    ) -> Pending<Personal> {
        space::opening(&self.handle, parts, Box::new(keys), Some(around))
    }
}

/// The person's space, open on this device. A cheap handle; a clone is the
/// same space. Dropping it closes nothing: the space ends with its
/// [`Device`], and everything asked of it then gives [`Error::Closed`].
#[derive(Clone)]
pub struct Personal(Arc<Space>);

impl Personal {
    /// How the space is, from memory and at once, whatever is under way. Once
    /// the device closed, as it was last.
    pub fn status(&self) -> Status {
        self.0.status()
    }

    /// The status once it is no longer number `seen`, [`Status::version`]: at
    /// once if it is another already, so no change is missed.
    pub fn changed(&self, seen: u64) -> Pending<Status> {
        self.0.changed(seen)
    }

    /// Reach the home now. The space does so by itself as it opens, about
    /// every quarter of an hour, and again soon after a failure.
    ///
    /// With no space held, or a claim not ended, it gives [`Why::NoSpace`].
    pub fn sync(&self) -> Pending<()> {
        self.0.sync()
    }

    /// Claim a space at `home`, this device the first in it, called `label`
    /// there. It takes minutes: the home is reached over Tor, and a proof is
    /// made.
    ///
    /// It gives [`Claim::Write`] as soon as there are words to show, and the
    /// claim waits until they are written. [`Claim::Held`] says that the
    /// device's space at `home` is held, one claimed before or a claim that
    /// stood and has ended: there are no new words, and `label` is not read.
    /// The guide lists [what else comes](crate#a-claim).
    ///
    /// If its handle is dropped, a claim with no words yet stops at the next
    /// thing it would ask the person.
    ///
    /// The first claim has the keystore make two keys, and each claim uses the
    /// source once: three prompts at the most, then one.
    pub fn claim(&self, home: &Home, label: &str) -> Pending<Claim> {
        self.0.claim(home, label)
    }

    /// Whether `words` are the recovery words of the space held: to ask a
    /// person who is about to forget it. They are compared on this device, in
    /// any case of letters. Words about to be replaced pass too, which
    /// [`Status::changes`] shows.
    pub fn check_words(&self, words: &str) -> Pending<bool> {
        self.0.check_words(words)
    }

    /// What forgetting the space loses, from memory and at once: nothing is
    /// forgotten before [`Forgetting::confirm`].
    pub fn forget(&self) -> Result<Forgetting, Error> {
        forget::forgetting(&self.0)
    }
}

impl fmt::Debug for Personal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Personal")
    }
}

/// How far a claim came ([`Personal::claim`]).
#[derive(Debug)]
#[non_exhaustive]
#[must_use = "a kit dropped is the person's no: nothing is claimed"]
pub enum Claim {
    /// The recovery words, for the person to write down: the claim waits for
    /// [`Kit::written`].
    Write(Kit),
    /// The space is held, and its words are those written before.
    Held,
}

/// The recovery words of the space being claimed, given once. There is no
/// restore in this crate: they open nothing here. Dropped, it is
/// the person's no: nothing is claimed, and these words open nothing.
#[must_use = "dropped, it is the person's no: nothing is claimed"]
pub struct Kit {
    words: Zeroizing<String>,
    /// The words were asked for.
    seen: Arc<AtomicBool>,
    home: Home,
    voids_earlier: bool,
    answer: Sender<()>,
    /// What the claim comes to after the answer.
    end: Receiver<Result<(), Error>>,
    space: Arc<Space>,
}

impl Kit {
    /// The 24 words, a space between two. Whoever has them, and reaches the
    /// home, can take the space over. They are wiped as the kit is dropped; a
    /// copy is the app's to wipe.
    pub fn words(&self) -> &str {
        self.seen.store(true, Ordering::SeqCst);
        &self.words
    }

    /// The home the words are good at, and of no use without. Its code is
    /// public, and too long to write by hand: let the person save or print it,
    /// or name the home if the app ships its code.
    pub fn home(&self) -> &Home {
        &self.home
    }

    /// Whether words shown before, which no claim holds, are void: declined,
    /// refused by the home, or on the screen as the app ended. The person is to
    /// be told so. Words the app never [took](Self::words) are not counted.
    pub fn voids_earlier(&self) -> bool {
        self.voids_earlier
    }

    /// The person wrote the words down: the claim goes on, and this ends once
    /// the space is held.
    ///
    /// If it gives an error, the status tells what became of the words: they
    /// are good in [`Phase::Claiming`] and [`Phase::Held`], and void in
    /// [`Phase::Local`]. Read it at once, but for two: after [`Error::Closed`],
    /// when the space is open again; after [`Why::Stopped`], when the forgetting
    /// that stopped this has ended, which voids them only if it ends well.
    /// The guide has [a table](crate#a-claim) of what it gives.
    pub fn written(self) -> Pending<()> {
        // A claim stopped meanwhile says so on `end`.
        let _ = self.answer.try_send(());
        self.space.answer(self.end)
    }
}

/// Says nothing of the words.
impl fmt::Debug for Kit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Kit")
            .field("voids_earlier", &self.voids_earlier)
            .finish_non_exhaustive()
    }
}

/// A home's code, the one line its operator publishes: an app ships it, scans
/// it or takes it pasted, and parses it. Case and white space are ignored.
///
/// Two are equal if they name one home: the addresses in a code change, so
/// their texts may differ.
#[derive(Clone)]
pub struct Home(Arc<Named>);

struct Named {
    known: KnownHome,
    code: String,
}

impl Home {
    /// The home the device holds an agent at: none where its onions make no
    /// code, as no home a code named has.
    fn of(known: KnownHome) -> Option<Self> {
        let code = known.code().ok()?;
        Some(Self(Arc::new(Named { known, code })))
    }
}

impl PartialEq for Home {
    fn eq(&self, other: &Self) -> bool {
        self.0.known.home.handle == other.0.known.home.handle
    }
}

impl Eq for Home {}

impl FromStr for Home {
    type Err = Error;

    fn from_str(text: &str) -> Result<Self, Error> {
        let not = |error: HomeCodeError| match error {
            HomeCodeError::Later => Why::Update,
            error => Why::NotAHome(error.to_string()),
        };
        let known = KnownHome::from_code(text).map_err(not)?;
        let code = known.code().map_err(not)?;
        Ok(Self(Arc::new(Named { known, code })))
    }
}

impl fmt::Display for Home {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0.code)
    }
}

impl fmt::Debug for Home {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Home({})", self.0.code)
    }
}
