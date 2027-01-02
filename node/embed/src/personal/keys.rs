//! The keystore's side of the person's space, which the app supplies.

use std::convert::Infallible;
use std::fmt;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;

use smol::channel::{Receiver, bounded};
use zeroize::Zeroizing;

use super::Home;
use super::names::Making;
use crate::theirs::Theirs;

/// The name of the thread each method runs on.
const THREAD: &str = "vos-keys";

/// Two secrets the device's keystore keeps for the person's space:
///
/// - **the source**, 32 secret bytes that key HMAC-SHA-256 or another
///   pseudorandom function: this device's identity at every home is derived
///   from what it gives;
/// - **the admin key**, an Ed25519 key that signs changes to the set of
///   devices.
///
/// Each key has a **name**, which this crate draws and never uses for another:
/// at most 64 lowercase letters, digits and dashes, so it can be a keystore's
/// alias or a file's name. It is kept in the clear, and is no secret. Two
/// device directories may share a keystore, but not one and its copy. A keystore
/// that needs more than the name to find a key, such as a FIDO credential's id,
/// keeps that by the name itself.
///
/// Each method runs on a thread of its own, where it may ask the person and
/// wait. If the space stops waiting, as when the device closes, the method goes
/// on and its answer is dropped: it may still be at work, its prompt on the
/// screen, as another is called. It must not wait for the space.
// A method added here has a default body: every app implements this trait.
pub trait Keys: Send + Sync + 'static {
    /// Make a source called `name`, which outlives the process once this
    /// returns.
    fn create_source(&self, name: &str, prompt: &Prompt) -> Result<(), KeyError>;

    /// What the source `name` gives for `input`: the same 32 bytes each time.
    /// A keystore whose answer depends on how the person was verified, as
    /// FIDO2's `hmac-secret` does, verifies them the same way each time.
    fn evaluate_source(
        &self,
        name: &str,
        input: &[u8; 32],
        prompt: &Prompt,
    ) -> Result<Zeroizing<[u8; 32]>, KeyError>;

    /// Make an admin key called `name`, which outlives the process once this
    /// returns.
    fn create_admin(&self, name: &str, prompt: &Prompt) -> Result<AdminKey, KeyError>;

    /// The signature of `message` by the admin key `name`: for an Ed25519 key,
    /// its 64 bytes. Nothing this crate does asks for one. Where the keystore
    /// can, it has the person show that they are there.
    fn sign_admin(&self, name: &str, message: &[u8], prompt: &Prompt) -> Result<Vec<u8>, KeyError>;

    /// Destroy the key `name`, so that nobody can use it again: it is gone for
    /// good once this returns, as its name is then forgotten. A name the
    /// keystore does not know is done already.
    ///
    /// It asks the person nothing and does not wait for them, as what is asked
    /// of the space meanwhile waits for it: where the keystore is not there or
    /// is locked, it fails. It is then called again after the next claim or
    /// forgetting, and as the space opens.
    fn destroy(&self, name: &str) -> Result<(), KeyError>;
}

/// What a keystore's prompt is for.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct Prompt {
    /// What the person is doing, for the prompt to say.
    pub act: Act,
}

impl Prompt {
    /// The prompt of a claim at `home`: for an app to try its [`Keys`] with.
    pub fn claim(home: &Home) -> Self {
        Self {
            act: Act::Claim { home: home.clone() },
        }
    }
}

/// What the person is doing as a key is asked for.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Act {
    /// They claim a space ([`Personal::claim`](super::Personal::claim)).
    #[non_exhaustive]
    Claim {
        /// Where.
        home: Home,
    },
}

/// A new admin key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdminKey([u8; 32]);

impl AdminKey {
    /// An Ed25519 key, by its public half.
    pub fn ed25519(public: [u8; 32]) -> Self {
        Self(public)
    }

    /// The public half, if it is a key's.
    pub(super) fn public(&self) -> Option<[u8; 32]> {
        let key = ed25519_dalek::VerifyingKey::from_bytes(&self.0).ok()?;
        (!key.is_weak()).then_some(self.0)
    }
}

/// Why a key was not made, used or destroyed, by what the person does next.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum KeyError {
    /// They said no.
    Declined,
    /// The keystore is not there: they plug the security key in, say.
    Absent,
    /// The keystore is locked, as after too many wrong PINs: they unlock it.
    Locked,
    /// The key is gone for good, as when Android drops one because a
    /// fingerprint was added: no retry helps, and a space that needs it is to
    /// be [forgotten](super::Personal::forget).
    Lost,
    /// Anything else. The text goes to the log.
    Failed(String),
}

impl fmt::Display for KeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            KeyError::Declined => f.write_str("the person declined"),
            KeyError::Absent => f.write_str("it is not there"),
            KeyError::Locked => f.write_str("it is locked"),
            KeyError::Lost => f.write_str("the key is gone for good"),
            KeyError::Failed(why) => f.write_str(why),
        }
    }
}

impl std::error::Error for KeyError {}

/// The app's keys.
pub(super) struct Keystore(Arc<Theirs<Box<dyn Keys>>>);

/// Why the keystore gave nothing.
pub(super) enum Unanswered {
    /// The space stopped waiting.
    Stopped,
    Failed(KeyError),
}

impl Keystore {
    pub(super) fn new(keys: Box<dyn Keys>) -> Self {
        Self(Arc::new(Theirs::new(keys)))
    }

    /// What `ask` gives, on a thread of its own: waited for until `stop` is
    /// closed.
    pub(super) fn ask<T: Send + 'static>(
        &self,
        stop: &Receiver<Infallible>,
        ask: impl FnOnce(&dyn Keys) -> Result<T, KeyError> + Send + 'static,
    ) -> Result<T, Unanswered> {
        self.ask_or(stop, ask, |_| {})
    }

    /// The key `name` made by `make`: if it is no longer waited for once it is
    /// made, it is destroyed.
    pub(super) fn make<T: Send + 'static>(
        &self,
        stop: &Receiver<Infallible>,
        name: &str,
        make: impl FnOnce(&dyn Keys, &str) -> Result<T, KeyError> + Send + 'static,
    ) -> Result<T, Unanswered> {
        let making = Making::of(name);
        let (name, late) = (name.to_owned(), name.to_owned());
        let make = move |keys: &dyn Keys| {
            let _making = making;
            make(keys, &name)
        };
        self.ask_or(stop, make, move |keys| {
            let _ = keys.destroy(&late);
        })
    }

    /// [`Self::ask`], with `late` done if nobody waited for the answer.
    fn ask_or<T: Send + 'static>(
        &self,
        stop: &Receiver<Infallible>,
        ask: impl FnOnce(&dyn Keys) -> Result<T, KeyError> + Send + 'static,
        late: impl FnOnce(&dyn Keys) + Send + 'static,
    ) -> Result<T, Unanswered> {
        let (answer, answered) = bounded(1);
        let keys = Arc::clone(&self.0);
        let asking = move || {
            let given = catch_unwind(AssertUnwindSafe(|| ask(&***keys)));
            let panicked = |_| Err(KeyError::Failed("it panicked".into()));
            if answer.try_send(given.unwrap_or_else(panicked)).is_err() {
                let _ = catch_unwind(AssertUnwindSafe(|| late(&***keys)));
            }
        };
        let thread = std::thread::Builder::new().name(THREAD.into());
        if let Err(error) = thread.spawn(asking) {
            let failed = KeyError::Failed(format!("its thread did not start: {error}"));
            return Err(Unanswered::Failed(failed));
        }
        let given = async {
            let given = answered.recv().await.map_err(|_| Unanswered::Stopped)?;
            given.map_err(Unanswered::Failed)
        };
        let stopped = async {
            let _ = stop.recv().await;
            Err(Unanswered::Stopped)
        };
        smol::block_on(smol::future::or(given, stopped))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Bytes that are no key, or a weak one, are refused.
    #[test]
    fn an_admin_key_is_an_ed25519_key() {
        let key = ed25519_dalek::SigningKey::from_bytes(&[7; 32]);
        let public = key.verifying_key().to_bytes();
        assert_eq!(AdminKey::ed25519(public).public(), Some(public));
        let y = |y| {
            let mut bytes = [0; 32];
            bytes[0] = y;
            AdminKey::ed25519(bytes)
        };
        assert_eq!(y(1).public(), None, "the neutral point");
        assert_eq!(y(2).public(), None, "no point");
    }
}
