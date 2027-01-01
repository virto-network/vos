//! The user's part of a flow, asked through the app's [`Prompts`]: the
//! secret source's output, a kit shown or entered, the admin key's
//! signature.

use std::cell::RefCell;

use vos_personal::wire::KitKind;
use zeroize::Zeroizing;

use super::{Error, KnownHome, Prompts, failed};
use crate::kit::{KitSecret, SecurityKey};

/// The secret for the space whose handle is `handle`, from `source` at its
/// prompt.
pub(super) fn secret(
    prompts: &dyn Prompts,
    source: &[u8],
    handle: &[u8; 32],
) -> Result<Box<crate::DeviceSecret>, Error> {
    let output = prompts.evaluate_source(source, &crate::source_input(handle))?;
    Ok(Box::new(crate::derive_secret(&output, handle)))
}

/// A security key's `hmac-secret` through the user's prompt: its
/// credential `id` (empty: the key's discoverable credential).
struct Touched<'a> {
    prompts: &'a dyn Prompts,
    id: Vec<u8>,
}

impl SecurityKey for Touched<'_> {
    type Error = Error;

    fn hmac_secret(&mut self, salt: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>, Error> {
        self.prompts.kit_secret(&self.id, salt)
    }
}

/// A new kit of `kind` for the home `kept`: a phrase shown once beside
/// its card, or a security key's, its discoverable credential made at its
/// prompt, then its card; `void`, why it replaces one shown before. Not
/// written down ([`Error::KitNotWritten`]): the flow ends having changed
/// nothing.
pub(super) fn new_kit(
    prompts: &dyn Prompts,
    kind: KitKind,
    kept: &KnownHome,
    void: Option<&str>,
) -> Result<KitSecret, Error> {
    match kind {
        KitKind::Phrase => {
            let secret = KitSecret::phrase().ok_or_else(|| failed("no randomness"))?;
            let words = secret.words().ok_or_else(|| failed("a phrase has words"))?;
            if !prompts.show_phrase(&words, &kept.card(), void) {
                return Err(Error::KitNotWritten);
            }
            Ok(secret)
        }
        KitKind::SecurityKey => {
            let id = prompts.create_kit_key()?;
            let secret = KitSecret::security_key(&mut Touched { prompts, id })?;
            if !prompts.show_card(&kept.card(), void) {
                return Err(Error::KitNotWritten);
            }
            Ok(secret)
        }
    }
}

/// The kit the user has: its words entered, or its security key touched
/// (its discoverable credential).
pub(super) fn entered_kit(prompts: &dyn Prompts, kind: KitKind) -> Result<KitSecret, Error> {
    match kind {
        KitKind::Phrase => {
            let words = prompts.enter_phrase().ok_or(Error::Declined)?;
            KitSecret::from_words(words.trim()).ok_or(Error::NotAKit)
        }
        KitKind::SecurityKey => KitSecret::security_key(&mut Touched {
            prompts,
            id: Vec::new(),
        }),
    }
}

/// The admin key `key` at its prompt, for a flow that says why the prompt
/// gave no signature: a decline is [`Error::Declined`].
pub(super) struct AdminPrompt<'a> {
    prompts: &'a dyn Prompts,
    key: [u8; 32],
    refused: RefCell<Option<Error>>,
}

impl<'a> AdminPrompt<'a> {
    pub(super) fn new(prompts: &'a dyn Prompts, key: [u8; 32]) -> Self {
        Self {
            prompts,
            key,
            refused: RefCell::new(None),
        }
    }

    pub(super) fn sign(&self, message: &[u8]) -> Result<[u8; 64], String> {
        self.prompts
            .sign_admin(&self.key, message)
            .map_err(|error| {
                let why = error.to_string();
                *self.refused.borrow_mut() = Some(error);
                why
            })
    }

    /// `error`, or the prompt's own if it gave no signature.
    pub(super) fn why(&self, error: Error) -> Error {
        self.refused.take().unwrap_or(error)
    }
}

/// A signer of messages by the admin key `key`, at its prompt.
pub(super) fn admin_sign<'a>(
    prompts: &'a dyn Prompts,
    key: [u8; 32],
) -> impl Fn(&[u8]) -> Result<[u8; 64], String> + 'a {
    move |message: &[u8]| {
        prompts
            .sign_admin(&key, message)
            .map_err(|error| error.to_string())
    }
}
