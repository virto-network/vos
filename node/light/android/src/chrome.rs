// SPDX-FileCopyrightText: 2026 Virto
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The user, as the facility asks them: the prompts the client lends each
//! operation ([`Prompts`]), its forms and its keys'. A form is drawn by the
//! client's own trusted chrome, which no server document can draw over or
//! answer. Every text in it is the facility's, from what enrollment pinned
//! and the request's checked arguments; what the facility proves is read
//! back from the user's answer, never from the server's pre-fill.
//!
//! A personal flow asks on its own thread, which waits for the user; an
//! enrollment, a sign-in or a payment is a task, and asks through
//! [`Chrome`].

use std::sync::Arc;

use s4_credential_contract::KeyAnswer;
pub use s4_credential_contract::{Answer, Field, Form};
use zeroize::Zeroizing;

use crate::source::{Kind, Output, Reference};
use crate::{Code, Refusal, refused};

/// The client's prompts, lent to one operation. Each call blocks until the
/// user answers, or the client is gone.
pub trait Prompts: Send + Sync + 'static {
    /// The form's answer, from the client's trusted chrome.
    fn confirm(&self, form: Form) -> Answer;
    /// A new key of `kind`: its handle (an alias, a credential id).
    fn create_key(&self, kind: Kind) -> KeyAnswer;
    /// The key's HMAC-SHA-256 of `input`, after the user's consent at its
    /// prompt: 32 bytes. A security key's is its `hmac-secret`, `key` its
    /// credential id (empty: its discoverable credential, a kit's).
    fn evaluate_key(&self, kind: Kind, key: &[u8], input: &[u8; 32]) -> KeyAnswer;
    /// The admin key's Ed25519 signature over `message`, which this process
    /// prepared, after a strong biometric at its prompt: 64 bytes.
    fn sign_key(&self, kind: Kind, key: &[u8], message: &[u8]) -> KeyAnswer;
    /// Where the operation is, in words ("Proving…"), shown until its next
    /// stage or its end: no secret in them.
    fn stage(&self, _stage: &str) {}
}

/// What the device offers, which this process reads itself.
pub trait Device: Send + Sync + 'static {
    /// The secret sources' kinds, the default first; none when it has no
    /// source (an Android older than 11, say).
    fn kinds(&self) -> Vec<Kind>;
}

/// The prompts lent to one operation, as its task asks them: each on a
/// thread that may wait for the user.
pub struct Chrome(Arc<dyn Prompts>);

impl Chrome {
    pub fn new(prompts: Arc<dyn Prompts>) -> Self {
        Self(prompts)
    }

    /// What `ask` answers; none when it stopped without one.
    async fn ask<T: Send + 'static>(
        &self,
        ask: impl FnOnce(&dyn Prompts) -> T + Send + 'static,
    ) -> Option<T> {
        let prompts = Arc::clone(&self.0);
        tokio::task::spawn_blocking(move || ask(&*prompts))
            .await
            .ok()
    }

    pub(crate) async fn confirm(&self, form: Form) -> Answer {
        self.ask(move |prompts| prompts.confirm(form))
            .await
            .unwrap_or(Answer::Declined)
    }

    pub(crate) fn stage(&self, stage: &str) {
        self.0.stage(stage);
    }

    /// A new key of `kind`: its reference.
    pub(crate) async fn create(&self, kind: Kind) -> Result<Reference, Refusal> {
        let key = given(self.ask(move |prompts| prompts.create_key(kind)).await)?;
        Reference::from_bytes(&[&[kind as u8], &key[..]].concat())
            .ok_or_else(|| refused(Code::Source, "the source's key handle"))
    }

    /// The keyed HMAC of `input` under the key `reference` names, after the
    /// user's consent at the source.
    pub(crate) async fn evaluate(
        &self,
        reference: &Reference,
        input: [u8; 32],
    ) -> Result<Output, Refusal> {
        let (kind, key) = (reference.kind(), reference.to_bytes());
        let answer = self
            .ask(move |prompts| prompts.evaluate_key(kind, &key[1..], &input))
            .await;
        let bytes = given(answer)?;
        let mut output: Output = Box::new(Zeroizing::new([0; 32]));
        if bytes.len() != output.len() {
            return Err(refused(Code::Source, "the source's output is not 32 bytes"));
        }
        output.copy_from_slice(&bytes);
        Ok(output)
    }
}

/// A key's answer, its bytes or why there are none.
fn given(answer: Option<KeyAnswer>) -> Result<Zeroizing<Vec<u8>>, Refusal> {
    match answer {
        Some(KeyAnswer::Done(bytes)) => Ok(bytes),
        Some(KeyAnswer::Declined) => Err(declined()),
        Some(KeyAnswer::Failed(message)) => Err(refused(Code::Source, message)),
        None => Err(refused(Code::Source, "the source stopped")),
    }
}

/// The user declined.
pub(crate) fn declined() -> Refusal {
    refused(Code::Declined, "you cancelled it on this device")
}

/// The first bytes of a digest in hex, as the chrome names it.
pub fn short(bytes: &[u8; 32]) -> String {
    format!("{}…", hex::encode(&bytes[..8]))
}
