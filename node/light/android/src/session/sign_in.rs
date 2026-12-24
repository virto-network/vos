// SPDX-FileCopyrightText: 2026 Virto
// SPDX-License-Identifier: AGPL-3.0-or-later

//! `sign_in`: a pinned auth-guarded call proved on the member's path, and
//! the waits for that path.

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use vos_light::{AuthWitness, Call, DeviceSecret, Digest, TreeKeeper};

use super::answer::root_refused;
use super::space::read_now;
use super::{Inner, Kernel, Learned, PROVING, SENDING, Session, below, declined, describe};
use crate::chrome::{Answer, Chrome, Form, short};
use crate::enrollment::{Enrollment, Guard};
use crate::{Code, Refusal, SignIn, SignedIn, refused};

/// How long a sign-in whose root the node refused waits for the keeper's
/// next read before it answers that refusal: the read falls due within
/// `TreeKeeper::UNKNOWN_SPREAD_MS`, and takes a page or two over Tor.
const ROOT_RETRY: Duration = Duration::from_secs(30);
/// How often that wait looks at the keeper.
const ROOT_POLL: Duration = Duration::from_millis(250);
/// The spread of the wait after that read before the proof is made again
/// (`TreeKeeper::UNKNOWN_SPREAD_MS`'s).
const ROOT_SPREAD: Duration = Duration::from_millis(TreeKeeper::UNKNOWN_SPREAD_MS);
/// How long a sign-in with no path waits for the space to list the
/// member (the operator's invitation), and how often it reads the feed
/// meanwhile.
pub(super) const LISTED_WAIT: Duration = Duration::from_secs(60);
pub(super) const LISTED_EVERY: Duration = Duration::from_secs(5);
/// The least time between the end of one such wait at a space and the
/// start of the next.
pub(super) const LISTED_AGAIN: Duration = Duration::from_secs(10 * 60);
/// What a sign-in says while it waits for the space to list the device.
pub const WAITING_FOR_LIST: &str =
    "Waiting for the space to list your device (the operator's invitation)…";
/// Why a sign-in found no leaf of the member's after its wait.
const NOT_INVITED: &str = "Your device is enrolled, and the space does not list it: the operator \
                           has not invited it yet, or your other devices ended its membership \
                           (a phone that left your personal space).";

impl Session {
    /// `sign_in`: a pinned auth-guarded call, proved.
    pub async fn sign_in(&self, request: SignIn, chrome: &dyn Chrome) -> Result<SignedIn, Refusal> {
        let enrollment = self.enrolled()?;
        let method = Self::pinned(
            &enrollment,
            request.agent,
            request.instance,
            &request.method,
            |method| matches!(method.guard, Guard::Auth { .. }),
        )?;
        self.carried(&enrollment)?;
        let Guard::Auth { scope, once } = &method.guard else {
            unreachable!("an auth guard, filtered above")
        };
        // What a `once` call spends its admission on must be what the user
        // sees: until the chrome reads a method's arguments from its schema,
        // a `once` call takes none.
        if *once && !request.arguments.is_empty() {
            return Err(refused(
                Code::Arguments,
                "a once-guarded call is proved with no arguments the chrome cannot show",
            ));
        }
        self.would_join(Learned::SignedIn)?;
        self.inner.admits(&enrollment, Kernel::Auth).await?;
        let witness = self.listed(&enrollment, chrome).await?;
        self.apart(Learned::SignedIn)?;
        self.read_clock_meanwhile(&enrollment);
        let form = Form {
            title: if *once {
                format!("Spend your one {}?", method.name)
            } else {
                format!("Prove membership: {}", method.name)
            },
            detail: format!(
                "{} this device to prove it is a member, without saying which.",
                self.origin_line()
            ),
            rows: vec![
                ("Space handle".into(), short(&enrollment.handle)),
                ("Method".into(), describe(method).1),
                ("Agent".into(), method.agent.to_string()),
                (
                    "Arguments".into(),
                    if request.arguments.is_empty() {
                        "none".into()
                    } else {
                        format!(
                            "{} bytes: {}",
                            request.arguments.len(),
                            hex::encode(&request.arguments[..request.arguments.len().min(32)])
                        )
                    },
                ),
            ],
            fields: Vec::new(),
            notice: once.then(|| {
                format!(
                    "This call spends your one admission in the scope “{scope}”: \
                     the space admits each member there once, for good."
                )
            }),
            choices: vec![if *once {
                "Spend it".into()
            } else {
                "Prove".into()
            }],
            code: None,
        };
        if !matches!(chrome.confirm(form).await, Answer::Confirmed { .. }) {
            return Err(declined());
        }
        // The secret is held until the node took a proof or refused it
        // for good: a root it no longer judges current is proved against
        // again, once, with no second prompt. The call is made before the
        // source is asked, so a node out of reach asks nothing.
        let arguments = request.arguments;
        let call = self
            .call_for(&enrollment, method, arguments.clone())
            .await?;
        let refused_root = witness.root;
        let secret = self.secret(&enrollment).await?;
        chrome.stage(PROVING);
        let started = Instant::now();
        let request = self.prove_sign_in(call, scope, &secret, witness).await?;
        let mut proving_ms = started.elapsed().as_millis() as u64;
        chrome.stage(SENDING);
        let mut answer = self.send(&enrollment, &request).await?;
        let again = match root_refused(&answer) {
            Some(stale) => self.next_witness(&enrollment, refused_root, stale).await,
            None => None,
        };
        if let Some(again) = again {
            let call = self.call_for(&enrollment, method, arguments).await?;
            chrome.stage(PROVING);
            let started = Instant::now();
            let request = self.prove_sign_in(call, scope, &secret, again).await?;
            proving_ms += started.elapsed().as_millis() as u64;
            drop(secret);
            chrome.stage(SENDING);
            answer = self.send(&enrollment, &request).await?;
        }
        Ok(SignedIn { answer, proving_ms })
    }

    /// `call` proved under `secret` on `witness`'s path in `scope`: the
    /// credentialed request.
    async fn prove_sign_in(
        &self,
        call: Call,
        scope: &str,
        secret: &Arc<DeviceSecret>,
        witness: AuthWitness,
    ) -> Result<Vec<u8>, Refusal> {
        let (secret, name) = (Arc::clone(secret), scope.to_owned());
        Inner::prove(
            &self.inner,
            Kernel::Auth,
            call,
            move |prover, program, call| {
                // The stock kernel's program, as the space's ingress
                // computes it from the installed kernel: the warm-up's if
                // it made it, waited for if it is making it.
                let proof = prover.prove_auth(&secret, &witness, name.as_bytes(), call, program);
                drop(secret);
                proof
            },
        )
        .await
    }

    /// After a proof on `refused`, a root, was answered as one the node
    /// does not hold (or, `stale`, as one superseded past its grace): the
    /// member's path to prove on again, once the keeper's next read is
    /// made on its own timer (the read that answer made due, at a drawn
    /// delay, never at once), and a further drawn delay has passed, so
    /// the proof does not follow the feed's read by a fixed time. `None`
    /// when no read is made in [`ROOT_RETRY`], the keeper holds no path
    /// after it, or a stale root is still the one it holds.
    async fn next_witness(
        &self,
        enrollment: &Enrollment,
        refused: Digest,
        stale: bool,
    ) -> Option<AuthWitness> {
        let tree = self.inner.tree_of(enrollment)?;
        let read = tree.reads.load(Ordering::Acquire);
        let deadline = Instant::now() + ROOT_RETRY;
        while tree.reads.load(Ordering::Acquire) == read {
            if Instant::now() >= deadline {
                return None;
            }
            tokio::time::sleep(ROOT_POLL).await;
        }
        tokio::time::sleep(below(ROOT_SPREAD)).await;
        tree.keeper
            .lock()
            .await
            .witness()
            .filter(|witness| !stale || witness.root != refused)
    }

    /// The member's path at the newest root its tree holds, as its last
    /// read left it.
    fn witness(&self) -> Option<AuthWitness> {
        self.tree()?
            .witness
            .lock()
            .expect("witness poisoned")
            .clone()
    }

    /// The member's path once the space lists it: a sign-in with none
    /// yet (its invitation not claimed when the tree was read, or the
    /// tree not read to its end) says it waits and reads the feed now and
    /// every [`LISTED_EVERY`] for up to [`LISTED_WAIT`]
    /// (a read that has a path makes none), so the user need not tap
    /// again; at most once in [`LISTED_AGAIN`] at a space, and never for a
    /// session that named the device (refused before). Past the wait,
    /// why there is none: the tree read to the feed's end holds no leaf of
    /// the member's, or is not read to its end yet. The gateway can join a
    /// sign-in made seconds after the first root holding a new leaf to the
    /// newest member, as it can a sign-in tapped again (`light-node.md`
    /// §6.2).
    async fn listed(
        &self,
        enrollment: &Enrollment,
        chrome: &dyn Chrome,
    ) -> Result<AuthWitness, Refusal> {
        if let Some(witness) = self.witness() {
            return Ok(witness);
        }
        let Some(tree) = self.inner.tree_of(enrollment) else {
            return Err(self.pathless().await);
        };
        // Entered once in [`LISTED_AGAIN`] after the last wait's end: a
        // server that asks again, or brings the witness back to none, does
        // not time this member's reads by asking.
        let (wait, every, again) = self.inner.listed;
        let due = {
            let mut last = tree.listed.lock().expect("listed poisoned");
            let due = last.is_none_or(|last| last.elapsed() >= wait + again);
            if due {
                *last = Some(Instant::now());
            }
            due
        };
        if !due {
            return Err(self.pathless().await);
        }
        chrome.stage(WAITING_FOR_LIST);
        let until = Instant::now() + wait;
        loop {
            // The read fails, is cut at the wait's end, or is due again at
            // the next turn alike.
            let left = until.saturating_duration_since(Instant::now());
            let _ = tokio::time::timeout(left, read_now(&self.inner.net, &tree, enrollment)).await;
            if let Some(witness) = self.witness() {
                return Ok(witness);
            }
            if Instant::now() + every > until {
                break;
            }
            tokio::time::sleep(every).await;
        }
        Err(self.pathless().await)
    }

    /// Why the member has no path after the wait: its tree read to the
    /// feed's end holds no leaf of its (the operator has not invited the
    /// device yet); or the tree is not read to its end yet.
    async fn pathless(&self) -> Refusal {
        let leafless = match self.tree() {
            Some(tree) => {
                let keeper = tree.keeper.lock().await;
                keeper.caught_up() && keeper.slot().is_none()
            }
            None => false,
        };
        if leafless {
            refused(Code::Unclaimed, NOT_INVITED)
        } else {
            refused(
                Code::NoPath,
                "the device is still reading its space's tree: try again in a few seconds",
            )
        }
    }
}
