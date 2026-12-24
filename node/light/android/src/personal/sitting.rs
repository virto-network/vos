// SPDX-FileCopyrightText: 2026 Virto
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The kit held between the flows of one screen's sitting
//! (`IVosPersonal.kitHold`): entered in one, given to the next. A flow
//! keeps the sitting it began in, so it finds that one ended whatever was
//! opened since, and nothing it entered reaches another.

use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use zeroize::Zeroizing;

use crate::source::Output;

/// How long a sitting holds the kit entered, at most, from its entry
/// (`light-node.md` §3.5).
pub const KIT_LIFE_MS: u64 = 10 * 60_000;

/// A kit entered: a phrase's words, or a security key's `hmac-secret` of
/// the kit's salt. Zeroized on drop; no `Clone`, no `Debug`.
pub(super) enum Entered {
    Words(Zeroizing<String>),
    Touched {
        salt: [u8; 32],
        /// Behind a pointer: a move of the kit leaves no copy of it.
        secret: Output,
    },
}

/// A kit and when it was entered, which its life runs from.
pub(super) struct Kit {
    pub(super) entered: Entered,
    pub(super) at: Instant,
}

/// The sitting now: one a screen opened, or the time between two, whose
/// flows' kits are held for no other.
pub(super) struct Sittings(Mutex<Arc<Sitting>>);

impl Default for Sittings {
    fn default() -> Self {
        let life = Duration::from_millis(KIT_LIFE_MS);
        Self(Mutex::new(Arc::new(Sitting::new(false, life))))
    }
}

impl Sittings {
    pub(super) fn now(&self) -> Arc<Sitting> {
        Arc::clone(&crate::lock(&self.0))
    }

    /// A screen's sitting opened: what its flows enter is held.
    pub(super) fn open(&self) {
        self.next(true);
    }

    /// The sitting closed, its kit zeroized.
    pub(super) fn close(&self) {
        self.next(false);
    }

    fn next(&self, holds: bool) {
        let mut now = crate::lock(&self.0);
        let next = Arc::new(Sitting::new(holds, now.life()));
        std::mem::replace(&mut *now, next).end();
    }
}

/// One sitting. The kit it holds is zeroized as it ends, as its life does,
/// and when it turns out not to be the space's; never written, logged or
/// handed back to the UI.
pub(super) struct Sitting {
    /// Whether it holds the kits its flows enter.
    holds: bool,
    state: Mutex<State>,
}

struct State {
    ended: bool,
    kit: Option<Kit>,
    life: Duration,
}

impl Sitting {
    fn new(holds: bool, life: Duration) -> Self {
        Self {
            holds,
            state: Mutex::new(State {
                ended: false,
                kit: None,
                life,
            }),
        }
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        crate::lock(&self.state)
    }

    fn end(&self) {
        let mut state = self.lock();
        state.ended = true;
        state.kit = None;
    }

    /// Whether it ended: its screen closed, the app in the background.
    pub(super) fn ended(&self) -> bool {
        self.lock().ended
    }

    /// How long a kit is held from its entry.
    pub(super) fn life(&self) -> Duration {
        self.lock().life
    }

    /// The same set, for this sitting and those after it: a test's.
    pub(super) fn set_life(&self, life: Duration) {
        self.lock().life = life;
    }

    /// Whether it holds a kit now.
    pub(super) fn holding(&self) -> bool {
        self.lock().kit.is_some()
    }

    /// The kit zeroized, the sitting not ended: one that is not the space's
    /// is entered anew.
    pub(super) fn wipe(&self) {
        self.lock().kit = None;
    }

    /// `kit` held while the sitting lasts and the kit's life does: the life
    /// left, after which [`Sitting::expire`] wipes it.
    pub(super) fn keep(&self, kit: Kit) -> Option<Duration> {
        let mut state = self.lock();
        let left = state.life.saturating_sub(kit.at.elapsed());
        if !self.holds || state.ended || left.is_zero() {
            return None;
        }
        state.kit = Some(kit);
        Some(left)
    }

    /// The kit entered at `at` zeroized, and none entered after it.
    pub(super) fn expire(&self, at: Instant) {
        self.lock().kit.take_if(|kit| kit.at == at);
    }

    /// What `given` takes of the kit held, and when that was entered; none
    /// when less than `reserve` of its life is left.
    pub(super) fn give<T>(
        &self,
        reserve: Duration,
        given: impl FnOnce(&Entered) -> Option<T>,
    ) -> Option<(T, Instant)> {
        let state = self.lock();
        let kit = state.kit.as_ref()?;
        if state.life.saturating_sub(kit.at.elapsed()) < reserve {
            return None;
        }
        Some((given(&kit.entered)?, kit.at))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A kit entered `ago`.
    fn entered(ago: Duration) -> Kit {
        Kit {
            entered: Entered::Words(Zeroizing::new("zoo".into())),
            at: Instant::now().checked_sub(ago).unwrap(),
        }
    }

    /// A kit entered in a sitting the app's going to the background closed
    /// is not held by the sitting opened on its return.
    #[test]
    fn a_kit_entered_before_the_background_is_not_held_after() {
        let sittings = Sittings::default();
        sittings.open();
        let before = sittings.now();
        sittings.close();
        sittings.open();
        assert!(before.ended() && !sittings.now().ended());
        assert!(before.keep(entered(Duration::ZERO)).is_none());
        assert!(!before.holding() && !sittings.now().holding());
        assert!(sittings.now().keep(entered(Duration::ZERO)).is_some());
        // Nor held where no screen's sitting is open.
        let held = sittings.now();
        sittings.close();
        assert!(!held.holding());
        assert!(sittings.now().keep(entered(Duration::ZERO)).is_none());
    }

    /// A kit's life runs from its entry: one whose life ended while its
    /// flow ran is not held, and one held is held for what is left.
    #[test]
    fn a_kit_is_held_for_its_life_from_the_entry() {
        let sittings = Sittings::default();
        sittings.open();
        let sitting = sittings.now();
        sitting.set_life(Duration::from_millis(1_000));
        assert!(
            sitting
                .keep(entered(Duration::from_millis(1_000)))
                .is_none()
        );
        assert!(!sitting.holding());
        let kit = entered(Duration::from_millis(600));
        let at = kit.at;
        assert!(sitting.keep(kit).unwrap() <= Duration::from_millis(400));
        // The wipe timed for a kit wipes none entered after it.
        sitting.expire(at.checked_sub(Duration::from_millis(1)).unwrap());
        assert!(sitting.holding());
        sitting.expire(at);
        assert!(!sitting.holding());
    }
}
