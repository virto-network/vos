// SPDX-FileCopyrightText: 2026 Virto
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The kit held between the flows of one screen's sitting.

use std::sync::Mutex;
use std::time::{Duration, Instant};

use zeroize::Zeroizing;

/// How long a restore's sitting holds the kit entered, at most, from its
/// entry (`light-node.md` §3.5).
pub const KIT_LIFE_MS: u64 = 10 * 60_000;

/// A kit entered: a phrase's words, or a security key's `hmac-secret` of
/// the kit's salt. Zeroized on drop; no `Clone`, no `Debug`.
pub(super) enum Entered {
    Words(Zeroizing<String>),
    Touched {
        salt: [u8; 32],
        secret: Zeroizing<[u8; 32]>,
    },
}

/// The restore screen's sitting (`IVosPersonal.kitHold`): the kit entered
/// in one of its flows held in this process for the next, until the
/// sitting closes, the app goes to the background, or [`KIT_LIFE_MS`] (or
/// the life a test sets) after its entry, whichever is first, then
/// zeroized. Never written, logged or handed back to the UI.
#[derive(Default)]
pub(super) struct Sitting(Mutex<Holding>);

#[derive(Default)]
pub(super) struct Holding {
    open: bool,
    /// Counted at each open and close: a flow that began in one sitting
    /// keeps nothing in the next.
    pub(super) opened: u64,
    /// Counted at each change, so a wipe timed for one kit wipes no later.
    generation: u64,
    pub(super) kit: Option<Entered>,
    /// When the kit held was entered.
    entry: Option<Instant>,
    /// A test's life for the kit, in ms; none: [`KIT_LIFE_MS`].
    pub(super) life_ms: Option<u64>,
}

impl Sitting {
    pub(super) fn lock(&self) -> std::sync::MutexGuard<'_, Holding> {
        crate::lock(&self.0)
    }

    pub(super) fn open(&self) {
        let mut holding = self.lock();
        holding.generation += 1;
        holding.opened += 1;
        holding.open = true;
        holding.kit = None;
    }

    /// The sitting closed, its kit zeroized.
    pub(super) fn close(&self) {
        let mut holding = self.lock();
        holding.generation += 1;
        holding.opened += 1;
        holding.open = false;
        holding.kit = None;
    }

    /// The kit zeroized, the sitting left open: a kit that is not the
    /// space's is entered anew.
    pub(super) fn wipe(&self) {
        let mut holding = self.lock();
        holding.generation += 1;
        holding.kit = None;
    }

    /// `kit`, entered in the sitting `opened` at `entry`, held while that
    /// sitting is still open and its life from `entry` lasts: the
    /// generation to time its wipe at, and the life left.
    pub(super) fn keep(
        &self,
        kit: Entered,
        opened: u64,
        entry: Instant,
    ) -> Option<(u64, Duration)> {
        let mut holding = self.lock();
        let life = Duration::from_millis(holding.life_ms.unwrap_or(KIT_LIFE_MS));
        let left = life.saturating_sub(entry.elapsed());
        if !holding.open || holding.opened != opened || left.is_zero() {
            return None;
        }
        holding.generation += 1;
        holding.kit = Some(kit);
        holding.entry = Some(entry);
        Some((holding.generation, left))
    }

    pub(super) fn expire(&self, generation: u64) {
        let mut holding = self.lock();
        if holding.generation == generation {
            holding.kit = None;
        }
    }

    /// The kit's life, as the sitting holds it.
    pub(super) fn life(&self) -> Duration {
        Duration::from_millis(self.lock().life_ms.unwrap_or(KIT_LIFE_MS))
    }

    /// The phrase held, and when it was entered; none when less than
    /// `reserve` of its life is left.
    pub(super) fn words(&self, reserve: Duration) -> Option<(Zeroizing<String>, Instant)> {
        let holding = self.lock();
        match (&holding.kit, holding.entry) {
            (Some(Entered::Words(words)), Some(entry)) if holding.lasts(entry, reserve) => {
                Some((words.clone(), entry))
            }
            _ => None,
        }
    }

    /// The security key's output for `salt` held, and when it was entered;
    /// none when less than `reserve` of its life is left.
    pub(super) fn touched(
        &self,
        salt: &[u8; 32],
        reserve: Duration,
    ) -> Option<(Zeroizing<[u8; 32]>, Instant)> {
        let holding = self.lock();
        match (&holding.kit, holding.entry) {
            (Some(Entered::Touched { salt: held, secret }), Some(entry))
                if held == salt && holding.lasts(entry, reserve) =>
            {
                Some((secret.clone(), entry))
            }
            _ => None,
        }
    }
}

impl Holding {
    /// Whether a kit entered at `entry` has `reserve` of its life left.
    fn lasts(&self, entry: Instant, reserve: Duration) -> bool {
        let life = Duration::from_millis(self.life_ms.unwrap_or(KIT_LIFE_MS));
        life.saturating_sub(entry.elapsed()) >= reserve
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A kit entered in a sitting the app's going to the background closed
    /// is not held by the sitting opened on its return.
    #[test]
    fn a_kit_entered_before_the_background_is_not_held_after() {
        let sitting = Sitting::default();
        sitting.open();
        let opened = sitting.lock().opened;
        sitting.close();
        sitting.open();
        let words = Entered::Words(Zeroizing::new("zoo".into()));
        assert!(sitting.keep(words, opened, Instant::now()).is_none());
        assert!(sitting.lock().kit.is_none());
        let now = sitting.lock().opened;
        let words = Entered::Words(Zeroizing::new("zoo".into()));
        assert!(sitting.keep(words, now, Instant::now()).is_some());
    }

    /// A kit's life runs from its entry: one whose life ended while its
    /// flow ran is not held, and one held is held for what is left.
    #[test]
    fn a_kit_is_held_for_its_life_from_the_entry() {
        let sitting = Sitting::default();
        sitting.open();
        sitting.lock().life_ms = Some(1_000);
        let opened = sitting.lock().opened;
        let entry = Instant::now()
            .checked_sub(Duration::from_millis(1_000))
            .unwrap();
        let words = Entered::Words(Zeroizing::new("zoo".into()));
        assert!(sitting.keep(words, opened, entry).is_none());
        assert!(sitting.lock().kit.is_none());
        let entry = Instant::now()
            .checked_sub(Duration::from_millis(600))
            .unwrap();
        let words = Entered::Words(Zeroizing::new("zoo".into()));
        let (_, left) = sitting.keep(words, opened, entry).unwrap();
        assert!(left <= Duration::from_millis(400));
        assert!(sitting.lock().kit.is_some());
    }
}
