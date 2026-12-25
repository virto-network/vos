//! The home's onions: its routes pinned, and its set read again from its
//! registrar once a day.

use std::sync::atomic::Ordering;

use vos_credentials::wire::Onion;

use super::state::Refreshed;
use super::{EXPIRY_MS, Error, Host, KnownHome, Locked, Personal, To, failed};
use crate::wire;

/// How often the home's onion set is read again, as an enrolled space's
/// is: once a day.
pub const ONIONS_EVERY_MS: u64 = 24 * 60 * 60 * 1000;
/// How soon a read of the home's onion set that failed is tried again.
const ONIONS_RETRY_MS: u64 = 60 * 60 * 1000;

impl<H: Host> Personal<H> {
    /// A home's routes: its onions, onion-only (E17), under the home's
    /// own key ([`crate::route::home`]).
    /// A card's or a code's set for the device's own home joins the set
    /// it holds, the onions a read no longer names beside it, so a kit call
    /// or a pairing never narrows it.
    pub(super) fn pin(&self, kept: &KnownHome) {
        let set = self
            .homed()
            .filter(|(mine, _)| mine.home.handle == kept.home.handle)
            .map(|(_, set)| set)
            .unwrap_or_default();
        let onions = crate::route::joined(&kept.onions, &set.named);
        self.host.pin(
            &crate::route::home(&kept.home.handle),
            &onions,
            set.still_pinned(self.host.now()),
        );
    }

    /// The home's onion set read again from its registrar, once a day
    /// ([`ONIONS_EVERY_MS`]), through the set pinned: a usable set becomes
    /// the kept home's, the onions it no longer names pinned beside it
    /// their time ([`crate::route::OnionSet::read`]). The answer is the gateway's word.
    pub(super) fn refresh_onions(&self, held: &mut Locked, now: u64) -> Result<(), Error> {
        let Some((kept, set)) = held.state.homed() else {
            return Ok(());
        };
        let handle = kept.home.handle;
        let last = held
            .state
            .onions
            .as_ref()
            .filter(|refreshed| refreshed.handle == handle)
            .map_or(0, |refreshed| refreshed.at);
        let tried = self.onions_tried.load(Ordering::Relaxed);
        if now.saturating_sub(last) < ONIONS_EVERY_MS || now.saturating_sub(tried) < ONIONS_RETRY_MS
        {
            return Ok(());
        }
        self.onions_tried.store(now, Ordering::Relaxed);
        // The node's time and the query on one fetch of their own.
        let home = &kept.home;
        let answer = self
            .host
            .fetch_timed(&To::Home(home.handle).routes(), &mut |now| {
                wire::query_request(
                    home.agent,
                    &home.identity,
                    home.credentials.0,
                    vos_credentials::wire::method::ONIONS,
                    Vec::new(),
                    now + EXPIRY_MS,
                )
                .map_err(|error| error.to_string())
            })
            .map_err(Error::Unreachable)?;
        let onions: Vec<Onion> = wire::query_answer(&answer).map_err(failed)?;
        let set = set
            .read(onions, now)
            .ok_or_else(|| failed("the home's registrar served an unusable onion set"))?;
        let kept = KnownHome {
            onions: set.named,
            ..kept
        };
        held.state.home = Some(kept.clone());
        held.state.onions = Some(Refreshed {
            handle,
            at: now,
            previous: set.dropped,
            until: set.until,
        });
        self.keep(&held.light, &held.state)?;
        self.pin(&kept);
        Ok(())
    }
}
