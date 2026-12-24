// SPDX-FileCopyrightText: 2026 Virto
// SPDX-License-Identifier: AGPL-3.0-or-later

//! When the client sleeps: it is awake while the app is in the foreground,
//! or while an operation, a job or a flow's follows hold it ([`Awake`]),
//! and dormant otherwise, with no circuit kept and no timer firing.

use std::sync::{Arc, Mutex};

use tokio::runtime::Handle;

use crate::net::Net;

pub(crate) struct Waking {
    net: Arc<Net>,
    runtime: Handle,
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    foreground: bool,
    /// The [`Awake`]s that live.
    holding: usize,
}

impl Waking {
    pub(crate) fn new(net: Arc<Net>, runtime: Handle) -> Self {
        Self {
            net,
            runtime,
            state: Mutex::default(),
        }
    }

    /// The client awake until the guard drops.
    pub(crate) fn hold(self: &Arc<Self>) -> Awake {
        self.change(|state| state.holding += 1);
        Awake(Arc::clone(self))
    }

    /// The app came to the foreground, or left it.
    pub(crate) fn foreground(&self, foreground: bool) {
        self.change(|state| {
            state.foreground = foreground;
            self.net.set_foreground(foreground);
        });
    }

    fn change(&self, change: impl FnOnce(&mut State)) {
        let _entered = self.runtime.enter();
        let mut state = crate::lock(&self.state);
        change(&mut state);
        self.net
            .set_dormant(!state.foreground && state.holding == 0);
    }
}

/// The client awake while this lives.
pub(crate) struct Awake(Arc<Waking>);

impl Drop for Awake {
    fn drop(&mut self) {
        self.0.change(|state| state.holding -= 1);
    }
}
