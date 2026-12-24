// SPDX-FileCopyrightText: 2026 Virto
// SPDX-License-Identifier: AGPL-3.0-or-later

//! A space's refresher: the task that keeps its feed and its device window
//! read while a session holds it.

use std::sync::{Mutex, MutexGuard};

use tokio::task::JoinHandle;

/// The refresher and the count of the sessions holding its space, under one
/// lock: the last session's stop and a new one's start never interleave.
#[derive(Default)]
pub(super) struct Refresher(Mutex<Running>);

#[derive(Default)]
struct Running {
    sessions: usize,
    task: Option<JoinHandle<()>>,
}

impl Refresher {
    fn lock(&self) -> MutexGuard<'_, Running> {
        crate::lock(&self.0)
    }

    /// One more session holds the space, until its [`Refresher::release`].
    pub(super) fn hold(&self) {
        self.lock().sessions += 1;
    }

    /// The task `start` spawns, unless one runs: a session that holds the
    /// space asks for it.
    pub(super) fn run(&self, start: impl FnOnce() -> JoinHandle<()>) {
        let mut running = self.lock();
        if running.task.as_ref().is_none_or(JoinHandle::is_finished) {
            running.task = Some(start());
        }
    }

    /// One session fewer: the last stops the task and makes `closing`
    /// before another session holds the space.
    pub(super) fn release(&self, closing: impl FnOnce()) {
        let mut running = self.lock();
        running.sessions -= 1;
        if running.sessions == 0 {
            running.stop();
            closing();
        }
    }
}

impl Running {
    fn stop(&mut self) {
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

impl Drop for Refresher {
    fn drop(&mut self) {
        self.lock().stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A session that takes the space as the last one lets go has a
    /// refresher, whichever is first; the last one gone, none runs.
    #[test]
    fn a_session_opened_as_the_last_closes_has_a_refresher() {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let start = || runtime.spawn(std::future::pending());
        let refresher = Refresher::default();
        refresher.hold();
        refresher.run(start);
        for _ in 0..2_000 {
            std::thread::scope(|scope| {
                scope.spawn(|| refresher.release(|| ()));
                scope.spawn(|| {
                    refresher.hold();
                    refresher.run(start);
                });
            });
            let running = refresher.lock();
            assert_eq!(running.sessions, 1);
            assert!(
                running
                    .task
                    .as_ref()
                    .is_some_and(|task| !task.is_finished())
            );
        }
        let mut closed = false;
        refresher.release(|| closed = true);
        assert!(closed && refresher.lock().task.is_none());
    }
}
