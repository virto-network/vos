// SPDX-FileCopyrightText: 2026 Virto
// SPDX-License-Identifier: AGPL-3.0-or-later

//! What a proof pays once, paid before the sign-in: each enrolled stock
//! kernel's program, computed once and kept while a guard proves with it.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use vos_light::{DeviceError, DeviceProgram, Prover};

use crate::lock;
use crate::session::Kernel;

/// The stock kernels' programs, each computed once however many ask: a
/// caller arriving while another computes it waits for that one; a
/// computation that unwinds leaves it to the next caller.
pub(crate) struct Programs<P = DeviceProgram> {
    slots: Mutex<[Slot<P>; Kernel::ALL.len()]>,
}

type Slot<P> = Arc<OnceLock<Result<Arc<P>, DeviceError>>>;

impl<P> Default for Programs<P> {
    fn default() -> Self {
        Self {
            slots: Mutex::default(),
        }
    }
}

impl<P> Programs<P> {
    /// `kernel`'s program, `compute`d here only when no one computed it yet
    /// and no one is computing it. A failure is kept as a program is: a
    /// kernel's fails the same way each time.
    pub(crate) fn get(
        &self,
        kernel: Kernel,
        compute: impl FnOnce() -> Result<P, DeviceError>,
    ) -> Result<Arc<P>, DeviceError> {
        let slot = Arc::clone(&lock(&self.slots)[kernel as usize]);
        slot.get_or_init(|| compute().map(Arc::new)).clone()
    }

    /// Only the programs of `kernels` kept: one no longer enrolled has its
    /// program dropped.
    pub(crate) fn retain(&self, kernels: &[Kernel]) {
        let mut slots = lock(&self.slots);
        for kernel in Kernel::ALL {
            if !kernels.contains(&kernel) {
                slots[kernel as usize] = Slot::default();
            }
        }
    }

    /// Whether `kernel`'s program is computed.
    #[cfg(test)]
    pub(crate) fn holds(&self, kernel: Kernel) -> bool {
        lock(&self.slots)[kernel as usize].get().is_some()
    }
}

/// A warm-up under way, which [`Warming::cancel`] stops before its next
/// step: a step begun runs to its end.
#[derive(Debug)]
pub struct Warming {
    cancelled: Arc<AtomicBool>,
    thread: std::thread::JoinHandle<()>,
}

impl Warming {
    pub(crate) fn spawn(work: impl FnOnce(&AtomicBool) + Send + 'static) -> Option<Self> {
        let cancelled = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&cancelled);
        let thread = std::thread::Builder::new()
            .name("vos-facility-warm".into())
            .spawn(move || {
                lower_priority();
                work(&flag);
            })
            .ok()?;
        Some(Self { cancelled, thread })
    }

    /// Stop before the next step.
    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
    }

    /// Whether it ended.
    pub fn is_finished(&self) -> bool {
        self.thread.is_finished()
    }

    /// Wait for its end.
    pub fn join(self) {
        let _ = self.thread.join();
    }
}

/// The heap's free pages handed back to the system, a proof's half
/// a gigabyte among them: `prover`'s threads' and the calling thread's.
pub(crate) fn release_heap(prover: &Prover) {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    // SAFETY: glibc's own call, of no pointer.
    unsafe {
        libc::malloc_trim(0);
    }
    #[cfg(target_os = "android")]
    {
        // mimalloc keeps a thread's free pages with the thread: each of the
        // prover's hands back its own, then this one, which also releases
        // the arenas' free memory at once and not after its delay.
        // SAFETY: mimalloc's own call, of no pointer.
        let collect = || unsafe { libmimalloc_sys::mi_collect(true) };
        prover.on_each_thread(collect);
        collect();
    }
    #[cfg(not(target_os = "android"))]
    let _ = prover;
}

/// The calling thread at a lower priority than the app's own: nice 10.
fn lower_priority() {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    // SAFETY: the calling thread's own priority (`who` 0), no pointer.
    unsafe {
        libc::setpriority(libc::PRIO_PROCESS as _, 0, 10);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;
    use std::sync::mpsc;
    use std::time::Duration;

    #[test]
    fn a_program_is_computed_once_and_a_later_ask_hits() {
        let programs = Programs::<u32>::default();
        let computed = AtomicUsize::new(0);
        let compute = || {
            computed.fetch_add(1, Ordering::SeqCst);
            Ok(7)
        };
        assert!(!programs.holds(Kernel::Auth));
        assert_eq!(*programs.get(Kernel::Auth, compute).unwrap(), 7);
        assert!(programs.holds(Kernel::Auth));
        assert_eq!(*programs.get(Kernel::Auth, || unreachable!()).unwrap(), 7);
        assert_eq!(computed.load(Ordering::SeqCst), 1);
        // Another kernel misses.
        assert_eq!(*programs.get(Kernel::Owner, || Ok(8)).unwrap(), 8);
    }

    #[test]
    fn a_failure_is_kept_and_an_unwound_computation_left_to_the_next() {
        let programs = Programs::<u32>::default();
        assert_eq!(
            programs.get(Kernel::Auth, || Err(DeviceError::Prove)),
            Err(DeviceError::Prove)
        );
        assert_eq!(
            programs.get(Kernel::Auth, || unreachable!()),
            Err(DeviceError::Prove)
        );
        let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            programs.get(Kernel::Owner, || panic!("the install stopped"))
        }));
        assert!(unwound.is_err());
        assert_eq!(*programs.get(Kernel::Owner, || Ok(9)).unwrap(), 9);
    }

    #[test]
    fn a_kernel_no_longer_enrolled_has_its_program_dropped() {
        let programs = Programs::<u32>::default();
        programs.get(Kernel::Auth, || Ok(1)).unwrap();
        programs.get(Kernel::Owner, || Ok(2)).unwrap();
        programs.retain(&[Kernel::Owner]);
        assert!(!programs.holds(Kernel::Auth));
        assert!(programs.holds(Kernel::Owner));
        // Enrolled again, it is computed again.
        assert_eq!(*programs.get(Kernel::Auth, || Ok(3)).unwrap(), 3);
    }

    #[test]
    fn a_caller_during_a_computation_waits_for_it() {
        let programs = Arc::new(Programs::<u32>::default());
        let computed = Arc::new(AtomicUsize::new(0));
        let (started, wait_started) = mpsc::channel();
        let (finish, finished) = mpsc::channel::<()>();
        let warm = {
            let (programs, computed) = (Arc::clone(&programs), Arc::clone(&computed));
            std::thread::spawn(move || {
                *programs
                    .get(Kernel::Auth, || {
                        computed.fetch_add(1, Ordering::SeqCst);
                        started.send(()).unwrap();
                        finished.recv().unwrap();
                        Ok(5)
                    })
                    .unwrap()
            })
        };
        wait_started.recv().unwrap();
        let sign_in = {
            let (programs, computed) = (Arc::clone(&programs), Arc::clone(&computed));
            std::thread::spawn(move || {
                *programs
                    .get(Kernel::Auth, || {
                        computed.fetch_add(1, Ordering::SeqCst);
                        Ok(6)
                    })
                    .unwrap()
            })
        };
        std::thread::sleep(Duration::from_millis(50));
        assert!(!sign_in.is_finished());
        finish.send(()).unwrap();
        assert_eq!(warm.join().unwrap(), 5);
        assert_eq!(sign_in.join().unwrap(), 5);
        assert_eq!(computed.load(Ordering::SeqCst), 1);
    }
}
