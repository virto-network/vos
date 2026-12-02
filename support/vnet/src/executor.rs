//! A network's executor and the tasks it runs, wherever the caller polls
//! its [`Driver`]: on a thread of its own, on a [`Runner`], or on an
//! executor of the caller's.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Weak};
use std::task::{Context, Poll};

/// A network's tasks, run while this future is polled, on whatever
/// executor or thread polls it; quinn's run there too, for a network over
/// QUIC. Until it is polled, the network sends and reads nothing: a
/// network nobody polls is silent, and says so to no one. Once the network
/// is dropped, the driver closes what it holds (over QUIC, it lets the
/// peers hear the close, for up to 100 ms) and ends, and the tasks it
/// still holds go with it; over QUIC, the socket is let go only then, so a
/// caller that binds the address again awaits the driver (or joins its
/// thread) first. Once the driver is dropped, the network is dead: it
/// starts no task, and a send is `Closed`, except to a byte-stream peer
/// that dials this node, whose queue waits until `Full`.
///
/// One thread polls it at a time, whichever: the receiving side's turns
/// rely on its tasks being polled in the order they were woken, which the
/// driver's own executor keeps whatever polls the driver (the crate's
/// tests show it on a [`Runner`], as a task of another executor, and on
/// one of several threads).
#[must_use = "a network sends and reads nothing until its driver is polled"]
pub struct Driver(Pin<Box<dyn Future<Output = ()> + Send>>);

impl Future for Driver {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        self.0.as_mut().poll(cx)
    }
}

impl std::fmt::Debug for Driver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Driver").finish_non_exhaustive()
    }
}

/// What a driver runs once its network is dropped, before it ends.
pub(crate) type Closing = Pin<Box<dyn Future<Output = ()> + Send>>;

/// An executor run by its [`Driver`] until the returned sender is dropped,
/// or sends what to run before it ends.
pub(crate) fn driven() -> (Spawner, smol::channel::Sender<Closing>, Driver) {
    let executor = Arc::new(smol::Executor::new());
    let (stop, stopped) = smol::channel::bounded::<Closing>(1);
    let spawner = Spawner(Arc::downgrade(&executor));
    let driver = Driver(Box::pin(async move {
        let closed = async {
            if let Ok(closing) = stopped.recv().await {
                closing.await;
            }
        };
        executor.run(closed).await;
    }));
    (spawner, stop, driver)
}

/// An executor driven by one thread of its own, for networks' drivers
/// (each spawned on it as a task) and an endpoint of the caller's. A panic
/// in a task ends the thread, and with it every task. Tasks reach it by a
/// [`Spawner`], which does not keep it alive.
pub struct Runner {
    spawner: Spawner,
    stop: Option<smol::channel::Sender<Closing>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Runner {
    /// An executor on a thread of its own, named `vnet`.
    pub fn start() -> io::Result<Self> {
        let (spawner, stop, driver) = driven();
        let thread = std::thread::Builder::new()
            .name("vnet".into())
            .spawn(move || smol::block_on(driver))?;
        Ok(Self {
            spawner,
            stop: Some(stop),
            thread: Some(thread),
        })
    }

    /// What spawns on it.
    pub fn spawner(&self) -> Spawner {
        self.spawner.clone()
    }
}

impl Drop for Runner {
    /// Stop the thread; the executor then goes, with the tasks it still
    /// holds.
    fn drop(&mut self) {
        drop(self.stop.take());
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// Spawns on an executor while it runs.
#[derive(Clone, Debug)]
pub struct Spawner(Weak<smol::Executor<'static>>);

impl Spawner {
    /// Spawn `future`: `None` once the executor is gone.
    pub fn spawn<T: Send + 'static>(
        &self,
        future: impl Future<Output = T> + Send + 'static,
    ) -> Option<smol::Task<T>> {
        Some(self.0.upgrade()?.spawn(future))
    }
}

/// Tasks that stop when their holder drops them; the finished ones are let
/// go as new ones come, in sweeps far enough apart that a spawn costs the
/// same however many tasks are held.
#[derive(Default)]
pub(crate) struct Tasks {
    tasks: Vec<smol::Task<()>>,
    /// How many were held after the last sweep.
    swept: usize,
}

/// Tasks held before the first sweep.
const SWEEP: usize = 16;

impl Tasks {
    /// Spawn `future` and hold its task: `false` once the executor is gone.
    pub(crate) fn spawn(
        &mut self,
        spawner: &Spawner,
        future: impl Future<Output = ()> + Send + 'static,
    ) -> bool {
        if self.tasks.len() >= 2 * self.swept.max(SWEEP) {
            self.tasks.retain(|task| !task.is_finished());
            self.swept = self.tasks.len();
        }
        let Some(task) = spawner.spawn(future) else {
            return false;
        };
        self.tasks.push(task);
        true
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;
    use std::time::Duration;

    use super::*;

    /// Tasks on `spawner`'s executor, all waiting, are woken at once in an
    /// order of their own: they run in that order.
    fn woken_in_order(spawner: &Spawner) {
        let order = Arc::new(Mutex::new(Vec::new()));
        let (wakes, tasks): (Vec<_>, Vec<_>) = (0..8)
            .map(|i| {
                let (wake, woken) = smol::channel::bounded::<()>(1);
                let order = Arc::clone(&order);
                let task = spawner
                    .spawn(async move {
                        let _ = woken.recv().await;
                        order.lock().unwrap().push(i);
                    })
                    .unwrap();
                (wake, task)
            })
            .unzip();
        std::thread::sleep(Duration::from_millis(50));
        let woken = [3, 1, 7, 0, 6, 2, 5, 4];
        spawner
            .spawn(async move {
                for i in woken {
                    wakes[i].try_send(()).unwrap();
                }
            })
            .unwrap()
            .detach();
        smol::block_on(async {
            for task in tasks {
                task.await;
            }
        });
        assert_eq!(*order.lock().unwrap(), woken);
    }

    /// The receiving side's turns rely on the executor polling woken tasks
    /// in the order they woke, on its one thread.
    #[test]
    fn woken_tasks_are_polled_in_the_order_they_woke() {
        let runner = Runner::start().unwrap();
        for _ in 0..16 {
            woken_in_order(&runner.spawner());
        }
    }

    /// The same holds for a driver polled as a task of another executor,
    /// and for one polled by whichever of several threads runs it.
    #[test]
    fn a_driver_keeps_the_order_wherever_it_is_polled() {
        let runner = Runner::start().unwrap();
        let (spawner, _stop, driver) = driven();
        runner.spawner().spawn(driver).unwrap().detach();
        for _ in 0..16 {
            woken_in_order(&spawner);
        }
        let shared = Arc::new(smol::Executor::new());
        let (done, finished) = smol::channel::bounded::<()>(1);
        let threads: Vec<_> = (0..4)
            .map(|_| {
                let (shared, finished) = (Arc::clone(&shared), finished.clone());
                std::thread::spawn(move || smol::block_on(shared.run(finished.recv())))
            })
            .collect();
        let (spawner, _stop, driver) = driven();
        shared.spawn(driver).detach();
        for _ in 0..16 {
            woken_in_order(&spawner);
        }
        drop(done);
        for thread in threads {
            let _ = thread.join();
        }
    }
}
