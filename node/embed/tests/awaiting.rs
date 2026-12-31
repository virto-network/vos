//! The handles awaited, on a multi-threaded tokio runtime and on smol: the
//! crate starts neither, and needs nothing of either.

use std::time::Duration;

use vos_embed::{Agent, Chip, Device, Error, Pending, Schema, Workflow};
use vos_testkit::programs;

const LONG: Duration = Duration::from_secs(60);

/// Every handle crosses threads, and outlives what gave it.
#[test]
fn a_handle_is_any_tasks() {
    fn any_tasks<T: Send + 'static>() {}
    any_tasks::<Pending<Device>>();
    any_tasks::<Pending<Vec<Agent>>>();
    any_tasks::<Pending<Chip>>();
    any_tasks::<Pending<Schema>>();
    any_tasks::<Pending<Workflow>>();
    any_tasks::<Pending<u64>>();
}

/// An app's use of a device, awaited from first to last.
async fn uses(dir: std::path::PathBuf) -> Result<(), Error> {
    let kernel = programs::program_package("vos-agent");
    let device = Device::open(&dir, &kernel).await?;
    let agent = device.create().await?;
    let counter = agent.install(&programs::package("counter")).await?;
    let shop = agent.install(&programs::package("shop")).await?;
    // Asked together, answered in turn.
    let calls: Vec<Pending<u64>> = (0..10).map(|_| counter.call("increment", &1u64)).collect();
    // A workflow sleeps while the calls go on.
    let nap = shop.start("nap", &500u64);
    let last = counter.call::<_, u64>("increment", &1u64);
    let woke = nap.await?.result::<u64>();
    for (call, count) in calls.into_iter().zip(1u64..) {
        assert_eq!(call.await?, count);
    }
    assert_eq!(last.await?, 11);
    assert!(woke.await.is_ok());
    assert_eq!(counter.query::<_, u64>("value", &()).await?, 11);
    let file = agent.export(Vec::new()).await?;
    agent.delete().await?;
    let agent = device.import(std::io::Cursor::new(file)).await?;
    assert_eq!(agent.chips().await?.len(), 2);
    let sleeping = agent.chips().await?[1].start("nap", &3_600_000u64).await?;
    let result = sleeping.result::<u64>();
    device.close().await?;
    assert_eq!(result.await, Err(Error::Closed));
    // The directory is free.
    let device = Device::open(&dir, &kernel).await?;
    assert_eq!(device.agents().await?.len(), 1);
    device.close().await
}

fn tokio() -> tokio::runtime::Runtime {
    let mut runtime = tokio::runtime::Builder::new_multi_thread();
    runtime.worker_threads(2).enable_time().build().unwrap()
}

#[test]
fn handles_are_awaited_on_tokio() {
    let dir = tempfile::tempdir().unwrap();
    let runtime = tokio();
    // Spawned, so the handles cross its threads.
    let used = runtime.spawn(uses(dir.path().to_path_buf()));
    let used = runtime.block_on(async { tokio::time::timeout(LONG, used).await });
    assert_eq!(used.expect("in time").unwrap(), Ok(()));
}

#[test]
fn handles_are_awaited_on_smol() {
    let dir = tempfile::tempdir().unwrap();
    let used = smol::spawn(uses(dir.path().to_path_buf()));
    assert_eq!(smol::block_on(used), Ok(()));
}

/// A thread that drives a runtime may wait for a handle and drop a device:
/// that blocks it, and ends.
#[test]
fn a_runtimes_one_thread_may_wait() {
    async fn waits(dir: std::path::PathBuf) -> Result<(), Error> {
        let kernel = programs::program_package("vos-agent");
        let device = Device::open(&dir, &kernel).wait()?;
        let agent = device.create().await?;
        let counter = agent.install(&programs::package("counter")).wait()?;
        let mut call = counter.call::<_, u64>("increment", &1u64);
        assert_eq!(call.wait_for(LONG)?, Some(1));
        let left = counter.call::<_, u64>("increment", &1u64);
        drop(device);
        // Answered before the device closed, or not.
        assert!(matches!(left.await, Ok(2) | Err(Error::Closed)));
        Device::open(&dir, &kernel).wait()?.close().wait()
    }
    let dir = tempfile::tempdir().unwrap();
    let mut runtime = tokio::runtime::Builder::new_current_thread();
    let runtime = runtime.enable_time().build().unwrap();
    assert_eq!(runtime.block_on(waits(dir.path().to_path_buf())), Ok(()));
    let dir = tempfile::tempdir().unwrap();
    assert_eq!(smol::block_on(waits(dir.path().to_path_buf())), Ok(()));
}

/// A runtime's timeout stops the wait and nothing else: the calls run.
#[test]
fn a_timeout_takes_no_call_back() {
    let dir = tempfile::tempdir().unwrap();
    let kernel = programs::program_package("vos-agent");
    tokio().block_on(async {
        let device = Device::open(dir.path(), &kernel).await.unwrap();
        let agent = device.create().await.unwrap();
        let installing = agent.install(&programs::package("counter"));
        let counter = installing.await.unwrap();
        for _ in 0..10 {
            let call = counter.call::<_, u64>("increment", &1u64);
            let _ = tokio::time::timeout(Duration::ZERO, call).await;
        }
        assert_eq!(counter.call::<_, u64>("increment", &1u64).await, Ok(11));
        device.close().await.unwrap();
    });
}
