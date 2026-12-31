//! What waits holds no thread. Alone in its process, whose threads it counts.

use vos_embed::{Device, Error, Pending};
use vos_testkit::programs;

fn threads() -> usize {
    std::fs::read_dir("/proc/self/task").unwrap().count()
}

#[test]
fn thousands_of_operations_take_no_thread() {
    const MANY: u64 = 3_000;
    let dir = tempfile::tempdir().unwrap();
    let kernel = programs::program_package("vos-agent");
    let device = Device::open(dir.path(), &kernel).wait().unwrap();
    let agent = device.create().wait().unwrap();
    let counter = agent.install(&programs::package("counter")).wait().unwrap();
    let shop = agent.install(&programs::package("shop")).wait().unwrap();
    let nap = shop.start("nap", &3_600_000u64).wait().unwrap();
    assert_eq!(counter.call::<_, u64>("increment", &1u64).wait(), Ok(1));
    let before = threads();
    let calls: Vec<Pending<u64>> = (0..MANY)
        .map(|_| counter.call("increment", &1u64))
        .collect();
    let queries: Vec<Pending<u64>> = (0..MANY).map(|_| counter.query("value", &())).collect();
    let results: Vec<Pending<u64>> = (0..200).map(|_| nap.result()).collect();
    assert!(agent.status().unanswered > 0);
    let mut most = threads();
    let mut calls = calls.into_iter().zip(2..);
    for (call, count) in calls.by_ref().take(300) {
        assert_eq!(call.wait(), Ok(count));
        most = most.max(threads());
    }
    for query in queries {
        assert!(query.wait().is_ok());
        most = most.max(threads());
    }
    device.close().wait().unwrap();
    // The rest were answered before, in turn, or are not.
    let mut closed = false;
    for (call, count) in calls {
        let came_to = call.wait();
        closed |= came_to == Err(Error::Closed);
        let expected = if closed {
            Err(Error::Closed)
        } else {
            Ok(count)
        };
        assert_eq!(came_to, expected);
    }
    for result in results {
        assert_eq!(result.wait(), Err(Error::Closed));
    }
    assert_eq!(most, before, "operations took threads");
}
