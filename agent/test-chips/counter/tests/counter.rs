//! The counter's handlers, run in memory by plain `cargo test`.

use counter::{Counter, CounterError, msg};
use vos_chip::context::CallError;
use vos_chip::testing::Agent;

#[test]
fn it_counts_until_it_would_overflow() {
    let mut agent = Agent::default();
    let counter = agent.install::<Counter>();
    assert_eq!(agent.call(counter, msg::Increment { by: 2 }), Ok(2));
    let over = agent.call(counter, msg::Increment { by: u64::MAX });
    assert_eq!(over, Err(CallError::Failed(CounterError::Overflow)));
    assert_eq!(agent.call(counter, msg::Value {}), Ok(2));
}
