//! The agent in memory a chip's own tests run in (`vos_chip::testing`)
//! answers as one that runs the chip's program does.

use std::fmt::Debug;
use std::panic::{AssertUnwindSafe, catch_unwind};

use caller::Caller;
use counter::Counter;
use ledger::Ledger;
use vos_agent_abi::abi::{Failure, Rows, cap};
use vos_agent_abi::ids::{AgentId, InstanceId, MethodId, Principal};
use vos_agent_abi::keys::Transform;
use vos_agent_abi::message::Body;
use vos_agent_abi::result::{Outcome, Outgoing};
use vos_chip::context::{CallError, Method, Ref};
use vos_chip::testing::Agent;
use vos_testkit::Random;
use vos_testkit::model::{Model, decode};
use vos_testkit::programs::{chip, kernel, method};

const ALICE: Principal = Principal::Client([1; 32]);
const MINTER: Principal = Principal::Client([2; 32]);

/// One agent of each, with the same chips installed.
struct Both {
    program: Model,
    memory: Agent,
    counter: Ref<Counter>,
    ledger: Ref<Ledger>,
    caller: Ref<Caller>,
}

impl Both {
    fn new() -> Self {
        let mut memory = Agent::default();
        let (counter, ledger, caller) = (memory.install(), memory.install(), memory.install());
        memory.grant(MINTER, "minter");
        let mut program = Model::new(Agent::ID);
        let elf = chip("ledger");
        let checksum = kernel("ledger", "checksum");
        let kernels = [(method(&elf, "checksum"), checksum.as_slice())];
        program
            .install(counter.instance, &chip("counter"), &[], &[])
            .unwrap();
        program
            .install(ledger.instance, &elf, &kernels, &[("minter", 1)])
            .unwrap();
        program
            .install(caller.instance, &chip("caller"), &[], &[])
            .unwrap();
        program.set_role(MINTER, Some(1));
        Self {
            program,
            memory,
            counter,
            ledger,
            caller,
        }
    }

    /// Both answer `message` alike, and send the same messages.
    fn call<M>(&mut self, caller: Principal, to: Ref<M::Chip>, message: M)
    where
        M: Method<Reply: Debug + PartialEq, Error: Debug + PartialEq>,
    {
        let step = self
            .program
            .command(caller, to.instance, M::ID, &message.encode());
        let answer = match step.outcome {
            Outcome::Done(reply) => Ok(decode(&reply).expect("a reply")),
            Outcome::Failed { code, detail } => Err(match code {
                Failure::Handler => CallError::Failed(decode(&detail).expect("an error")),
                Failure::Forbidden => CallError::Forbidden,
                other => panic!("{} failed its step: {other:?}", M::NAME),
            }),
            Outcome::Started(_) => unreachable!("a handler starts no workflow"),
        };
        self.memory.caller = caller;
        assert_eq!(self.memory.call(to, message), answer, "{}", M::NAME);
        let sent: Vec<_> = step.messages.into_iter().map(call).collect();
        let kept = self.memory.take_sent().into_iter();
        let kept: Vec<_> = kept
            .map(|sent| (sent.agent, sent.instance, sent.method, sent.arguments))
            .collect();
        assert_eq!(kept, sent, "{}", M::NAME);
    }
}

/// A message, as the agent it goes to, the instance, the method and its
/// arguments.
fn call(message: Outgoing) -> (AgentId, InstanceId, MethodId, Vec<u8>) {
    let Body::Call {
        instance,
        method,
        arguments,
        awaiting: None,
    } = message.body
    else {
        panic!("a handler sends calls alone")
    };
    (message.to, instance, method, arguments)
}

/// Up to three bytes, each the least, the most or between.
fn key(draws: &mut Random) -> Vec<u8> {
    let len = draws.below(4);
    (0..len)
        .map(|_| [0, 1, 0xff][draws.below(3) as usize])
        .collect()
}

fn rows(draws: &mut Random) -> u64 {
    let transform = [Transform::Hashed, Transform::Ordered][draws.below(2) as usize];
    let tag = 7;
    match draws.below(2) {
        0 => Rows::Table { tag, transform },
        _ => Rows::Committed { tag, transform },
    }
    .register()
}

#[test]
fn it_answers_as_a_chips_program_does() {
    for seed in 0..12 {
        let draws = &mut Random::new(seed);
        let mut both = Both::new();
        let (counter, ledger, caller) = (both.counter, both.ledger, both.caller);
        for _ in 0..80 {
            let who = [ALICE, MINTER][draws.below(2) as usize];
            let (from, to, amount) = (draws.below(3), draws.below(3), draws.below(9));
            match draws.below(14) {
                0 | 1 => both.call(who, ledger, ledger::msg::Mint { to, amount }),
                2 => both.call(who, ledger, ledger::msg::Transfer { from, to, amount }),
                3 => both.call(who, ledger, ledger::msg::Holders {}),
                4 => both.call(who, ledger, ledger::msg::Whoami {}),
                5 => both.call(who, ledger, ledger::msg::NotifyThenFail { agent: 9 }),
                6 => {
                    let ledger = ledger.instance.0;
                    let pay = caller::msg::Pay {
                        ledger,
                        from,
                        to,
                        amount,
                    };
                    both.call(who, caller, pay);
                    both.call(who, caller, caller::msg::Ask { ledger });
                    both.call(who, caller, caller::msg::Relay { ledger });
                }
                7 => {
                    let by = if amount == 0 { u64::MAX } else { amount };
                    both.call(who, counter, counter::msg::Increment { by });
                }
                8 => {
                    let forward = counter::msg::Forward {
                        agent: AgentId(5).0,
                        instance: 1,
                        by: amount,
                    };
                    both.call(who, counter, forward);
                }
                9 | 10 => {
                    let put_and_scan = counter::msg::PutAndScan {
                        rows: rows(draws),
                        keys: (0..draws.below(4)).map(|_| key(draws)).collect(),
                        after: (draws.below(2) == 0).then(|| key(draws)),
                    };
                    both.call(who, counter, put_and_scan);
                }
                11 => {
                    let store = counter::msg::Store {
                        rows: rows(draws),
                        key: key(draws),
                        size: draws.below(300) as u32,
                    };
                    both.call(who, counter, store);
                    // Of a capacity its rows fill, or the first alone does.
                    let scan = counter::msg::ScanRows {
                        rows: rows(draws),
                        after: (draws.below(2) == 0).then(|| key(draws)),
                        capacity: draws.below(400) as u32,
                    };
                    both.call(who, counter, scan);
                }
                12 => {
                    let write = |draws: &mut Random| {
                        let value = draws.below(3);
                        (draws.below(300), (value > 0).then_some(value))
                    };
                    let writes = (0..5).map(|_| write(draws)).collect();
                    both.call(who, counter, counter::msg::SetEntries { writes });
                    let after = (amount > 4).then(|| draws.below(300));
                    both.call(who, counter, counter::msg::Entries { after });
                }
                _ => {
                    both.program.time += amount;
                    both.memory.now = both.program.time;
                }
            }
        }
    }
}

/// What fails a step in an agent panics in the one in memory.
#[test]
fn it_panics_where_a_step_fails() {
    fn fails<M: Method>(to: impl Fn(&Both) -> Ref<M::Chip>, message: M, code: Failure) {
        let mut both = Both::new();
        let to = to(&both);
        let step = both
            .program
            .command(ALICE, to.instance, M::ID, &message.encode());
        assert_eq!(step.outcome, Outcome::failed(code), "{}", M::NAME);
        let memory = catch_unwind(AssertUnwindSafe(|| both.memory.call(to, message)));
        assert!(memory.is_err(), "{}", M::NAME);
    }
    let table = Rows::Table {
        tag: 7,
        transform: Transform::Ordered,
    }
    .register();
    let store = |rows, key: usize, size: usize| counter::msg::Store {
        rows,
        key: vec![1; key],
        size: size as u32,
    };
    let counter = |both: &Both| both.counter;
    fails(counter, counter::msg::Sneaky {}, Failure::Trapped);
    fails(counter, store(table, 1, cap::VALUE + 1), Failure::Cap);
    fails(counter, store(table, cap::ORDERED_KEY + 1, 1), Failure::Cap);
    fails(counter, store(9 << 40, 1, 1), Failure::Trapped);
    let len = cap::REPLY as u32;
    fails(counter, counter::msg::Large { len }, Failure::Cap);
    let count = cap::MESSAGES as u32 + 1;
    fails(counter, counter::msg::Spam { count }, Failure::Cap);
    let fill = counter::msg::Fill {
        rows: (cap::STEP_WRITES / cap::VALUE) as u32 + 1,
        size: cap::VALUE as u32 - 4,
    };
    fails(counter, fill, Failure::Cap);
    // The caller at instance 3 calls itself.
    let hop = caller::msg::Hop {
        next: 3,
        remaining: 1,
    };
    fails(|both| both.caller, hop, Failure::Cycle);
}
