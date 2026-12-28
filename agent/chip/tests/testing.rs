//! Chips run in the test's own agent (`vos_chip::testing`): what it keeps,
//! admits and refuses. `vos-testkit`'s `memory` holds it to an agent that
//! runs the chips' programs.

use vos_agent_abi::SpaceId;
use vos_chip::abi::Rows;
use vos_chip::context::{Message, Never};
use vos_chip::ids::MethodId;
use vos_chip::keys;
use vos_chip::prelude::*;
use vos_chip::served::Served;
use vos_chip::table::{ServedMap, Tag};
use vos_chip::testing::Agent;

mod till {
    use vos_chip::prelude::*;

    #[derive(Clone, Copy, Debug, PartialEq, Eq, Encode, Decode)]
    pub enum TillError {
        #[codec(index = 0)]
        Short,
    }

    #[chip]
    pub struct Till {
        pub total: Datum<u64>,
        pub sales: Table<u64, String, Ordered>,
    }

    #[messages]
    impl Till {
        /// Record a sale at the time it is made, and tell `agent`'s till.
        #[msg]
        pub async fn sell(&mut self, ctx: &mut Command<Self>, amount: u64, what: String) -> u64 {
            let total = self.total.get_or_default() + amount;
            self.total.set(&total);
            self.sales.insert(&ctx.now(), &what);
            ctx.send(AgentId(9), Ref::<Till>::new(InstanceId(1)), msg::Total {});
            total
        }

        /// Take `amount` out, written before it is checked.
        #[msg]
        pub async fn take(&mut self, amount: u64) -> Result<u64, TillError> {
            let total = self.total.get_or_default();
            self.total.set(&0);
            let left = total.checked_sub(amount).ok_or(TillError::Short)?;
            self.total.set(&left);
            Ok(left)
        }

        #[msg(role = "manager")]
        pub async fn clear(&mut self) {
            self.total.clear();
        }

        /// Empty the till, for whoever proves an owner digest: the digest.
        #[msg(credential = Owner)]
        pub async fn owner(&mut self, owner: ProvenOwner) -> [u8; 32] {
            self.total.clear();
            owner.digest()
        }

        /// Rate the shop, once a member, which `stars` of 0 fails.
        #[msg(credential = Auth("rate"), once)]
        pub async fn rate(
            &mut self,
            _nullifier: ProvenNullifier,
            stars: u8,
        ) -> Result<(), TillError> {
            (stars > 0).then_some(()).ok_or(TillError::Short)
        }

        #[msg]
        pub async fn total(&self) -> u64 {
            self.total.get_or_default()
        }

        #[msg]
        pub async fn drawn(&self, ctx: &Query<Self>) -> ([u8; 32], [u8; 32]) {
            (ctx.random(), ctx.random())
        }

        /// A value past its cap.
        #[msg]
        pub async fn overfill(&mut self) {
            self.sales.insert(&0, &"x".repeat(vos_chip::cap::VALUE));
        }
    }
}

mod desk {
    use super::till::{self, Till, TillError};
    use vos_chip::prelude::*;

    #[chip]
    pub struct Desk {
        asked: Datum<u64>,
    }

    #[messages]
    impl Desk {
        /// Take `amounts` out of the till at `till`, each taken or not.
        #[msg]
        pub async fn drain(
            &mut self,
            ctx: &mut Command<Self>,
            till: u32,
            amounts: Vec<u64>,
        ) -> Vec<bool> {
            let till = Ref::<Till>::new(InstanceId(till));
            let mut taken = Vec::new();
            for amount in amounts {
                self.asked.set(&(self.asked.get_or_default() + 1));
                let result = ctx.call(till, till::msg::Take { amount }).await;
                assert!(matches!(
                    result,
                    Ok(_) | Err(CallError::Failed(TillError::Short))
                ));
                taken.push(result.is_ok());
            }
            taken
        }

        #[msg]
        pub async fn clear(&mut self, ctx: &mut Command<Self>, till: u32) -> bool {
            let till = Ref::<Till>::new(InstanceId(till));
            ctx.call(till, till::msg::Clear {}).await == Err(CallError::Forbidden)
        }

        /// For an owner, call the till's method of the same guard: whether
        /// it was refused.
        #[msg(credential = Owner)]
        pub async fn empty(
            &mut self,
            ctx: &mut Command<Self>,
            _owner: ProvenOwner,
            till: u32,
        ) -> bool {
            let till = Ref::<Till>::new(InstanceId(till));
            ctx.call(till, till::msg::Owner {}).await == Err(CallError::Forbidden)
        }
    }
}

/// [`Till`]'s rows, each value of one more field.
#[chip]
struct Longer {
    total: Datum<(u64, u64)>,
    sales: Table<u64, (String, u8), Ordered>,
}

/// [`Till`]'s rows, each value of too few bytes.
#[chip]
struct Shorter {
    total: Datum<u8>,
    sales: Table<u64, u8, Ordered>,
}

/// A chip that holds its tables in groups.
mod shop {
    use vos_chip::prelude::*;

    #[derive(Tables)]
    pub struct Orders {
        pub open: Table<u64, String, Ordered>,
        #[table(name = "orders_paid")]
        pub paid: Datum<u64>,
    }

    #[derive(Tables)]
    pub struct Staff {
        pub names: Table<u32, String>,
    }

    #[chip]
    pub struct Shop {
        pub total: Datum<u64>,
        #[tables]
        pub orders: Orders,
        #[tables]
        pub staff: Staff,
    }

    #[messages]
    impl Shop {
        #[msg]
        pub async fn order(&mut self, what: String) -> u64 {
            let number = self.total.update(|total| {
                *total += 1;
                *total
            });
            self.orders.open.insert(&number, &what);
            number
        }

        /// Pay order `number`, written before its clerk is known.
        #[msg]
        pub async fn pay(&mut self, number: u64, clerk: u32) -> Result<String, ()> {
            let what = self.orders.open.get(&number).ok_or(())?;
            self.orders.open.remove(&number);
            self.orders.paid.update(|paid| *paid += 1);
            self.staff.names.get(&clerk).ok_or(())?;
            Ok(what)
        }

        #[msg]
        pub async fn open(&self) -> Vec<(u64, String)> {
            self.orders.open.iter().collect()
        }
    }

    /// The same tables, in no group.
    #[chip]
    pub struct Flat {
        pub total: Datum<u64>,
        pub open: Table<u64, String, Ordered>,
        pub orders_paid: Datum<u64>,
        pub names: Table<u32, String>,
    }
}

use desk::Desk;
use shop::{Flat, Shop};
use till::{Till, TillError};

fn sale(amount: u64) -> till::msg::Sell {
    till::msg::Sell {
        amount,
        what: format!("sale of {amount}"),
    }
}

#[test]
fn a_chip_keeps_its_rows_and_its_messages() {
    let mut agent = Agent::default();
    let till = agent.install::<Till>();
    for (now, amount, total) in [(300, 5, 5), (2, 7, 12), (70_000, 1, 13)] {
        agent.now = now;
        assert_eq!(agent.call(till, sale(amount)), Ok(total));
    }
    let sales = agent.read(till, |till| till.sales.iter().collect::<Vec<_>>());
    let expected = [(2, "sale of 7"), (300, "sale of 5"), (70_000, "sale of 1")];
    assert_eq!(sales, expected.map(|(at, what)| (at, what.to_string())));

    let sent = agent.take_sent();
    assert_eq!(sent.len(), 3);
    assert_eq!(sent[0].agent, AgentId(9));
    assert_eq!(sent[0].method, till::msg::Total::ID);
    assert!(sent[0].message::<till::msg::Total>().is_some());
    assert!(sent[0].message::<till::msg::Sell>().is_none());
    assert_eq!(agent.take_sent(), []);
}

#[test]
fn a_chip_keeps_its_groups_rows() {
    let mut agent = Agent::default();
    let shop = agent.install::<Shop>();
    let order = |what: &str| shop::msg::Order { what: what.into() };
    assert_eq!(agent.call(shop, order("tea")), Ok(1));
    assert_eq!(agent.call(shop, order("cake")), Ok(2));

    let pay = shop::msg::Pay {
        number: 1,
        clerk: 7,
    };
    let refused = Err(CallError::Failed(()));
    assert_eq!(agent.call(shop, pay.clone()), refused);
    agent.update(shop, |shop| shop.staff.names.insert(&7, &"Ana".into()));
    assert_eq!(agent.call(shop, pay), Ok("tea".into()));
    let left = vec![(2, "cake".to_string())];
    assert_eq!(agent.call(shop, shop::msg::Open {}), Ok(left.clone()));

    // A group is in no row's key: a chip of the same tables in no group
    // reads them all.
    agent.read(Ref::<Flat>::new(shop.instance), |flat| {
        assert_eq!(flat.total.get(), Some(2));
        assert_eq!(flat.open.iter().collect::<Vec<_>>(), left);
        assert_eq!(flat.orders_paid.get(), Some(1));
        assert_eq!(flat.names.get(&7), Some("Ana".into()));
    });
}

#[test]
fn a_test_sets_a_chips_state_up() {
    let mut agent = Agent::default();
    let (till, other) = (agent.install::<Till>(), agent.install::<Till>());
    agent.update(till, |till| till.sales.insert(&1, &"a".to_string()));
    let sales = |till: &Till| till.sales.iter().count();
    assert_eq!(agent.read(till, sales), 1);
    assert_eq!(agent.read(other, sales), 0);
}

#[test]
fn an_error_takes_back_its_calls_writes_alone() {
    let mut agent = Agent::default();
    let (till, desk) = (agent.install::<Till>(), agent.install::<Desk>());
    agent.call(till, sale(10)).unwrap();
    let short = agent.call(till, till::msg::Take { amount: 11 });
    assert_eq!(short, Err(CallError::Failed(TillError::Short)));
    assert_eq!(agent.call(till, till::msg::Total {}), Ok(10));

    let drain = desk::msg::Drain {
        till: till.instance.0,
        amounts: vec![4, 7, 6],
    };
    assert_eq!(agent.call(desk, drain), Ok(vec![true, false, true]));
    assert_eq!(agent.call(till, till::msg::Total {}), Ok(0));
}

/// An answer is one value of the method's type and no more: read as a type
/// whose encoding is a prefix of it, it does not decode.
#[test]
fn an_answer_with_bytes_left_over_is_undecodable() {
    #[derive(Encode)]
    struct Narrow;
    impl Message for Narrow {
        type Chip = Till;
        const ID: MethodId = till::msg::Total::ID;
        const NAME: &'static str = "total";
    }
    impl vos_chip::context::Method for Narrow {
        type Reply = u32;
        type Error = Never;
    }
    let mut agent = Agent::default();
    let till = agent.install::<Till>();
    agent.call(till, sale(10)).unwrap();
    assert_eq!(agent.call(till, Narrow), Err(CallError::Undecodable));
    assert_eq!(agent.call(till, till::msg::Total {}), Ok(10));
}

#[test]
fn a_method_runs_for_those_it_admits() {
    let mut agent = Agent::default();
    let (till, desk) = (agent.install::<Till>(), agent.install::<Desk>());
    let manager = Principal::Client([7; 32]);
    agent.grant(manager, "manager");
    let refused = Err(CallError::Forbidden);
    assert_eq!(agent.call(till, till::msg::Clear {}), refused);
    agent.caller = manager;
    assert_eq!(agent.call(till, till::msg::Clear {}), Ok(()));
    // The desk calls as itself, whoever called it.
    let clear = desk::msg::Clear {
        till: till.instance.0,
    };
    assert_eq!(agent.call(desk, clear), Ok(true));

    assert_eq!(
        agent.call(till, till::msg::Owner {}),
        Err(CallError::Forbidden)
    );
    agent.caller = Principal::Owner([3; 32]);
    assert_eq!(agent.call(till, till::msg::Owner {}), Ok([3; 32]));
    // An owner's proof is of the methods that ask one alone.
    assert_eq!(
        agent.call(till, till::msg::Total {}),
        Err(CallError::Forbidden)
    );
}

/// A chip an owner's proof reached calls as itself: it passes no guard on
/// the proof made to it, and the method it calls does not run.
#[test]
fn a_chip_passes_no_guard_on_its_callers_proof() {
    let mut agent = Agent::default();
    let (till, desk) = (agent.install::<Till>(), agent.install::<Desk>());
    agent.call(till, sale(10)).unwrap();
    let total = |till: &Till| till.total.get();
    agent.caller = Principal::Owner([3; 32]);
    let empty = desk::msg::Empty {
        till: till.instance.0,
    };
    assert_eq!(agent.call(desk, empty), Ok(true));
    assert_eq!(agent.read(till, total), Some(10));
    // The owner's own call runs it.
    assert_eq!(agent.call(till, till::msg::Owner {}), Ok([3; 32]));
    assert_eq!(agent.read(till, total), None);
}

/// A proven digest is made of a caller that proved one of its kind alone.
#[test]
fn a_proven_digest_is_its_callers() {
    let mut agent = Agent::default();
    let till = agent.install::<Till>();
    let client = Principal::Client([1; 32]);
    let owner = Principal::Owner([2; 32]);
    let member = Principal::Anonymous {
        scope: [3; 32],
        nullifier: [4; 32],
    };
    for (caller, owns, names) in [
        (client, None, None),
        (owner, Some([2; 32]), None),
        (member, None, Some([4; 32])),
    ] {
        agent.caller = caller;
        let mut made = |make: fn() -> [u8; 32]| {
            let read = std::panic::AssertUnwindSafe(|| agent.read(till, |_| make()));
            std::panic::catch_unwind(read).ok()
        };
        assert_eq!(made(|| ProvenOwner::of_caller().digest()), owns);
        assert_eq!(made(|| ProvenNullifier::of_caller().digest()), names);
    }
}

#[test]
fn a_once_guard_admits_a_nullifier_once_it_ran() {
    let mut agent = Agent::default();
    let till = agent.install::<Till>();
    let member = |scope, nullifier| Principal::Anonymous {
        scope: [scope; 32],
        nullifier: [nullifier; 32],
    };
    let mut rate = |caller, stars| {
        agent.caller = caller;
        agent.call(till, till::msg::Rate { stars })
    };
    let failed = Err(CallError::Failed(TillError::Short));
    assert_eq!(rate(member(1, 1), 0), failed);
    assert_eq!(rate(member(1, 1), 5), Ok(()));
    assert_eq!(rate(member(1, 1), 4), Err(CallError::Forbidden));
    assert_eq!(rate(member(1, 2), 4), Ok(()));
    assert_eq!(rate(member(2, 1), 4), Ok(()));
}

#[test]
fn a_role_is_given_and_taken() {
    let mut agent = Agent::default();
    let till = agent.install::<Till>();
    agent.grant(agent.caller, "manager");
    assert_eq!(agent.call(till, till::msg::Clear {}), Ok(()));
    let caller = agent.caller;
    agent.revoke(&caller);
    let refused = Err(CallError::Forbidden);
    assert_eq!(agent.call(till, till::msg::Clear {}), refused);
}

#[test]
fn each_draw_is_its_own() {
    let mut agent = Agent::default();
    let till = agent.install::<Till>();
    let (a, b) = agent.call(till, till::msg::Drawn {}).unwrap();
    let (c, _) = agent.call(till, till::msg::Drawn {}).unwrap();
    assert!(a != b && b != c && a != c);
}

#[test]
#[should_panic(expected = "a value past its cap")]
fn what_fails_a_step_fails_the_test() {
    let mut agent = Agent::default();
    let till = agent.install::<Till>();
    let _ = agent.call(till, till::msg::Overfill {});
}

#[test]
#[should_panic(expected = "Put from a Query")]
fn a_query_writes_nothing() {
    let mut agent = Agent::default();
    let till = agent.install::<Till>();
    // Through the raw operations, which the macros' types keep a query from.
    agent.read(till, |_| {
        vos_chip::host::put(vos_chip::abi::Rows::Struct, &[], &[1]);
    });
}

#[test]
#[should_panic(expected = "a handler runs in a `vos_chip::testing::Agent`")]
fn a_handler_outside_an_agent_says_where_it_runs() {
    vos_chip::state::load::<Till>().sales.get(&1);
}

#[test]
fn a_step_that_panics_changes_nothing() {
    let mut agent = Agent::default();
    let (till, desk) = (agent.install::<Till>(), agent.install::<Desk>());
    agent.call(till, sale(10)).unwrap();
    // The first take is made before the instance no chip is at is called.
    let step = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        agent.update(till, |till| till.sales.remove(&0));
        agent.update(desk, |_| {
            let _ = vos_chip::host::call(till.instance.0, till::msg::Take::ID.0, &4u64.encode());
            let _ = vos_chip::host::call(9, till::msg::Take::ID.0, &[]);
        });
    }));
    assert!(step.is_err());
    assert_eq!(agent.call(till, till::msg::Total {}), Ok(10));
}

/// Which reads of the row a chip keeps at `total`, and of the one in `sales`
/// at 1, end: `get`, `update`, `first` and a scan.
fn reads(agent: &mut Agent, till: Ref<Till>) -> [bool; 6] {
    let reads: [fn(&mut Till); 6] = [
        |till| _ = till.total.get(),
        |till| till.total.update(|total| *total += 1),
        |till| _ = till.sales.get(&1),
        |till| _ = till.sales.update(&1, |what| what.push('!')),
        |till| _ = till.sales.first(),
        |till| _ = till.sales.iter().count(),
    ];
    reads.map(|read| {
        let step = std::panic::AssertUnwindSafe(|| agent.update(till, read));
        std::panic::catch_unwind(step).is_ok()
    })
}

/// A chip's rows outlive the program that wrote them, and the next one may
/// give them other types.
#[test]
fn a_row_of_too_few_bytes_fails_every_read_of_it() {
    let mut agent = Agent::default();
    let till = agent.install::<Till>();
    agent.update(Ref::<Shorter>::new(till.instance), |chip| {
        chip.total.set(&1);
        chip.sales.insert(&1, &1);
    });
    assert_eq!(reads(&mut agent, till), [false; 6]);
    // Whether a row is there, and its removal, read no value.
    let there = agent.update(till, |till| {
        let there = (till.total.is_set(), till.sales.contains(&1));
        till.total.clear();
        till.sales.remove(&1);
        there
    });
    assert_eq!(there, (true, true));
    assert_eq!(reads(&mut agent, till), [true; 6]);
}

#[test]
fn a_row_with_bytes_left_over_fails_every_read_of_it() {
    let mut agent = Agent::default();
    let till = agent.install::<Till>();
    agent.update(Ref::<Longer>::new(till.instance), |chip| {
        chip.total.set(&(1, 0));
        chip.sales.insert(&1, &("a coat".into(), 0));
    });
    assert_eq!(reads(&mut agent, till), [false; 6]);
}

/// A kernel's read of a committed row, served at a window's cut.
#[test]
fn a_served_row_its_type_does_not_decode_is_not_absent() {
    let tag = Tag(7);
    let rows = Rows::Committed {
        tag: tag.0,
        transform: keys::Transform::Ordered,
    };
    let row = |key: u64| keys::row(InstanceId(1), rows, &key.to_be_bytes()).unwrap();
    let kept = |bytes: &[u8]| Some(([0; 16], bytes.to_vec()));
    let served: &'static Served = Box::leak(Box::new(Served {
        space: SpaceId([0; 32]),
        window: 1,
        agent: AgentId(1),
        instance: InstanceId(1),
        agent_root: [0; 32],
        rep_root: [0; 32],
        rep_salt: [0; 16],
        space_path: Vec::new(),
        rows: vec![
            (row(1), kept(&5u64.encode())),
            (row(2), None),
            (row(3), kept(&[5])),
            (row(4), kept(&(5u64, 0u8).encode())),
        ],
        rows_proof: Vec::new(),
    }));
    let map = ServedMap::<u64, u64, Ordered>::bound(tag, served);
    assert_eq!((map.get(&1), map.get(&2)), (Some(5), None));
    for key in [3, 4] {
        assert!(map.contains(&key));
        assert!(std::panic::catch_unwind(|| map.get(&key)).is_err(), "{key}");
    }
}

#[test]
fn one_agents_step_reads_anothers() {
    let (mut one, mut other) = (Agent::default(), Agent::default());
    let (till, far) = (one.install::<Till>(), other.install::<Till>());
    other.call(far, sale(3)).unwrap();
    let sum = one.update(till, |till| {
        let count = other.read(far, |far| far.sales.iter().count());
        till.sales.insert(&1, &count.to_string());
        till.sales.iter().count() + count
    });
    assert_eq!(sum, 2);
}

#[test]
fn an_update_changes_a_row_there_is() {
    let mut agent = Agent::default();
    let till = agent.install::<Till>();
    agent.call(till, sale(3)).unwrap();
    agent.update(till, |till| {
        let double = |total: &mut u64| core::mem::replace(total, 6);
        assert_eq!(till.total.update(double), 3);
        assert_eq!(till.sales.update(&0, |what| what.pop()), Some(Some('3')));
        assert_eq!(till.sales.update(&1, |what| what.pop()), None);
        assert!(!till.sales.contains(&1));
    });
    assert_eq!(agent.call(till, till::msg::Total {}), Ok(6));
}
