//! The message types `#[messages]` makes: their fields', replies' and
//! errors' types are those the handlers name, resolved where they are
//! written.

use vos_chip::context::{Message, Method, WorkflowMethod};
use vos_chip::prelude::*;

#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
pub struct Limit(pub u64);

mod bank {
    use vos_chip::prelude::*;

    /// What `transfer` takes, named as its message is.
    #[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
    pub struct Transfer {
        pub to: u32,
        pub amount: u64,
    }

    /// What `held` replies, named as its message is.
    #[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
    pub struct Held {
        pub amount: u64,
    }

    /// Why `transfer` fails, named as the message of `short` is.
    #[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
    pub enum Short {
        #[codec(index = 0)]
        By(u64),
    }

    #[chip]
    pub struct Bank {
        total: Datum<u64>,
    }

    impl Bank {
        const PAIR: usize = 2;
    }

    #[messages(module = "messages")]
    impl Bank {
        #[msg]
        pub async fn transfer(&mut self, all: Vec<Transfer>) -> Result<Held, Short> {
            let amount = all.iter().map(|transfer| transfer.amount).sum();
            self.total.set(&amount);
            Ok(Held { amount })
        }

        #[msg]
        pub async fn held(&self, owners: [u8; Self::PAIR]) -> Option<Held> {
            let _ = owners;
            None
        }

        #[msg]
        pub async fn limit(&self, limit: super::Limit) -> self::Held {
            Held { amount: limit.0 }
        }

        #[workflow]
        pub async fn short(first: (Transfer, u8)) -> Result<Vec<Held>, Short> {
            Err(Short::By(first.0.amount))
        }
    }
}

use bank::messages;

/// Compiles when `M` replies with `Reply` and fails with `Error`.
fn answers<M: Method<Reply = Reply, Error = Error>, Reply, Error>(_: &M) {}

fn starts<M: WorkflowMethod<Output = Output, Error = Error>, Output, Error>(_: &M) {}

fn transfer() -> bank::Transfer {
    bank::Transfer { to: 1, amount: 2 }
}

#[test]
fn a_messages_types_are_those_its_handler_names() {
    let _: fn(u32) = bank::__vos::dispatch;
    answers::<_, bank::Held, bank::Short>(&messages::Transfer {
        all: vec![transfer()],
    });
    answers::<_, Option<bank::Held>, _>(&messages::Held { owners: [1, 2] });
    answers::<_, bank::Held, _>(&messages::Limit { limit: Limit(3) });
    starts::<_, Vec<bank::Held>, bank::Short>(&messages::Short {
        first: (transfer(), 0),
    });
}

mod shop {
    use vos_chip::prelude::*;

    #[chip]
    pub struct Shop {
        orders: Datum<u64>,
    }

    #[messages]
    impl Shop {
        #[msg(name = "order")]
        pub fn place_order(&mut self) {}

        #[msg(proven = proven_age, name = "buy_restricted")]
        pub fn buy(&mut self, age: u32) {
            let _ = age;
        }

        #[attestable(device, reference = reference, name = "age")]
        pub fn proven_age(#[public] age: u32) {
            let _ = age;
        }

        #[attestable(name = "sum")]
        pub fn total(of: Vec<u64>) -> u64 {
            of.iter().sum()
        }

        #[workflow(name = "ship")]
        pub async fn shipping() {}

        #[msg]
        pub fn r#return(&mut self) {}
    }

    fn reference() -> msg::ProvenAge {
        msg::ProvenAge { age: 18 }
    }
}

/// A method's name is its id's, its schema's and its guard's; its message
/// is named after its function.
#[test]
fn a_method_is_known_by_the_name_it_is_given() {
    use shop::__vos::{ATTESTABLES, SCHEMA, dispatch};
    use shop::msg::{METHODS, PlaceOrder, ProvenAge, Return, Shipping, Total};
    use vos_chip::abi::Kind;
    use vos_chip::schema::{CredentialGuard, Schema};

    let _: fn(u32) = dispatch;
    assert_eq!(PlaceOrder::NAME, "order");
    assert_eq!(
        PlaceOrder::ID.0,
        vos_chip::ids::derive_id("vos/method/", "order")
    );
    assert_eq!(Return::NAME, "return");
    assert_eq!(Shipping::NAME, "ship");

    let rows = ATTESTABLES.map(|row| row.method as u32);
    let (sum, age) = (Total::ID.0, ProvenAge::ID.0);
    assert_eq!(
        rows,
        [age, age, sum],
        "a device kernel's reference follows it"
    );

    let schema = Schema::read(&SCHEMA).unwrap();
    for (name, id) in METHODS {
        assert_eq!(schema.method_id(name), Some(*id));
    }
    assert_eq!(METHODS.len(), schema.methods.len());
    let names: Vec<_> = schema
        .methods
        .iter()
        .map(|method| (core::str::from_utf8(&method.name).unwrap(), method.kind))
        .collect();
    let listed = [
        ("order", Kind::Command),
        ("buy_restricted", Kind::Command),
        ("age", Kind::Device),
        ("sum", Kind::Attestable),
        ("ship", Kind::Workflow),
        ("return", Kind::Command),
    ];
    assert_eq!(names, listed);
    let guard = schema.methods[1].credential.as_deref();
    let age = CredentialGuard::Kernel {
        name: b"age".to_vec(),
    };
    assert_eq!(guard, Some(&age));
}

/// A message is compared and printed as any value is.
#[test]
fn a_message_is_a_plain_value() {
    let limit = messages::Limit { limit: Limit(3) };
    assert_eq!(limit.clone(), limit);
    assert_eq!(format!("{limit:?}"), "Limit { limit: Limit(3) }");
}

/// `bank`, as a crate that cannot depend on it declares it: signatures
/// alone, a context among them as its handler has it.
mod peer {
    use vos_chip::prelude::*;

    #[messages]
    pub trait Bank {
        #[msg]
        async fn limit(&self, ctx: &Query<Self>, limit: super::Limit) -> super::bank::Held;

        #[workflow(name = "short")]
        async fn overdraw(
            first: (super::bank::Transfer, u8),
        ) -> Result<Vec<super::bank::Held>, super::bank::Short>;
    }
}

#[test]
fn a_declared_peers_messages_are_its_chips() {
    use peer::msg;

    let _ = Ref::<peer::Bank>::new(InstanceId(1));
    answers::<_, bank::Held, _>(&msg::Limit { limit: Limit(3) });
    starts::<_, Vec<bank::Held>, bank::Short>(&msg::Overdraw {
        first: (transfer(), 0),
    });
    for method in msg::METHODS {
        assert!(messages::METHODS.contains(method), "{method:?}");
    }
    assert_eq!(
        msg::Limit { limit: Limit(3) }.encode(),
        messages::Limit { limit: Limit(3) }.encode()
    );
    let first = (transfer(), 0);
    assert_eq!(
        msg::Overdraw {
            first: first.clone()
        }
        .encode(),
        messages::Short { first }.encode()
    );
}

mod vault {
    use vos_chip::prelude::*;

    #[chip]
    pub struct Vault {
        moved: Datum<u64>,
    }

    #[messages]
    impl Vault {
        /// The digest beside a message's own `owner`, of the same bytes.
        #[msg(credential = Owner)]
        pub fn give(
            &mut self,
            ctx: &mut Command<Self>,
            caller: ProvenOwner,
            owner: [u8; 32],
            amount: u64,
        ) -> ([u8; 32], [u8; 32], (u64, u64)) {
            (caller.digest(), owner, (amount, ctx.now()))
        }

        #[msg(credential = Auth("vault"))]
        pub fn enter(&mut self, nullifier: ProvenNullifier, door: u8) -> ([u8; 32], u8) {
            (nullifier.digest(), door)
        }
    }
}

/// Whether `T` has an encoding: the inherent constant is there, and taken
/// first, for a type that has one.
struct Encoded<T>(core::marker::PhantomData<T>);

impl<T: Encode> Encoded<T> {
    const ANY: bool = true;
}

trait Unencoded {
    const ANY: bool = false;
}

impl<T> Unencoded for Encoded<T> {}

/// A `credential` guard's digest has no encoding, so none is an argument of
/// a message by a type the macro does not see through: an alias, or a type
/// that holds one.
#[test]
fn no_message_holds_a_proven_digest() {
    type Payer = ProvenOwner;

    let holding = [
        Encoded::<Payer>::ANY,
        Encoded::<Option<ProvenOwner>>::ANY,
        Encoded::<(u64, ProvenOwner)>::ANY,
        Encoded::<Vec<ProvenOwner>>::ANY,
        Encoded::<ProvenNullifier>::ANY,
        Encoded::<Option<ProvenNullifier>>::ANY,
    ];
    assert_eq!(holding, [false; 6]);
    // Of the bytes alone, one is.
    assert_eq!([Encoded::<Option<[u8; 32]>>::ANY], [true]);
}

/// A `credential` guard's digest reaches its handler from the proof alone:
/// the message has no field for it, and its encoding no byte.
#[test]
fn a_guards_digest_is_no_part_of_its_message() {
    use vault::msg::{Enter, Give};

    let give = Give {
        owner: [2; 32],
        amount: 3,
    };
    let enter = Enter { door: 4 };
    assert_eq!(give.encode(), ([2u8; 32], 3u64).encode());
    assert_eq!(enter.encode(), [4]);

    let mut agent = vos_chip::testing::Agent::default();
    agent.now = 5;
    let vault = agent.install::<vault::Vault>();
    agent.caller = Principal::Owner([1; 32]);
    assert_eq!(agent.call(vault, give), Ok(([1; 32], [2; 32], (3, 5))));
    agent.caller = Principal::Anonymous {
        scope: [6; 32],
        nullifier: [7; 32],
    };
    assert_eq!(agent.call(vault, enter), Ok(([7; 32], 4)));
}
