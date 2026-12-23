//! The message types `#[messages]` makes: their fields', replies' and
//! errors' types are those the handlers name, resolved where they are
//! written.

use vos_chip::context::{Method, WorkflowMethod};
use vos_chip::prelude::*;

#[derive(Encode, Decode)]
pub struct Limit(pub u64);

mod bank {
    use vos_chip::prelude::*;

    /// What `transfer` takes, named as its message is.
    #[derive(Encode, Decode)]
    pub struct Transfer {
        pub to: u32,
        pub amount: u64,
    }

    /// What `held` replies, named as its message is.
    #[derive(Encode, Decode)]
    pub struct Held {
        pub amount: u64,
    }

    /// Why `transfer` fails, named as the message of `short` is.
    #[derive(Encode, Decode)]
    pub enum Short {
        #[codec(index = 0)]
        By(u64),
    }

    #[chip]
    pub struct Bank {
        total: Cell<u64>,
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
    let _: fn(u32) = messages::dispatch;
    answers::<_, bank::Held, bank::Short>(&messages::Transfer {
        all: vec![transfer()],
    });
    answers::<_, Option<bank::Held>, _>(&messages::Held { owners: [1, 2] });
    answers::<_, bank::Held, _>(&messages::Limit { limit: Limit(3) });
    starts::<_, Vec<bank::Held>, bank::Short>(&messages::Short {
        first: (transfer(), 0),
    });
}
