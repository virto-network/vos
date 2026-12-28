//! A chip that calls the ledger: nested commands and queries, a callee's
//! error returned to it, and a cycle; and lines logged, whatever their
//! bytes, by a query, a command, its callee and a workflow.

use ledger::{Ledger, LedgerError};
use vos_chip::prelude::*;

#[chip]
pub struct Caller {
    calls: Datum<u64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Encode, Decode)]
pub enum PayError {
    #[codec(index = 0)]
    Refused,
    #[codec(index = 1)]
    Unexpected,
}

#[messages]
impl Caller {
    /// Transfer through the ledger, then return the receiver's balance.
    #[msg]
    pub async fn pay(
        &mut self,
        ctx: &mut Command<Self>,
        ledger: u32,
        from: u64,
        to: u64,
        amount: u64,
    ) -> Result<u64, PayError> {
        let ledger = Ref::<Ledger>::new(InstanceId(ledger));
        self.calls.set(&(self.calls.get_or_default() + 1));
        match ctx
            .call(ledger, ledger::msg::Transfer { from, to, amount })
            .await
        {
            Ok(()) => {}
            Err(CallError::Failed(LedgerError::InsufficientFunds)) => {
                return Err(PayError::Refused);
            }
            Err(_) => return Err(PayError::Unexpected),
        }
        ctx.call(ledger, ledger::msg::Balance { id: to })
            .await
            .map_err(|_| PayError::Unexpected)
    }

    /// Ask the ledger who calls it.
    #[msg]
    pub async fn ask(&self, ctx: &Query<Self>, ledger: u32) -> Option<Principal> {
        ctx.call(
            Ref::<Ledger>::new(InstanceId(ledger)),
            ledger::msg::Whoami {},
        )
        .await
        .ok()
    }

    /// Call a ledger method that sends and then fails; succeed anyway.
    #[msg]
    pub async fn relay(&mut self, ctx: &mut Command<Self>, ledger: u32) -> bool {
        self.calls.set(&(self.calls.get_or_default() + 1));
        ctx.call(
            Ref::<Ledger>::new(InstanceId(ledger)),
            ledger::msg::NotifyThenFail { agent: 9 },
        )
        .await
        .is_err()
    }

    /// Call instance `next`, which hops on to `next + 1`, `remaining`
    /// times: past the inner machines, the step fails.
    #[msg]
    pub async fn hop(&mut self, ctx: &mut Command<Self>, next: u32, remaining: u32) -> u32 {
        if remaining == 0 {
            return 0;
        }
        ctx.call(
            Ref::<Caller>::new(InstanceId(next)),
            msg::Hop {
                next: next + 1,
                remaining: remaining - 1,
            },
        )
        .await
        .unwrap_or(0)
            + 1
    }

    /// Hop down `remaining` instances as `hop` does, then at the bottom make
    /// `count` gets of absent keys (`kind` 0) or 64-byte scans (`kind` 1):
    /// what an operation costs through every call frame.
    #[msg(gas = 100_000_000)]
    pub async fn dive(
        &mut self,
        ctx: &mut Command<Self>,
        next: u32,
        remaining: u32,
        kind: u8,
        count: u32,
    ) -> u64 {
        if remaining > 0 {
            let call = msg::Dive {
                next: next + 1,
                remaining: remaining - 1,
                kind,
                count,
            };
            return ctx
                .call(Ref::<Caller>::new(InstanceId(next)), call)
                .await
                .unwrap_or(0);
        }
        let mut rows = [0u8; 64];
        let mut total = 0;
        let raw = vos_chip::abi::Rows::Table {
            tag: 3,
            transform: vos_chip::keys::Transform::Hashed,
        };
        for index in 0..count {
            total += match kind {
                0 => u64::from(vos_chip::host::get(raw, &index.to_be_bytes()).is_some()),
                _ => vos_chip::host::scan(raw, None, &mut rows),
            };
        }
        total
    }

    /// Log each of `lines` at `level`, both passed raw: how many.
    #[msg]
    pub async fn say(&self, level: u8, lines: Vec<Vec<u8>>) -> u32 {
        for line in &lines {
            vos_chip::host::log(level, line);
        }
        lines.len() as u32
    }

    /// Log "before", have instance `next` say `line`, and log "after";
    /// then trap when `trap` says so.
    #[msg]
    pub async fn say_through(
        &mut self,
        ctx: &mut Command<Self>,
        next: u32,
        line: Vec<u8>,
        trap: bool,
    ) -> u32 {
        ctx.log(Level::Info, "before");
        let say = msg::Say {
            level: 1,
            lines: vec![line],
        };
        let said = ctx.call(Ref::<Caller>::new(InstanceId(next)), say).await;
        ctx.log(Level::Info, "after");
        assert!(!trap, "asked to");
        said.unwrap_or(0)
    }

    /// Log "awake" at each of two steps, a sleep between them.
    #[workflow]
    pub async fn say_twice(ctx: &mut Workflow<Self>) {
        ctx.log(Level::Info, "awake");
        ctx.sleep(Duration::from_millis(1)).await;
        ctx.log(Level::Info, "awake");
    }

    /// Call this very instance: a cycle, which fails the step.
    #[msg]
    pub async fn recurse(&mut self, ctx: &mut Command<Self>) -> u64 {
        let me = ctx.myself();
        self.calls.set(&(self.calls.get_or_default() + 1));
        let _ = ctx.call(me, msg::Recurse {}).await;
        self.calls.get_or_default()
    }
}
