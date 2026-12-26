//! Names a chip gives its own types and arguments that the library uses
//! too, a lifetime a handler names, and a mark written by its path.
use vos_chip::prelude::*;

mod game {
    use vos_chip::prelude::*;

    /// How a game ended.
    #[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
    pub struct Result {
        pub won: bool,
    }
}

#[chip]
pub struct Table1 {
    played: Datum<u64>,
}

#[messages]
impl Table1 {
    #[msg]
    pub async fn last(&self) -> game::Result {
        game::Result { won: true }
    }

    #[vos_chip::msg]
    pub async fn play<'a>(&'a mut self, ctx: &'a mut Command<Self>, state: u8, message: u8) {
        let _ = (ctx.now(), state, message);
        self.played.set(&1);
    }

    #[attestable]
    pub fn sum(io_hash: u64, output: u64, input: u64) -> u64 {
        io_hash + output + input
    }

    #[attestable]
    pub fn stated(#[public] used: u64, public_args: u64, view: u64) -> u64 {
        used + public_args + view
    }

    #[workflow]
    pub async fn tally(ctx: &mut Workflow<Self>, context: u8, reply: u8) -> u8 {
        let _ = ctx.now();
        context + reply
    }
}

fn main() {}
