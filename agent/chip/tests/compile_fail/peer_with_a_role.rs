use vos_chip::prelude::*;

#[messages]
pub trait Bank {
    /// The role a caller needs is its chip's to say.
    #[msg(role = "Teller")]
    async fn transfer(&mut self, to: u32, amount: u64);
}

fn main() {}
