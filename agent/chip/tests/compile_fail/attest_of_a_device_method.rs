use vos_chip::prelude::*;

#[chip]
pub struct Poll {
    votes: Datum<u64>,
}

#[messages]
impl Poll {
    /// No node attests a device kernel's method.
    #[msg]
    pub async fn check(&mut self, ctx: &mut Command<Self>, root: [u8; 32]) -> bool {
        ctx.attest(msg::Proof { root }).await.is_ok()
    }

    #[attestable(device, reference = reference)]
    pub fn proof(#[public] root: [u8; 32]) {
        let _ = root;
    }
}

fn reference() -> msg::Proof {
    msg::Proof { root: [0; 32] }
}

fn main() {}
