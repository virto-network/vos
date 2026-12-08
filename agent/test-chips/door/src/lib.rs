//! A door, in an agent of its own that asks nothing, through which
//! another agent's message admits a key to the gated chip.

use ::gated::Gated;
use ::gated::gated::Admit;
use vos_chip::prelude::*;

#[chip]
pub struct Door {}

#[messages]
impl Door {
    /// Admit `key` to the gated chip at `instance` of agent `agent`, by
    /// message.
    #[msg]
    pub async fn admit(
        &mut self,
        ctx: &mut Command<Self>,
        agent: u32,
        instance: u32,
        key: [u8; 32],
    ) {
        ctx.send(
            AgentId(agent),
            Ref::<Gated>::new(InstanceId(instance)),
            Admit { key },
        );
    }
}
