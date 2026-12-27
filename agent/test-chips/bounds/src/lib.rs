//! What a target bounds at run time: attests by count and by their bytes
//! either way, a kernel's gas, and a handler's heap against a workflow's.

use vos_chip::prelude::*;
use vos_chip::scale::DecodeError;

#[chip]
pub struct Bounds {}

/// A byte written whatever it is, and read only when even.
pub struct Even(u8);

impl Encode for Even {
    fn encode_to(&self, buf: &mut Vec<u8>) {
        self.0.encode_to(buf);
    }
}

impl Decode for Even {
    fn decode(data: &[u8]) -> Result<(Self, usize), DecodeError> {
        match u8::decode(data)? {
            (byte, used) if byte % 2 == 0 => Ok((Self(byte), used)),
            (byte, _) => Err(DecodeError::InvalidDiscriminator(byte)),
        }
    }
}

#[messages]
impl Bounds {
    /// Attest `echo` `count` times, each with `padding` bytes beside the
    /// output's length, asking for `output` bytes back: the bytes echoed.
    #[msg]
    pub async fn attest(
        &mut self,
        ctx: &mut Command<Self>,
        count: u32,
        padding: u32,
        output: u32,
    ) -> u64 {
        let mut echoed = 0;
        for _ in 0..count {
            let echo = msg::Echo {
                padding: vec![7; padding as usize],
                output,
            };
            echoed += ctx.attest(echo).await.map_or(0, |bytes| bytes.len() as u64);
        }
        echoed
    }

    /// `output` bytes, each the padding's length.
    #[attestable]
    pub fn echo(padding: Vec<u8>, output: u32) -> Vec<u8> {
        vec![padding.len() as u8; output as usize]
    }

    /// Attest `spin` for `rounds`: its word.
    #[msg]
    pub async fn spun(&mut self, ctx: &mut Command<Self>, rounds: u32) -> u64 {
        ctx.attest(msg::Spin { rounds }).await.unwrap_or(0)
    }

    /// A word mixed `rounds` times, within a small gas limit.
    #[attestable(gas = 50_000)]
    pub fn spin(rounds: u32) -> u64 {
        let mut word = 0u64;
        for round in 0..rounds {
            word = core::hint::black_box(word.wrapping_mul(31).wrapping_add(u64::from(round)));
        }
        word
    }

    /// Attest `even` of `byte`: its error's code, 0 when its output decodes.
    #[msg]
    pub async fn evened(&mut self, ctx: &mut Command<Self>, byte: u8) -> u32 {
        let even: Result<Even, AttestError> = ctx.attest(msg::Even { byte }).await;
        even.map_or_else(|error| error.code(), |_| 0)
    }

    /// `byte`, which decodes only when even.
    #[attestable]
    pub fn even(byte: u8) -> Even {
        Even(byte)
    }

    /// Allocate `bytes`, touching none of them: the bytes allocated.
    #[msg]
    pub fn reserve(&self, bytes: u32) -> u32 {
        let reserved: Vec<u8> = core::hint::black_box(Vec::with_capacity(bytes as usize));
        reserved.capacity() as u32
    }

    /// The same in a workflow, which allocates from its whole heap.
    #[workflow]
    pub async fn reserved(bytes: u32) -> u32 {
        let reserved: Vec<u8> = core::hint::black_box(Vec::with_capacity(bytes as usize));
        reserved.capacity() as u32
    }
}
