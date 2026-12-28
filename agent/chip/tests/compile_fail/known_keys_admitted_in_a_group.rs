use vos_chip::prelude::*;

#[derive(Tables)]
struct Keys {
    admitted: Table<[u8; 32], u32>,
}

/// Ingress reads the chip's own `admitted`.
#[chip(known_keys)]
pub struct Gated {
    #[tables]
    keys: Keys,
}

fn main() {}
