//! An enum's key is written by hand, and a part another follows has one
//! length.
use vos_chip::prelude::*;

#[derive(TableKey)]
pub enum Due {
    Now,
    At(u64),
}

#[derive(TableKey)]
pub struct Named {
    pub name: String,
    pub index: u32,
}

#[derive(TableKey)]
pub struct Nothing;

fn main() {}
