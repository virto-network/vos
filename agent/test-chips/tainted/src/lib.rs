//! An attestable method that reaches a host call other than a
//! precompile, through a helper: no kernel may be derived from it, so its
//! package cannot be installed.

#![no_std]

extern crate alloc;

use vos_chip::prelude::*;

#[chip]
pub struct Tainted {}

/// `value` stamped with the batch's time: a host call.
#[inline(never)]
fn stamped(value: u64) -> u64 {
    value ^ vos_chip::host::now()
}

#[messages]
impl Tainted {
    #[attestable]
    pub fn stamp(value: u64) -> u64 {
        stamped(value)
    }
}
