//! The unit's trace generation, the prover's half.

use super::*;
use crate::framework::{Fill, UnitProver};

impl UnitProver for CpuUnit {
    const FILL: Fill = Fill::Counting(trace_fill::fill);
}
