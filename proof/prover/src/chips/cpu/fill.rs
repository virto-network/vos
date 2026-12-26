//! The chip's trace generation, the prover's half.

use super::*;
use crate::framework::{ChipProver, Fill};

impl ChipProver for CpuChip {
    const FILL: Fill = Fill::Counting(trace_fill::fill);
}
