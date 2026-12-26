//! The chip's trace generation, the prover's half.

use super::*;
use crate::framework::{BuiltInProverComponent, Fill};

impl BuiltInProverComponent for CpuChip {
    const FILL: Fill = Fill::Counting(trace_fill::fill);
}
