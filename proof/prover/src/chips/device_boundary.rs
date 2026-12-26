//! A device run's entry, halt and output (`crate::device`): the node's
//! boundary chips (the registers in and out, the program's boundary)
//! replaced by two, so that only the io-hash is public.
//!
//! - **DeviceBoundaryChip** (its claimed sum blinded): a row a register,
//!   preprocessed `(r, the layout's φr)`, so the entry is part of the
//!   program's identity, not a public value. Its rows PRODUCE each
//!   register's `ts = 0` write and its closing read at the halt's timestamp
//!   (the registers' ledger binds the read to the run's last value), and on
//!   its first row the entry `(ts 1, pc 0)` and CONSUME the halt
//!   `(final ts, HALT_PC)` of the program's execution, so the run is the
//!   program's from its entry to its halt and one segment; on φ9..12's rows
//!   it CONSUMES their final values in the `IoHash` relation. The final
//!   timestamp is one column, equal on every register's row.
//! - **DeviceIoChip** (its claimed sum public): four rows, preprocessed
//!   `r = 9..12`, PRODUCING `(r, value)` in the `IoHash` relation. The
//!   verifier recomputes its claimed sum from the public io-hash
//!   (`masked::device_bound_sums`), which pins the four values to it.

use crate::prelude::*;
use num_traits::{One, Zero};
use stwo::core::fields::m31::BaseField;
use stwo_constraint_framework::{EvalAtRow, RelationEntry};

use crate::air_column::Columns;
use crate::core::step::WORD_SIZE;
use crate::device::ENTRY_PC;
use crate::framework::{BuiltInComponent, Logup};
use crate::lookups::{
    IoHashLookupElements, ProgramExecutionLookupElements, RegisterMemoryLookupElements,
};
use crate::program_id::{ENTRY_TIMESTAMP, HALT_PC};
use crate::trace::eval::TraceEval;

/// The io-hash's registers: φ9..12.
pub const IO_REGISTERS: core::ops::Range<usize> = 9..13;

#[derive(Clone, Copy)]
pub struct DeviceBoundaryChip;

#[derive(Columns)]
#[columns(Column)]
pub struct Row<F> {
    /// The register's value at the halt, 8 LE limbs.
    pub final_value: [F; 8],
    /// The halt's timestamp, 8 LE limbs, equal on every register's row
    /// (`#[next_row]`).
    #[next_row]
    pub final_ts: [F; 8],
}

#[derive(Columns)]
#[columns(PreprocessedColumn, ids = "devbound")]
pub struct Fixed<F> {
    /// 1 on the registers' rows, 0..13.
    pub is_register: F,
    /// The row's register.
    pub register: F,
    /// Its value at the entry, the layout's, 8 LE limbs.
    pub initial_value: [F; 8],
    /// 1 on φ9..12's rows.
    pub is_io: F,
    /// 1 on row 0.
    pub is_first: F,
    /// 1 on rows 0..12, whose successor holds the same final timestamp.
    pub is_chained: F,
}

/// A timestamp's or a pc's LE limbs as constants.
fn limbs<F: From<BaseField>, const N: usize>(value: u64) -> [F; N] {
    core::array::from_fn(|i| F::from(BaseField::from(((value >> (8 * i)) & 0xff) as u32)))
}

impl BuiltInComponent for DeviceBoundaryChip {
    const LOGUP: Logup = Logup::Pairs;
    type PreprocessedColumn = PreprocessedColumn;
    type MainColumn = Column;
    type LookupElements = (
        RegisterMemoryLookupElements,
        ProgramExecutionLookupElements,
        IoHashLookupElements,
    );

    fn add_constraints<E: EvalAtRow>(
        &self,
        eval: &mut E,
        trace_eval: TraceEval<PreprocessedColumn, Column, E>,
        (registers, execution, io): &Self::LookupElements,
    ) {
        let row = trace_eval.row();
        let next = trace_eval.next_row();
        let fixed = trace_eval.fixed();

        for (ts, after) in row.final_ts.iter().zip(&next.final_ts) {
            eval.add_constraint(fixed.is_chained.clone() * (after.clone() - ts.clone()));
        }

        // The register's entry write and its closing read at the halt.
        let mut write: Vec<E::F> = Vec::with_capacity(18);
        write.push(fixed.register.clone());
        write.extend(fixed.initial_value.iter().cloned());
        write.extend((0..WORD_SIZE).map(|_| E::F::zero()));
        write.push(E::F::one());
        eval.add_to_relation(RelationEntry::new(
            registers,
            fixed.is_register.clone().into(),
            &write,
        ));
        let mut close: Vec<E::F> = Vec::with_capacity(18);
        close.push(fixed.register.clone());
        close.extend(row.final_value.iter().cloned());
        close.extend(row.final_ts.iter().cloned());
        close.push(E::F::zero());
        eval.add_to_relation(RelationEntry::new(
            registers,
            fixed.is_register.clone().into(),
            &close,
        ));

        // The program's execution from its entry to its halt.
        let mut entry: Vec<E::F> = limbs::<E::F, WORD_SIZE>(ENTRY_TIMESTAMP).to_vec();
        entry.extend(limbs::<E::F, 4>(u64::from(ENTRY_PC)));
        eval.add_to_relation(RelationEntry::new(
            execution,
            fixed.is_first.clone().into(),
            &entry,
        ));
        let mut halt: Vec<E::F> = row.final_ts.to_vec();
        halt.extend(limbs::<E::F, 4>(u64::from(HALT_PC)));
        eval.add_to_relation(RelationEntry::new(
            execution,
            (-fixed.is_first.clone()).into(),
            &halt,
        ));

        // φ9..12 at the halt, the io-hash DeviceIoChip states.
        let mut output: Vec<E::F> = Vec::with_capacity(1 + WORD_SIZE);
        output.push(fixed.register.clone());
        output.extend(row.final_value.iter().cloned());
        eval.add_to_relation(RelationEntry::new(
            io,
            (-fixed.is_io.clone()).into(),
            &output,
        ));
    }
}

#[derive(Clone, Copy)]
pub struct DeviceIoChip;

#[derive(Columns)]
#[columns(IoColumn)]
pub struct IoRow<F> {
    /// The register's value, 8 LE limbs.
    pub value: [F; 8],
}

#[derive(Columns)]
#[columns(IoPreprocessedColumn, ids = "devio")]
pub struct IoFixed<F> {
    /// 1 on rows 0..4.
    pub is_io: F,
    /// The row's register, `9 + row`.
    pub register: F,
}

impl BuiltInComponent for DeviceIoChip {
    const LOGUP: Logup = Logup::Single;
    type PreprocessedColumn = IoPreprocessedColumn;
    type MainColumn = IoColumn;
    type LookupElements = IoHashLookupElements;

    fn add_constraints<E: EvalAtRow>(
        &self,
        eval: &mut E,
        trace_eval: TraceEval<IoPreprocessedColumn, IoColumn, E>,
        io: &IoHashLookupElements,
    ) {
        let row = trace_eval.row();
        let fixed = trace_eval.fixed();
        let mut output: Vec<E::F> = Vec::with_capacity(1 + WORD_SIZE);
        output.push(fixed.register.clone());
        output.extend(row.value.iter().cloned());
        eval.add_to_relation(RelationEntry::new(io, fixed.is_io.clone().into(), &output));
    }
}

/// The claimed sum DeviceIoChip's rows produce for io-hash `io` (φ9..12 as
/// 32 LE bytes) under `io_relation`: what the verifier recomputes from the
/// public io-hash.
pub fn io_claimed_sum(
    io_relation: &IoHashLookupElements,
    io: &[u8; 32],
) -> stwo::core::fields::qm31::SecureField {
    use stwo::core::fields::FieldExpOps;
    use stwo_constraint_framework::Relation;
    io.chunks_exact(WORD_SIZE)
        .zip(IO_REGISTERS)
        .map(|(bytes, register)| {
            let mut tuple: Vec<BaseField> = Vec::with_capacity(1 + WORD_SIZE);
            tuple.push(BaseField::from(register as u32));
            tuple.extend(bytes.iter().map(|&byte| BaseField::from(u32::from(byte))));
            let denominator: stwo::core::fields::qm31::SecureField = io_relation.combine(&tuple);
            denominator.inverse()
        })
        .sum()
}

#[cfg(feature = "prover")]
mod fill;
#[cfg(feature = "prover")]
mod pin;
