//! DataWordTableChip — a device program's data under the word ledger: a row
//! a word of its read-only and read-write data pages, `(address, bytes)`
//! preprocessed, so part of the program's identity; its main column how
//! many first touches read the word (`DataWord` relation), which
//! DeviceWordMemoryChip's rows in a data region consume.
//!
//! Past its entries the table repeats them with no multiplicity; with none,
//! its rows name address 0, which lies in no region.

use crate::prelude::*;
use stwo_constraint_framework::{EvalAtRow, RelationEntry};

use crate::air_column::Columns;
use crate::framework::{BuiltInComponent, Logup};
use crate::lookups::DataWordLookupElements;
use crate::trace::eval::TraceEval;

#[derive(Clone, Copy)]
pub struct DataWordTableChip;

#[derive(Columns)]
#[columns(Column)]
pub struct Row<F> {
    /// The first touches that read the row's word.
    pub multiplicity: F,
}

#[derive(Columns)]
#[columns(PreprocessedColumn, ids = "devdataw")]
pub struct Fixed<F> {
    /// The word's address, four LE limbs.
    pub address: [F; 4],
    /// The word's bytes.
    pub value: [F; 8],
}

impl BuiltInComponent for DataWordTableChip {
    const LOGUP: Logup = Logup::Single;
    type PreprocessedColumn = PreprocessedColumn;
    type MainColumn = Column;
    type LookupElements = DataWordLookupElements;

    fn add_constraints<E: EvalAtRow>(
        &self,
        eval: &mut E,
        trace_eval: TraceEval<PreprocessedColumn, Column, E>,
        lookup_elements: &DataWordLookupElements,
    ) {
        let row = trace_eval.row();
        let fixed = trace_eval.fixed();
        let mut tuple: Vec<E::F> = fixed.address.to_vec();
        tuple.extend_from_slice(&fixed.value);
        eval.add_to_relation(RelationEntry::new(
            lookup_elements,
            (-row.multiplicity.clone()).into(),
            &tuple,
        ));
    }
}

#[cfg(feature = "prover")]
mod fill;
#[cfg(feature = "prover")]
mod pin;
#[cfg(feature = "prover")]
pub(crate) use pin::table_log_size;
