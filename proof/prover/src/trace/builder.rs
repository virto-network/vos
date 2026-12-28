//! A unit's trace while it is filled: its cells by row, in the order the
//! rows follow each other, which the finalized columns do not keep.

use core::marker::PhantomData;

use num_traits::Zero;
use stwo::core::fields::m31::BaseField;
use stwo::prover::backend::simd::{column::BaseColumn, m31::LOG_N_LANES};

use super::utils::{Limbs, finalize_columns};
use crate::air_column::AirColumn;

/// The trace of a unit whose columns are `C`: zero where nothing was
/// written.
#[derive(Clone, Debug)]
pub struct TraceBuilder<C> {
    cells: Vec<Vec<BaseField>>,
    log_size: u32,
    unit: PhantomData<C>,
}

impl<C: AirColumn> TraceBuilder<C> {
    /// A trace of `2^log_size` rows, which fill a SIMD vector at least.
    pub fn new(log_size: u32) -> Self {
        assert!(
            log_size >= LOG_N_LANES,
            "2^{log_size} rows do not fill a SIMD vector"
        );
        let column = vec![BaseField::zero(); 1 << log_size];
        Self {
            cells: vec![column; C::COLUMNS_NUM],
            log_size,
            unit: PhantomData,
        }
    }

    pub fn log_size(&self) -> u32 {
        self.log_size
    }

    pub fn num_rows(&self) -> usize {
        1 << self.log_size
    }

    /// Writes `values`, one a part of `column`, at `row`.
    fn write(&mut self, row: usize, column: C, values: impl ExactSizeIterator<Item = BaseField>) {
        assert_eq!(values.len(), column.size(), "the values of {column:?}");
        assert!(
            row < self.num_rows(),
            "row {row} of {}::{column:?} is past the trace's 2^{} rows",
            core::any::type_name::<C>(),
            self.log_size
        );
        let parts = &mut self.cells[column.offset()..];
        for (part, value) in parts.iter_mut().zip(values) {
            part[row] = value;
        }
    }

    /// Writes `value`'s limbs to `column` at `row`.
    pub fn fill_columns<const N: usize, T: Limbs<N>>(&mut self, row: usize, value: T, column: C) {
        self.write(row, column, value.limbs().into_iter());
    }

    /// Writes `bytes`, one a part, to `column` at `row`.
    pub fn fill_columns_bytes(&mut self, row: usize, bytes: &[u8], column: C) {
        let limbs = bytes.iter().map(|&byte| BaseField::from(u32::from(byte)));
        self.write(row, column, limbs);
    }

    /// Writes `values`, one a part, to `column` at `row`.
    pub fn fill_columns_base_field(&mut self, row: usize, values: &[BaseField], column: C) {
        self.write(row, column, values.iter().copied());
    }

    /// The trace as it is committed ([`finalize_columns`]).
    pub fn finalize_bit_reversed(self) -> FinalizedTrace {
        FinalizedTrace {
            cols: finalize_columns(self.cells),
            log_size: self.log_size,
        }
    }
}

#[cfg(feature = "debug-internals")]
impl<C: AirColumn> TraceBuilder<C> {
    /// Every column's values at `rows` on stderr.
    pub fn dump(&self, rows: core::ops::Range<usize>) {
        for row in rows {
            for &column in C::ALL_VARIANTS {
                let parts = &self.cells[column.offset()..][..column.size()];
                let values: Vec<BaseField> = parts.iter().map(|part| part[row]).collect();
                eprintln!("DUMP row {row} {column:?}: {values:?}");
            }
        }
    }
}

/// A tree's columns of one unit, in the order Stwo commits their rows.
#[derive(Clone, Debug)]
pub struct FinalizedTrace {
    pub cols: Vec<BaseColumn>,
    pub log_size: u32,
}

impl FinalizedTrace {
    /// The trace of a unit with no column in the tree.
    pub fn empty() -> Self {
        Self {
            cols: Vec::new(),
            log_size: 0,
        }
    }
}
