//! A chip's columns as its constraints read them: at one row, and those
//! that ask for it at the next.

use alloc::{borrow::ToOwned, vec::Vec};
use core::marker::PhantomData;

use num_traits::Zero;
use stwo_constraint_framework::{EvalAtRow, preprocessed_columns::PreProcessedColumnId};

pub use stwo_constraint_framework::{
    INTERACTION_TRACE_IDX, ORIGINAL_TRACE_IDX, PREPROCESSED_TRACE_IDX,
};

use crate::air_column::{AirColumn, PreprocessedAirColumn};

/// The values of the preprocessed columns `P` and the main columns `C` at
/// the row `E` evaluates.
pub struct TraceEval<P, C, E: EvalAtRow> {
    preprocessed: Vec<E::F>,
    row: Vec<E::F>,
    /// The next row's, zero for a column that does not read it.
    next_row: Vec<E::F>,
    chip: PhantomData<(P, C)>,
}

/// The `N` parts of `column` among `values`, a chip's in one tree.
fn parts<const N: usize, C: AirColumn, F: Clone>(values: &[F], column: C) -> [F; N] {
    assert_eq!(column.size(), N, "the parts of {column:?}");
    let start = column.offset();
    core::array::from_fn(|part| values[start + part].clone())
}

impl<P: PreprocessedAirColumn, C: AirColumn, E: EvalAtRow> TraceEval<P, C, E> {
    /// Every column, read from `eval` in the order it is committed.
    pub fn new(eval: &mut E) -> Self {
        Self::with_columns(eval, |_| true)
    }

    /// The evaluations of the main columns `present` admits, read from `eval`
    /// in order; every other column reads as zero, at the row and the next,
    /// and takes no mask: an instance that does not commit it.
    pub fn with_columns(eval: &mut E, present: impl Fn(C) -> bool) -> Self {
        let mut preprocessed = Vec::with_capacity(P::COLUMNS_NUM);
        for &id in P::PREPROCESSED_IDS {
            let id = PreProcessedColumnId { id: id.to_owned() };
            preprocessed.push(eval.get_preprocessed_column(id));
        }
        let mut row = Vec::with_capacity(C::COLUMNS_NUM);
        let mut next_row = Vec::with_capacity(C::COLUMNS_NUM);
        for &column in C::ALL_VARIANTS {
            let (present, reads_next) = (present(column), column.mask_next_row());
            for _ in 0..column.size() {
                let mut values = [E::F::zero(), E::F::zero()];
                if present && reads_next {
                    values = eval.next_interaction_mask(ORIGINAL_TRACE_IDX, [0, 1]);
                } else if present {
                    [values[0]] = eval.next_interaction_mask(ORIGINAL_TRACE_IDX, [0]);
                }
                let [here, next] = values;
                row.push(here);
                next_row.push(next);
            }
        }
        Self {
            preprocessed,
            row,
            next_row,
            chip: PhantomData,
        }
    }

    /// The `N` parts of the main column `column`.
    pub fn column_eval<const N: usize>(&self, column: C) -> [E::F; N] {
        parts(&self.row, column)
    }

    /// The `N` parts of the main column `column` at the next row, which its
    /// declaration must ask for (`#[mask_next_row]`).
    pub fn column_eval_next_row<const N: usize>(&self, column: C) -> [E::F; N] {
        assert!(
            column.mask_next_row(),
            "{column:?} does not read the next row"
        );
        parts(&self.next_row, column)
    }

    /// The `N` parts of the preprocessed column `column`.
    pub fn preprocessed_column_eval<const N: usize>(&self, column: P) -> [E::F; N] {
        parts(&self.preprocessed, column)
    }
}

/// The values of a main column, an array of its size.
#[macro_export]
macro_rules! trace_eval {
    ($row:expr, $column:expr) => {
        $row.column_eval::<{ $column.const_size() }>($column)
    };
}

/// The values of a main column at the next row, an array of its size.
#[macro_export]
macro_rules! trace_eval_next_row {
    ($row:expr, $column:expr) => {
        $row.column_eval_next_row::<{ $column.const_size() }>($column)
    };
}

/// The values of a preprocessed column, an array of its size.
#[macro_export]
macro_rules! preprocessed_trace_eval {
    ($row:expr, $column:expr) => {
        $row.preprocessed_column_eval::<{ $column.const_size() }>($column)
    };
}
