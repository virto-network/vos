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
    fixed: Vec<E::F>,
    row: Vec<E::F>,
    /// The next row's, zero for a column that does not read it.
    next: Vec<E::F>,
    chip: PhantomData<(P, C)>,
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
        let mut fixed = Vec::with_capacity(P::COLUMNS_NUM);
        for &id in P::PREPROCESSED_IDS {
            let id = PreProcessedColumnId { id: id.to_owned() };
            fixed.push(eval.get_preprocessed_column(id));
        }
        let mut row = Vec::with_capacity(C::COLUMNS_NUM);
        let mut next = Vec::with_capacity(C::COLUMNS_NUM);
        for &column in C::ALL_VARIANTS {
            let (present, reads_next) = (present(column), column.next_row());
            for _ in 0..column.size() {
                let mut values = [E::F::zero(), E::F::zero()];
                if present && reads_next {
                    values = eval.next_interaction_mask(ORIGINAL_TRACE_IDX, [0, 1]);
                } else if present {
                    [values[0]] = eval.next_interaction_mask(ORIGINAL_TRACE_IDX, [0]);
                }
                let [here, after] = values;
                row.push(here);
                next.push(after);
            }
        }
        Self {
            fixed,
            row,
            next,
            chip: PhantomData,
        }
    }

    /// The main columns at the row.
    pub fn row(&self) -> C::Row<E::F> {
        C::read(&self.row)
    }

    /// The main columns read at the next row, at it.
    pub fn next_row(&self) -> C::NextRow<E::F> {
        C::read_next(&self.next)
    }

    /// The preprocessed columns at the row.
    pub fn fixed(&self) -> P::Row<E::F> {
        P::read(&self.fixed)
    }
}
