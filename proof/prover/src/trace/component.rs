//! A chip's finalized traces, and the columns of them its fractions read.

use stwo::core::{
    ColumnVec,
    fields::{m31::BaseField, qm31::SecureField},
    poly::circle::CanonicCoset,
};
use stwo::prover::{
    backend::simd::{SimdBackend, column::BaseColumn, m31::PackedBaseField},
    poly::{BitReversedOrder, circle::CircleEvaluation},
};
use stwo_constraint_framework::{ORIGINAL_TRACE_IDX, PREPROCESSED_TRACE_IDX};

use crate::air_column::{AirColumn, PreprocessedAirColumn};

/// Columns of one tree as Stwo commits them.
pub type Evaluations = ColumnVec<CircleEvaluation<SimdBackend, BaseField, BitReversedOrder>>;

/// The columns of a chip's fractions, and the fractions' sum over the rows.
pub type InteractionTrace = (Evaluations, SecureField);

/// What a fraction reads at a row: a part of a finalized column, or one
/// value on every row.
#[derive(Clone, Debug)]
pub enum FinalizedColumn<'a> {
    Constant(BaseField),
    Column(&'a BaseColumn),
}

impl FinalizedColumn<'_> {
    /// The values at the rows of SIMD vector `vec_row`.
    pub fn at(&self, vec_row: usize) -> PackedBaseField {
        match self {
            Self::Constant(value) => PackedBaseField::broadcast(*value),
            Self::Column(column) => column.data[vec_row],
        }
    }
}

/// The evaluations of `columns`, finalized at `2^log_size` rows, that a tree
/// commits.
pub(crate) fn evaluations(
    log_size: u32,
    columns: impl IntoIterator<Item = BaseColumn>,
) -> Evaluations {
    let domain = CanonicCoset::new(log_size).circle_domain();
    columns
        .into_iter()
        .map(|column| CircleEvaluation::new(domain, column))
        .collect()
}

/// The parts of `column` among `columns`, a chip's in one tree.
fn parts<C: AirColumn>(
    columns: &[BaseColumn],
    column: C,
) -> impl ExactSizeIterator<Item = FinalizedColumn<'_>> {
    columns[column.offset()..][..column.size()]
        .iter()
        .map(FinalizedColumn::Column)
}

/// [`parts`], as many as the caller names.
fn exact_parts<const N: usize, C: AirColumn>(
    columns: &[BaseColumn],
    column: C,
) -> [FinalizedColumn<'_>; N] {
    let mut parts = parts(columns, column);
    assert_eq!(parts.len(), N, "the parts of {column:?}");
    core::array::from_fn(|_| parts.next().expect("counted above"))
}

/// A chip's two traces before its interaction trace is made from them.
#[derive(Clone, Debug)]
pub struct ComponentTrace {
    pub log_size: u32,
    pub preprocessed_trace: Vec<BaseColumn>,
    pub original_trace: Vec<BaseColumn>,
}

impl ComponentTrace {
    pub fn log_size(&self) -> u32 {
        self.log_size
    }

    /// The evaluations committed in the tree `trace_idx`, the preprocessed
    /// or the main one.
    pub fn to_circle_evaluation(&self, trace_idx: usize) -> Evaluations {
        let columns = match trace_idx {
            PREPROCESSED_TRACE_IDX => &self.preprocessed_trace,
            ORIGINAL_TRACE_IDX => &self.original_trace,
            other => panic!("tree {other} is not a component trace's"),
        };
        evaluations(self.log_size, columns.iter().cloned())
    }

    /// The parts of the main column `column`, its size read at run time.
    pub fn original_columns<C: AirColumn>(
        &self,
        column: C,
    ) -> impl Iterator<Item = FinalizedColumn<'_>> {
        parts(&self.original_trace, column)
    }

    /// The `N` parts of the main column `column`: [`original_base_column!`]
    /// names `N`.
    ///
    /// [`original_base_column!`]: crate::original_base_column
    pub fn original_base_column<const N: usize, C: AirColumn>(
        &self,
        column: C,
    ) -> [FinalizedColumn<'_>; N] {
        exact_parts(&self.original_trace, column)
    }

    /// The `N` parts of the preprocessed column `column`:
    /// [`preprocessed_base_column!`] names `N`.
    ///
    /// [`preprocessed_base_column!`]: crate::preprocessed_base_column
    pub fn preprocessed_base_column<const N: usize, P: PreprocessedAirColumn>(
        &self,
        column: P,
    ) -> [FinalizedColumn<'_>; N] {
        let committed = self.preprocessed_trace.len();
        assert_eq!(committed, P::COLUMNS_NUM, "another chip's trace");
        exact_parts(&self.preprocessed_trace, column)
    }
}

/// The parts of a main column, an array of its size.
#[macro_export]
macro_rules! original_base_column {
    ($trace:expr, $column:expr) => {
        $trace.original_base_column::<{ $column.const_size() }, _>($column)
    };
}

/// The parts of a preprocessed column, an array of its size.
#[macro_export]
macro_rules! preprocessed_base_column {
    ($trace:expr, $column:expr) => {
        $trace.preprocessed_base_column::<{ $column.const_size() }, _>($column)
    };
}
