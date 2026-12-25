//! A chip's finalized traces.

use stwo::core::{
    ColumnVec,
    fields::{m31::BaseField, qm31::SecureField},
    poly::circle::CanonicCoset,
};
use stwo::prover::{
    backend::simd::{SimdBackend, column::BaseColumn},
    poly::{BitReversedOrder, circle::CircleEvaluation},
};
use stwo_constraint_framework::{ORIGINAL_TRACE_IDX, PREPROCESSED_TRACE_IDX};

/// Columns of one tree as Stwo commits them.
pub type Evaluations = ColumnVec<CircleEvaluation<SimdBackend, BaseField, BitReversedOrder>>;

/// The columns of a chip's fractions, and the fractions' sum over the rows.
pub type InteractionTrace = (Evaluations, SecureField);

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
}
