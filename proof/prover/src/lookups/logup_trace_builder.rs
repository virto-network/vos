//! A chip's interaction trace: the fractions its rows add to the relations,
//! batched into columns as its [`Logup`](crate::framework::Logup) says.

use num_traits::{One, Zero};
use stwo::core::Fraction;
use stwo::prover::backend::simd::{
    m31::{LOG_N_LANES, PackedBaseField},
    qm31::PackedSecureField,
};
use stwo_constraint_framework::{LogupTraceGenerator, Relation};

use crate::trace::component::{FinalizedColumn, InteractionTrace};

/// One relation's fractions at a SIMD vector of rows.
type PackedFraction = Fraction<PackedSecureField, PackedSecureField>;

/// Makes the interaction trace, a relation's fractions at a time, in the
/// order the chip's constraints add them.
pub struct LogupTraceBuilder {
    log_size: u32,
    columns: LogupTraceGenerator,
    /// The fractions of the last relation while they wait for the next
    /// one's, to share a column; empty when none wait.
    unpaired: Vec<PackedFraction>,
    /// How many of the next fractions take a column each, never paired:
    /// the first `singles` for `Logup::SingleThenPairs`, none otherwise.
    singles: usize,
    /// The fractions written, by their index among the chip's: bit `i` of
    /// the `i`-th, every one by default ([`Self::keeping`]).
    kept: u128,
    /// The index of the next fraction.
    next: usize,
    /// Whether rows of multiplicity zero store the denominator 1 and are
    /// not combined: always, but for the test that holds the columns to
    /// those of a builder that combines every row. The column holds
    /// `multiplicity / denominator`, zero either way, and most rows of the
    /// wide relations are such.
    skip_dead_rows: bool,
}

impl LogupTraceBuilder {
    /// A builder that pairs the fractions, for a trace of `2^log_size` rows.
    pub fn new(log_size: u32) -> Self {
        assert!(
            log_size >= LOG_N_LANES,
            "2^{log_size} rows do not fill a SIMD vector"
        );
        Self {
            log_size,
            columns: LogupTraceGenerator::new(log_size),
            unpaired: Vec::new(),
            singles: 0,
            kept: u128::MAX,
            next: 0,
            skip_dead_rows: true,
        }
    }

    /// A builder that gives each of the first `singles` fractions its own
    /// column and pairs the rest: a `Logup::SingleThenPairs` chip's.
    pub fn single_then_pairs(log_size: u32, singles: usize) -> Self {
        Self {
            singles,
            ..Self::new(log_size)
        }
    }

    /// A builder that writes only the fractions `kept` names, bit `i` the
    /// `i`-th the chip adds: the others' numerators are zero on every row
    /// of an instance that omits them.
    pub fn keeping(self, kept: u128) -> Self {
        Self { kept, ..self }
    }

    /// Whether the next fraction is written, counting it: every one past
    /// the 128 a mask names is, and a builder keeping fewer takes none.
    fn take(&mut self) -> bool {
        let index = self.next;
        self.next += 1;
        match index {
            0..128 => self.kept >> index & 1 == 1,
            _ => {
                assert_eq!(self.kept, u128::MAX, "a fraction past a builder's mask");
                true
            }
        }
    }

    /// Adds `tuple`'s values to `relation` on every row, as many times as
    /// `mult_expr` makes of the values of `mult_columns`.
    pub fn add_to_relation_with<const N: usize, R, F>(
        &mut self,
        relation: &R,
        mult_columns: [FinalizedColumn<'_>; N],
        mult_expr: F,
        tuple: &[FinalizedColumn<'_>],
    ) where
        R: Relation<PackedBaseField, PackedSecureField>,
        F: Fn([PackedBaseField; N]) -> PackedSecureField,
    {
        let tuple_expr = |row| tuple.iter().map(|column| column.at(row)).collect();
        self.add_to_relation_computed(relation, mult_columns, mult_expr, tuple.len(), tuple_expr);
    }

    /// [`add_to_relation_with`](Self::add_to_relation_with), the tuple's
    /// `tuple_len` values at a SIMD vector of rows computed by `tuple_expr`,
    /// which is not asked for rows of multiplicity zero.
    pub fn add_to_relation_computed<const N: usize, R, F, G>(
        &mut self,
        relation: &R,
        mult_columns: [FinalizedColumn<'_>; N],
        mult_expr: F,
        tuple_len: usize,
        tuple_expr: G,
    ) where
        R: Relation<PackedBaseField, PackedSecureField>,
        F: Fn([PackedBaseField; N]) -> PackedSecureField,
        G: Fn(usize) -> Vec<PackedBaseField>,
    {
        if !self.take() {
            return;
        }
        let skip_dead_rows = self.skip_dead_rows;
        self.push((0..1 << (self.log_size - LOG_N_LANES)).map(|row| {
            let multiplicity = mult_expr(mult_columns.each_ref().map(|column| column.at(row)));
            if skip_dead_rows && multiplicity.is_zero() {
                return Fraction::new(multiplicity, PackedSecureField::one());
            }
            let tuple = tuple_expr(row);
            debug_assert_eq!(tuple.len(), tuple_len);
            Fraction::new(multiplicity, relation.combine(&tuple))
        }));
    }

    /// One relation's fractions: a column of their own while `singles`
    /// lasts, otherwise held until the next relation's and added to them.
    fn push(&mut self, fractions: impl ExactSizeIterator<Item = PackedFraction>) {
        if self.singles > 0 {
            self.singles -= 1;
            self.write_column(fractions);
        } else if self.unpaired.is_empty() {
            self.unpaired.extend(fractions);
        } else {
            // Emptied, not dropped: the next pair fills it again.
            let mut unpaired = core::mem::take(&mut self.unpaired);
            let pairs = fractions.zip(&unpaired);
            self.write_column(pairs.map(|(second, &first)| second + first));
            unpaired.clear();
            self.unpaired = unpaired;
        }
    }

    fn write_column(&mut self, fractions: impl ExactSizeIterator<Item = PackedFraction>) {
        let fractions = fractions.map(|fraction| (fraction.numerator, fraction.denominator));
        self.columns.col_from_iter(fractions);
    }

    /// The columns, and the sum of every fraction over the trace: the last
    /// relation's in a column of its own when their number is odd.
    pub fn finalize(mut self) -> InteractionTrace {
        let unpaired = core::mem::take(&mut self.unpaired);
        if !unpaired.is_empty() {
            self.write_column(unpaired.into_iter());
        }
        self.columns.finalize_last()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chips::blake2b::{Blake2bBoundaryChip, BoundaryColumn};
    use crate::framework::{MachineComponent, MachineProverComponent};
    use crate::lookups::{
        AllLookupElements, BitwiseAndByteLookupElements, Blake2bCompressionLookupElements,
        Range256LookupElements,
    };
    use crate::side_note::SideNote;
    use crate::trace::component::ComponentTrace;
    use stwo::core::channel::Blake2sM31Channel;
    use stwo::prover::backend::Column as _;

    /// A real `Blake2bBoundaryChip` component trace over a handful of
    /// synthetic compressions — the columns carry a dense (`IsReal`) selector
    /// alongside the 1-in-96 sparse `EmitMult` producer, i.e. exactly the
    /// gated-emission sparsity the dead-row skip targets.
    fn boundary_component_trace() -> ComponentTrace {
        use crate::chips::blake2b::Blake2bCall;
        let mut sn = SideNote::new(Vec::new(), Vec::new(), Vec::new());
        for k in 0..5u64 {
            let h = core::array::from_fn(|i| (i as u64).wrapping_mul(k + 1).wrapping_add(0x11));
            let m = core::array::from_fn(|i| (i as u64).wrapping_mul(3).wrapping_add(k * 7 + 1));
            sn.merkle_blake2b_calls.push(Blake2bCall {
                h,
                m,
                t: (k as u128) * 128,
                f: k.is_multiple_of(2),
            });
            sn.merkle_blake2b_mults.push((k as u32) + 1);
        }
        Blake2bBoundaryChip.generate_component_trace(&mut sn)
    }

    /// Replay a representative emission sequence — dense (`IsReal`-gated
    /// nibble AND) and sparse (`EmitMult`-gated 265-wide producer) fractions,
    /// interleaved so every builder path is hit: stash of a dense and of a
    /// sparse emission, `combine` of dense+sparse, sparse+dense and dense+dense
    /// pairs, and an unpaired sparse tail at `finalize`.  Both builders see
    /// identical inputs; only the dead-row skip differs.  Returns the
    /// finalized interaction columns and claimed sum for a bit-for-bit
    /// comparison.
    fn replay_cols(
        trace: &ComponentTrace,
        lookups: &AllLookupElements,
        skip: bool,
    ) -> InteractionTrace {
        let range256: &Range256LookupElements = lookups.as_ref();
        let bitwise: &BitwiseAndByteLookupElements = lookups.as_ref();
        let is_real = crate::trace::original_base_column!(trace, BoundaryColumn::IsReal);
        let d_in = crate::trace::original_base_column!(trace, BoundaryColumn::DIn);
        let a1 = crate::trace::original_base_column!(trace, BoundaryColumn::A1);
        let and1 = crate::trace::original_base_column!(trace, BoundaryColumn::And1);
        let a_in = crate::trace::original_base_column!(trace, BoundaryColumn::AIn);
        let emit_mult = crate::trace::original_base_column!(trace, BoundaryColumn::EmitMult);
        let output_cols = crate::trace::original_base_column!(trace, BoundaryColumn::Output);
        let compression: &Blake2bCompressionLookupElements = lookups.as_ref();

        let producer = |logup: &mut LogupTraceBuilder| {
            let output_cols = output_cols.clone();
            logup.add_to_relation_computed(
                compression,
                [emit_mult[0].clone()],
                |[m]| m.into(),
                265,
                move |v| (0..265).map(|k| output_cols[k % 64].at(v)).collect(),
            );
        };
        let dense_and = |logup: &mut LogupTraceBuilder, i: usize| {
            // A byte-wide AND lookup (And1 = D_in & A1) — a dense, IsReal-gated
            // emission.
            logup.add_to_relation_with(
                bitwise,
                [is_real[0].clone()],
                |[r]| r.into(),
                &[d_in[i].clone(), a1[i].clone(), and1[i].clone()],
            );
        };
        let dense_range = |logup: &mut LogupTraceBuilder, i: usize| {
            logup.add_to_relation_with(
                range256,
                [is_real[0].clone()],
                |[r]| r.into(),
                &[a_in[i].clone()],
            );
        };

        let mut logup = LogupTraceBuilder {
            skip_dead_rows: skip,
            ..LogupTraceBuilder::new(trace.log_size())
        };
        producer(&mut logup);
        dense_and(&mut logup, 0);
        dense_and(&mut logup, 1);
        producer(&mut logup);
        dense_range(&mut logup, 0);
        dense_range(&mut logup, 1);
        producer(&mut logup);
        logup.finalize()
    }

    /// The dead-row skip must produce BIT-IDENTICAL interaction columns (and
    /// the same claimed sum) as the always-combine reference on a real chip
    /// trace, across every builder path.
    #[test]
    fn dead_row_skip_is_bit_identical() {
        let trace = boundary_component_trace();
        let mut lookups = AllLookupElements::default();
        Blake2bBoundaryChip
            .draw_lookup_elements(&mut lookups, (&mut Blake2sM31Channel::default()).into());

        let (cols_skip, sum_skip) = replay_cols(&trace, &lookups, true);
        let (cols_ref, sum_ref) = replay_cols(&trace, &lookups, false);
        assert_eq!(sum_skip, sum_ref, "claimed sums differ");
        assert_eq!(cols_skip.len(), cols_ref.len(), "column count differs");
        for (i, (a, b)) in cols_skip.iter().zip(cols_ref.iter()).enumerate() {
            assert_eq!(
                a.values.to_cpu(),
                b.values.to_cpu(),
                "interaction column {i} differs bit-for-bit"
            );
        }
    }
}
