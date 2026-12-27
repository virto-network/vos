//! A unit's interaction trace, made of its constraints: at each row, the
//! fractions its `add_constraints` adds to the relations, in the batches the
//! verifier's evaluation puts them in.

use num_traits::{One, Zero};
use rayon::prelude::*;
use stwo::core::Fraction;
use stwo::core::fields::batch_inverse_in_place;
use stwo::core::fields::m31::BaseField;
use stwo::core::fields::qm31::{SECURE_EXTENSION_DEGREE, SecureField};
use stwo::core::utils::{
    bit_reverse_index, circle_domain_index_to_coset_index, coset_index_to_circle_domain_index,
};
use stwo::prover::backend::Column as _;
use stwo::prover::backend::simd::{
    column::BaseColumn,
    m31::{LOG_N_LANES, N_LANES, PackedBaseField},
    prefix_sum::inclusive_prefix_sum,
    qm31::PackedSecureField,
};
use stwo_constraint_framework::{EvalAtRow, FrameworkEval, PREPROCESSED_TRACE_IDX};

use super::Relations;
use crate::framework::Unit;
use crate::framework::eval::UnitEval;
use crate::trace::component::{ComponentTrace, InteractionTrace, evaluations};

/// The columns a unit's constraints read, in the order they read them.
pub(crate) struct ReadColumns<'a> {
    pub log_size: u32,
    pub preprocessed: Vec<&'a BaseColumn>,
    pub main: Vec<&'a BaseColumn>,
}

impl<'a> ReadColumns<'a> {
    /// Every column of `trace`.
    pub fn of(trace: &'a ComponentTrace) -> Self {
        Self {
            log_size: trace.log_size,
            preprocessed: trace.preprocessed_trace.iter().collect(),
            main: trace.original_trace.iter().collect(),
        }
    }
}

// A finalized column holds its rows in vectors of `N_LANES`.

/// The vectors whose denominators are inverted together.
const BLOCK: usize = 16;

/// How many parts, at most, the vectors are cut in to be made side by side.
const PARTS: usize = 64;

/// The interaction trace of `unit` over `read`, its other columns: the
/// batches' running sums along each row, the last one's down the rows as
/// well, less the claimed sum's share; and the claimed sum.
pub(crate) fn interaction_trace<C>(
    unit: &C,
    read: &ReadColumns<'_>,
    drawn: &Relations,
) -> InteractionTrace
where
    C: Unit + Sync,
    C::Relations: Sync,
{
    let eval = UnitEval::new(unit, read.log_size, drawn);
    let vectors = 1usize << (read.log_size - LOG_N_LANES);
    let mut sample = Batches::default();
    let read_of = eval.evaluate(RowsEval::new(read, 0, &mut sample)).next;
    let given = [read.preprocessed.len(), read.main.len()];
    assert_eq!(
        read_of,
        given,
        "the preprocessed and main columns {} reads, and those given",
        crate::framework::unit_name::<C>()
    );
    let batches = sample.numerators.len();

    let mut columns: Vec<BaseColumn> = (0..batches * SECURE_EXTENSION_DEGREE)
        .map(|_| BaseColumn::zeros(1 << read.log_size))
        .collect();
    let part_len = vectors.div_ceil(PARTS).next_multiple_of(BLOCK);
    let mut parts: Vec<Vec<&mut [PackedBaseField]>> = Vec::new();
    parts.resize_with(vectors.div_ceil(part_len), Vec::new);
    for column in &mut columns {
        for (part, cut) in parts.iter_mut().zip(column.data.chunks_mut(part_len)) {
            part.push(cut);
        }
    }
    parts.par_iter_mut().enumerate().for_each(|(at, part)| {
        let mut made = Batches::default();
        let mut inverses = vec![PackedSecureField::one(); BLOCK * batches];
        let len = part[0].len();
        for start in (0..len).step_by(BLOCK) {
            let block = start..len.min(start + BLOCK);
            made.numerators.clear();
            made.denominators.clear();
            for vector in block.clone() {
                eval.evaluate(RowsEval::new(read, at * part_len + vector, &mut made));
            }
            let inverses = &mut inverses[..made.denominators.len()];
            batch_inverse_in_place(&made.denominators, inverses);
            let numerators = made.numerators.chunks_exact(batches);
            let fractions = numerators.zip(inverses.chunks_exact(batches));
            for (vector, (numerators, inverses)) in block.zip(fractions) {
                let mut sum = PackedSecureField::zero();
                let sums = part.chunks_exact_mut(SECURE_EXTENSION_DEGREE);
                for (column, (&numerator, &inverse)) in sums.zip(numerators.iter().zip(inverses)) {
                    sum += numerator * inverse;
                    for (coordinate, value) in column.iter_mut().zip(sum.into_packed_m31s()) {
                        coordinate[vector] = value;
                    }
                }
            }
        }
    });

    let last = columns.split_off(columns.len() - SECURE_EXTENSION_DEGREE);
    let last: [BaseColumn; SECURE_EXTENSION_DEGREE] = last.try_into().expect("as many split off");
    let claimed_sum = SecureField::from_m31_array(last.each_ref().map(|coordinate| {
        let sum: PackedBaseField = coordinate.data.iter().copied().sum();
        sum.pointwise_sum()
    }));
    let share = claimed_sum / BaseField::from(1u32 << read.log_size);
    for (mut coordinate, share) in last.into_iter().zip(share.to_m31_array()) {
        let share = PackedBaseField::broadcast(share);
        coordinate.data.iter_mut().for_each(|value| *value -= share);
        columns.push(inclusive_prefix_sum(coordinate));
    }
    (evaluations(read.log_size, columns), claimed_sum)
}

/// The batches of the vectors evaluated, a vector's after another's.
#[derive(Default)]
struct Batches {
    /// The fractions of the vector being evaluated, not batched yet.
    fractions: Vec<Fraction<PackedSecureField, PackedSecureField>>,
    numerators: Vec<PackedSecureField>,
    denominators: Vec<PackedSecureField>,
}

/// An evaluator over a vector of a trace's rows that keeps the fractions
/// and passes over the constraints.
struct RowsEval<'a> {
    read: &'a ReadColumns<'a>,
    /// The vector.
    at: usize,
    /// Where the row after each of them is.
    after: [usize; N_LANES],
    /// The next column to read of each tree.
    next: [usize; 2],
    made: &'a mut Batches,
}

impl<'a> RowsEval<'a> {
    fn new(read: &'a ReadColumns<'a>, at: usize, made: &'a mut Batches) -> Self {
        Self {
            read,
            at,
            after: core::array::from_fn(|lane| {
                row_after((at << LOG_N_LANES) + lane, read.log_size)
            }),
            next: [0; 2],
            made,
        }
    }

    /// Batches the fractions, `batch` of the `i`-th: from 0 up, none
    /// skipped.
    fn batch(&mut self, batch: impl Fn(usize) -> usize) {
        let Batches {
            fractions,
            numerators,
            denominators,
        } = &mut *self.made;
        let first = numerators.len();
        for (index, fraction) in fractions.drain(..).enumerate() {
            let at = first + batch(index);
            if at == numerators.len() {
                numerators.push(fraction.numerator);
                denominators.push(fraction.denominator);
            } else {
                let sum = Fraction::new(numerators[at], denominators[at]) + fraction;
                (numerators[at], denominators[at]) = (sum.numerator, sum.denominator);
            }
        }
    }
}

/// Where a finalized column holds the row after the one it holds at
/// `place`, the first after the last.
fn row_after(place: usize, log_size: u32) -> usize {
    let row = circle_domain_index_to_coset_index(bit_reverse_index(place, log_size), log_size);
    let next = (row + 1) % (1 << log_size);
    bit_reverse_index(coset_index_to_circle_domain_index(next, log_size), log_size)
}

impl EvalAtRow for RowsEval<'_> {
    type F = PackedBaseField;
    type EF = PackedSecureField;

    fn next_interaction_mask<const N: usize>(
        &mut self,
        tree: usize,
        offsets: [isize; N],
    ) -> [PackedBaseField; N] {
        let columns = match tree {
            PREPROCESSED_TRACE_IDX => &self.read.preprocessed,
            _ => &self.read.main,
        };
        let column = columns[self.next[tree]];
        self.next[tree] += 1;
        offsets.map(|offset| match offset {
            0 => column.data[self.at],
            1 => PackedBaseField::from_array(self.after.map(|row| column.at(row))),
            _ => panic!("a unit reads a row and the one after"),
        })
    }

    fn add_constraint<G>(&mut self, _constraint: G)
    where
        Self::EF: core::ops::Mul<G, Output = Self::EF> + From<G>,
    {
    }

    fn combine_ef(values: [PackedBaseField; SECURE_EXTENSION_DEGREE]) -> PackedSecureField {
        PackedSecureField::from_packed_m31s(values)
    }

    fn write_logup_frac(&mut self, fraction: Fraction<PackedSecureField, PackedSecureField>) {
        self.made.fractions.push(fraction);
    }

    fn finalize_logup_batched(&mut self, batching: &Vec<usize>) {
        assert_eq!(
            batching.len(),
            self.made.fractions.len(),
            "a batch a fraction"
        );
        self.batch(|index| batching[index]);
    }

    fn finalize_logup(&mut self) {
        self.batch(|index| index);
    }

    fn finalize_logup_in_pairs(&mut self) {
        self.batch(|index| index / 2);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use stwo::core::utils::bit_reverse_coset_to_circle_domain_order;

    /// Each row's number, where a finalized column holds the row: the next
    /// one's is one more, and the first follows the last.
    #[test]
    fn the_row_after_is_the_next_one_filled() {
        for log_size in LOG_N_LANES..=8 {
            let mut rows: Vec<usize> = (0..1 << log_size).collect();
            bit_reverse_coset_to_circle_domain_order(&mut rows);
            for (place, &row) in rows.iter().enumerate() {
                let after = rows[row_after(place, log_size)];
                assert_eq!(after, (row + 1) % rows.len(), "row {row} of 2^{log_size}");
            }
        }
    }
}
