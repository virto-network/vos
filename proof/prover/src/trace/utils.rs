//! What fills a trace: its height, its values' limbs and its rows' order.

use rayon::iter::{IntoParallelIterator, ParallelIterator};
use stwo::core::fields::m31::BaseField;
use stwo::core::utils::coset_order_to_circle_domain_order;
use stwo::prover::backend::{
    ColumnOps,
    simd::{SimdBackend, column::BaseColumn, m31::LOG_N_LANES},
};

/// The least `log_size` that covers `num_entries` real rows and is at least
/// `LOG_N_LANES` (the SIMD pack width): every chip with a dynamically sized
/// trace sizes it so.
pub fn ceil_log2_at_least_lanes(num_entries: usize) -> u32 {
    num_entries
        .max(1)
        .next_power_of_two()
        .ilog2()
        .max(LOG_N_LANES)
}

/// What one cell holds as it is.
trait Limb: Copy {
    fn limb(self) -> BaseField;
}

impl Limb for BaseField {
    fn limb(self) -> BaseField {
        self
    }
}

/// Integers below the field's modulus.
macro_rules! limb {
    ($($integer:ty),*) => {
        $(impl Limb for $integer {
            fn limb(self) -> BaseField {
                BaseField::from(u32::from(self))
            }
        })*
    };
}
limb!(bool, u8, u16);

/// A value as the `N` cells it takes in a row: what one cell holds, as many
/// of them, or a wider integer's bytes, the least significant first.
#[allow(private_bounds)]
pub trait Limbs<const N: usize> {
    fn limbs(self) -> [BaseField; N];
}

impl<T: Limb> Limbs<1> for T {
    fn limbs(self) -> [BaseField; 1] {
        [self.limb()]
    }
}

impl<T: Limb, const N: usize> Limbs<N> for [T; N] {
    fn limbs(self) -> [BaseField; N] {
        self.map(T::limb)
    }
}

impl Limbs<4> for u32 {
    fn limbs(self) -> [BaseField; 4] {
        self.to_le_bytes().limbs()
    }
}

impl Limbs<8> for u64 {
    fn limbs(self) -> [BaseField; 8] {
        self.to_le_bytes().limbs()
    }
}

/// The columns whose cells `columns` give by row, as Stwo commits them: a
/// row's place is the trace coset's in the circle domain, bit-reversed.
pub fn finalize_columns(columns: Vec<Vec<BaseField>>) -> Vec<BaseColumn> {
    columns
        .into_par_iter()
        .map(|rows| {
            let mut column = BaseColumn::from_iter(coset_order_to_circle_domain_order(&rows));
            <SimdBackend as ColumnOps<BaseField>>::bit_reverse_column(&mut column);
            column
        })
        .collect()
}
