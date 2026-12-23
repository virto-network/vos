//! How a chip names its columns: an enum a tree, whose variants stand for
//! one or more columns side by side.

use core::fmt::Debug;

pub use vos_pvm_prover_derive::{AirColumn, PreprocessedAirColumn};

/// A chip's columns in one tree, by name. Derived; the order the variants
/// are declared in is the commitment's.
pub trait AirColumn: Copy + Debug + 'static {
    /// How many columns the variants stand for, together.
    const COLUMNS_NUM: usize;

    /// Every variant, in the commitment's order.
    const ALL_VARIANTS: &'static [Self];

    /// How many columns this variant stands for.
    fn size(self) -> usize;

    /// The place of its first column in the tree.
    fn offset(self) -> usize;

    /// Whether the constraints read it at the next row as well
    /// (`#[mask_next_row]`).
    fn mask_next_row(self) -> bool;
}

/// The columns of the tree fixed before a run, each known by an id.
pub trait PreprocessedAirColumn: AirColumn {
    /// Every column's id, in the commitment's order.
    const PREPROCESSED_IDS: &'static [&'static str];
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A column's id is its enum's prefix, its variant in snake case and its
    /// place in the variant.
    #[test]
    fn a_preprocessed_columns_id_names_it() {
        #[derive(Debug, Copy, Clone, PreprocessedAirColumn)]
        #[preprocessed_prefix = "abc"]
        enum Test {
            #[size = 1]
            IsFirst,
            #[size = 2]
            A1,
        }

        assert_eq!(
            Test::PREPROCESSED_IDS,
            ["abc_is_first_0", "abc_a_1_0", "abc_a_1_1"]
        );
        assert_eq!(Test::COLUMNS_NUM, 3);
    }

    #[test]
    fn the_variants_columns_follow_each_other() {
        #[derive(Debug, Copy, Clone, PartialEq, AirColumn)]
        enum Test {
            #[size = 4]
            A,
            #[size = 1]
            #[mask_next_row]
            B,
            #[size = 6]
            C,
        }

        let columns = Test::ALL_VARIANTS;
        assert_eq!(columns, [Test::A, Test::B, Test::C]);
        let places: Vec<_> = columns.iter().map(|c| (c.offset(), c.size())).collect();
        assert_eq!(places, [(0, 4), (4, 1), (5, 6)]);
        assert_eq!(Test::COLUMNS_NUM, 11);
        assert!(columns.iter().all(|&c| c.mask_next_row() == (c == Test::B)));
    }

    #[test]
    fn row_view_has_a_field_per_column() {
        #[derive(Debug, Copy, Clone, AirColumn)]
        #[row = "TestRow"]
        enum Test {
            #[size = 2]
            ValRPartNZ,
            #[size = 1]
            #[mask_next_row]
            Is32Bit,
        }

        let row = TestRow {
            val_r_part_nz: [1, 2],
            is32_bit: [3],
            is32_bit_next: [4],
        };
        assert_eq!(row.column(Test::ValRPartNZ), &[1, 2]);
        assert_eq!(row.column(Test::Is32Bit), &[3]);
        assert_eq!(row.is32_bit_next, [4]);
    }
}
