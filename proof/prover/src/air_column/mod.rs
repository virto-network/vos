//! A chip's columns in one tree: a struct of their values at a row, which
//! its constraints read, and an enum of their names, by which its trace is
//! filled. [`Columns`] derives both from the struct.

use core::fmt::Debug;

pub use vos_pvm_prover_derive::Columns;

/// A chip's columns in one tree, by name: a variant a field of the struct
/// that declares them, in the commitment's order.
pub trait AirColumn: Copy + Debug + 'static {
    /// How many columns the variants stand for, together.
    const COLUMNS_NUM: usize;

    /// Every variant, in the commitment's order.
    const ALL_VARIANTS: &'static [Self];

    /// The struct that declares them: every column's value at a row.
    type Row<F>;

    /// The values at the next row of the columns read there
    /// (`#[next_row]`); `()` where none is.
    type NextRow<F>;

    /// How many columns this variant stands for.
    fn size(self) -> usize;

    /// The place of its first column in the tree.
    fn offset(self) -> usize;

    /// Whether the constraints read it at the next row as well
    /// (`#[next_row]`).
    fn next_row(self) -> bool;

    /// The row whose values are `values`, one a column.
    fn read<F: Clone>(values: &[F]) -> Self::Row<F>;

    /// What is read of the next row, whose values are `values`, one a
    /// column.
    fn read_next<F: Clone>(values: &[F]) -> Self::NextRow<F>;

    /// Its values in `row`.
    fn of<F>(self, row: &Self::Row<F>) -> &[F];
}

/// The columns of the tree fixed before a run, each known by an id.
pub trait PreprocessedAirColumn: AirColumn {
    /// Every column's id, in the commitment's order.
    const PREPROCESSED_IDS: &'static [&'static str];
}

/// The names in `lists`, one list after another.
#[doc(hidden)]
pub const fn joined<C: Copy, const N: usize>(lists: &[&[C]]) -> [C; N] {
    let mut all = [lists[0][0]; N];
    let (mut list, mut at) = (0, 0);
    while list < lists.len() {
        let mut name = 0;
        while name < lists[list].len() {
            all[at] = lists[list][name];
            (name, at) = (name + 1, at + 1);
        }
        list += 1;
    }
    all
}

/// The columns of a chip that has none in the tree.
#[derive(Clone, Copy, Debug)]
pub enum NoColumn {}

impl AirColumn for NoColumn {
    const COLUMNS_NUM: usize = 0;
    const ALL_VARIANTS: &'static [Self] = &[];

    type Row<F> = ();
    type NextRow<F> = ();

    fn size(self) -> usize {
        match self {}
    }

    fn offset(self) -> usize {
        match self {}
    }

    fn next_row(self) -> bool {
        match self {}
    }

    fn read<F: Clone>(_: &[F]) {}

    fn read_next<F: Clone>(_: &[F]) {}

    fn of<F>(self, _: &()) -> &[F] {
        match self {}
    }
}

impl PreprocessedAirColumn for NoColumn {
    const PREPROCESSED_IDS: &'static [&'static str] = &[];
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A column's id is its struct's prefix, its field and its place in the
    /// field, and in each of its arrays.
    #[test]
    fn a_fixed_columns_id_names_it() {
        #[derive(Columns)]
        #[columns(Name, ids = "abc")]
        pub struct Fixed<F> {
            pub is_first: F,
            pub a_1: [F; 2],
            pub slot: [[F; 1]; 2],
        }

        let ids = [
            "abc_is_first_0",
            "abc_a_1_0",
            "abc_a_1_1",
            "abc_slot_0_0",
            "abc_slot_1_0",
        ];
        assert_eq!(Name::PREPROCESSED_IDS, ids);
        assert_eq!(Name::COLUMNS_NUM, 5);
        let fixed = Name::read(&[1, 2, 3, 4, 5]);
        assert_eq!(fixed.is_first, 1);
        assert_eq!(fixed.a_1, [2, 3]);
        assert_eq!(fixed.slot, [[4], [5]]);
        assert_eq!(Name::A1.of(&fixed), [2, 3]);
    }

    /// The columns follow each other in the order of the fields, and each is
    /// read from its own place, at the row and at the next.
    #[test]
    fn the_fields_columns_follow_each_other() {
        #[derive(Columns)]
        #[columns(Name)]
        pub struct Row<F> {
            pub val_r_nz: [F; 4],
            #[next_row]
            pub is32_bit: F,
            #[next_row]
            pub words: [[F; 2]; 3],
        }

        let names = Name::ALL_VARIANTS;
        assert_eq!(names, [Name::ValRNz, Name::Is32Bit, Name::Words]);
        let places = names.iter().map(|name| (name.offset(), name.size()));
        assert_eq!(places.collect::<Vec<_>>(), [(0, 4), (4, 1), (5, 6)]);
        assert_eq!(Name::COLUMNS_NUM, 11);
        assert!(names.iter().all(|&n| n.next_row() == (n != Name::ValRNz)));

        let values: Vec<usize> = (0..11).collect();
        let row = Name::read(&values);
        assert_eq!(row.val_r_nz, [0, 1, 2, 3]);
        assert_eq!(row.is32_bit, 4);
        assert_eq!(row.words, [[5, 6], [7, 8], [9, 10]]);
        for name in names {
            assert_eq!(name.of(&row), &values[name.offset()..][..name.size()]);
        }
        let next = Name::read_next(&values);
        assert_eq!((next.is32_bit, next.words), (row.is32_bit, row.words));
    }

    /// A group's columns are where its field is, by the group's own names.
    #[test]
    fn a_groups_columns_are_where_its_field_is() {
        #[derive(Columns)]
        #[columns(GroupName)]
        pub struct Group<F> {
            pub a: [F; 2],
            #[next_row]
            pub b: F,
        }

        #[derive(Columns)]
        #[columns(Name)]
        pub struct Row<F> {
            pub first: F,
            #[columns(GroupName)]
            #[next_row]
            pub read_next: Group<F>,
            #[columns(GroupName)]
            pub here: Group<F>,
            pub last: F,
        }

        let names = [
            Name::First,
            Name::ReadNext(GroupName::A),
            Name::ReadNext(GroupName::B),
            Name::Here(GroupName::A),
            Name::Here(GroupName::B),
            Name::Last,
        ];
        assert_eq!(Name::ALL_VARIANTS, names);
        let places = names.iter().map(|name| (name.offset(), name.size()));
        let expected = [(0, 1), (1, 2), (3, 1), (4, 2), (6, 1), (7, 1)];
        assert_eq!(places.collect::<Vec<_>>(), expected);
        assert_eq!(Name::COLUMNS_NUM, 8);
        let read_next = Name::ReadNext(GroupName::B);
        assert!(names.iter().all(|&n| n.next_row() == (n == read_next)));

        let values: Vec<usize> = (0..8).collect();
        let row = Name::read(&values);
        assert_eq!((row.first, row.last), (0, 7));
        assert_eq!((row.read_next.a, row.here.b), ([1, 2], 6));
        for name in names {
            assert_eq!(name.of(&row), &values[name.offset()..][..name.size()]);
        }
        assert_eq!(Name::read_next(&values).read_next.b, 3);
    }
}
