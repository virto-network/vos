//! A table's scans: each reads the rows it says, in the table's order.

use vos_chip::prelude::*;
use vos_chip::testing::Agent;

#[chip]
struct Shelf {
    pairs: Table<(u8, Vec<u8>), u32, Ordered>,
    triples: CommittedMap<(u8, u16, String), u32, Ordered>,
    nothing: Table<([u8; 0], [u8; 0]), u32, Ordered>,
    books: Table<(u32, u64), Vec<u8>, Ordered>,
}

#[messages]
impl Shelf {}

const FIRSTS: [u8; 4] = [0, 1, 254, 255];

/// Second parts, one of no bytes and some that start as another ends.
fn rests() -> Vec<Vec<u8>> {
    let rests: [&[u8]; 6] = [&[], &[0], &[0, 0], &[1], &[255], &[255, 255]];
    rests.map(<[u8]>::to_vec).into()
}

/// `check` on a shelf that keeps, of every pair, the ones `kept` says.
fn with_pairs(kept: impl Fn(usize) -> bool, check: impl FnOnce(&Shelf)) {
    let mut agent = Agent::default();
    let shelf = agent.install::<Shelf>();
    agent.update(shelf, |shelf| {
        let pairs = FIRSTS
            .into_iter()
            .flat_map(|a| rests().into_iter().map(move |b| (a, b)));
        for (at, pair) in pairs.enumerate().filter(|(at, _)| kept(*at)) {
            shelf.pairs.insert(&pair, &(at as u32));
        }
    });
    agent.read(shelf, check);
}

#[test]
fn a_prefix_is_the_rows_that_start_with_it() {
    for step in 1..=5 {
        with_pairs(
            |at| at % step == 0,
            |shelf| {
                let all: Vec<_> = shelf.pairs.iter().collect();
                assert!(all.is_sorted_by_key(|(key, _)| key.clone()));
                for first in FIRSTS {
                    let of_first = all.iter().filter(|((a, _), _)| *a == first);
                    let of_first: Vec<_> = of_first
                        .map(|((_, b), value)| (b.clone(), *value))
                        .collect();
                    let scan = shelf.pairs.prefix(&first);
                    assert_eq!(scan.collect::<Vec<_>>(), of_first);
                    for after in rests() {
                        let scan = shelf.pairs.prefix(&first).after(&after);
                        let later: Vec<_> = of_first
                            .iter()
                            .filter(|(b, _)| *b > after)
                            .cloned()
                            .collect();
                        assert_eq!(scan.collect::<Vec<_>>(), later);
                    }
                }
            },
        );
    }
}

#[test]
fn a_scan_starts_after_a_key() {
    with_pairs(
        |at| at % 2 == 0,
        |shelf| {
            let all: Vec<_> = shelf.pairs.iter().collect();
            assert_eq!(shelf.pairs.iter().after(None).collect::<Vec<_>>(), all);
            assert_eq!(shelf.pairs.first().as_ref(), all.first());
            for after in FIRSTS
                .into_iter()
                .flat_map(|a| rests().into_iter().map(move |b| (a, b)))
            {
                let later: Vec<_> = all
                    .iter()
                    .filter(|(key, _)| *key > after)
                    .cloned()
                    .collect();
                let scan = shelf.pairs.iter().after(&after);
                assert_eq!(scan.collect::<Vec<_>>(), later);
                assert_eq!(shelf.pairs.iter().after(Some(&after)).count(), later.len());
            }
        },
    );
}

#[test]
fn a_key_of_three_parts_is_read_by_one_or_two() {
    let mut agent = Agent::default();
    let shelf = agent.install::<Shelf>();
    let names = ["", "a", "ab"].map(String::from);
    let keys: Vec<(u8, u16, String)> = [0, 255u8]
        .into_iter()
        .flat_map(|a| [0, 255, 256, u16::MAX].map(|b| (a, b)))
        .flat_map(|(a, b)| names.clone().map(|c| (a, b, c)))
        .collect();
    agent.update(shelf, |shelf| {
        for (at, key) in keys.iter().enumerate() {
            shelf.triples.insert(key, &(at as u32));
        }
        shelf.nothing.insert(&([], []), &7);
    });
    agent.read(shelf, |shelf| {
        let rows: Vec<_> = keys.iter().cloned().zip(0u32..).collect();
        for first in [0, 255] {
            let of_one = rows.iter().filter(|((a, _, _), _)| *a == first);
            let of_one: Vec<_> = of_one
                .map(|((_, b, c), value)| ((*b, c.clone()), *value))
                .collect();
            assert_eq!(shelf.triples.prefix(&first).collect::<Vec<_>>(), of_one);
            for second in [0, 255, 256, u16::MAX] {
                let of_two = of_one.iter().filter(|((b, _), _)| *b == second);
                let of_two: Vec<_> = of_two.map(|((_, c), value)| (c.clone(), *value)).collect();
                let scan = shelf.triples.prefix(&(first, second));
                assert_eq!(scan.collect::<Vec<_>>(), of_two);
            }
        }
        assert_eq!(shelf.triples.prefix(&9u8).count(), 0);
        assert_eq!(shelf.nothing.prefix(&[]).collect::<Vec<_>>(), [([], 7)]);
    });
}

/// Rows of many fetches, some larger than the first one asks for, and
/// removed as they are read.
#[test]
fn a_scan_goes_on_past_a_fetch() {
    let mut agent = Agent::default();
    let shelf = agent.install::<Shelf>();
    let book = |at: u64| vec![at as u8; [10, 900, 5_000, 40_000][at as usize % 4]];
    for shop in 1..=3 {
        agent.update(shelf, |shelf| {
            for at in 0..20 {
                shelf.books.insert(&(shop, at), &book(at));
            }
        });
    }
    agent.update(shelf, |shelf| {
        let mut seen = 0;
        for (at, bytes) in shelf.books.prefix(&2) {
            assert_eq!((at, &bytes), (seen, &book(at)));
            shelf.books.remove(&(2, at));
            seen += 1;
        }
        assert_eq!(seen, 20);
        assert_eq!(shelf.books.prefix(&2).next(), None);
        let mut rest = shelf.books.iter();
        assert_eq!(rest.by_ref().count(), 40);
        shelf.books.insert(&(9, 0), &book(0));
        assert_eq!(rest.next(), None);
        for at in 0..4 {
            assert_eq!(shelf.books.first(), Some(((1, at), book(at))));
            shelf.books.remove(&(1, at));
        }
    });
    // A row written ahead of the scan, past its fetch, is read by it.
    agent.update(shelf, |shelf| {
        let mut read = Vec::new();
        for (at, _) in shelf.books.prefix(&3) {
            if at < 20 {
                shelf.books.insert(&(3, 100 + at), &book(at));
            }
            read.push(at);
        }
        assert_eq!(read, (0..20).chain(100..120).collect::<Vec<_>>());
    });
}
