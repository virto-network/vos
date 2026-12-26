//! The chips a system chip declares by a trait, since it cannot depend on
//! their crates: what it sends is what the chip takes.

use vos_chip::context::Method;
use vos_homes::msg as homes;
use vos_personal::home::msg as declared;
use vos_personal::wire::PersonalError;

/// `declared` sends the bytes `taken` does, to the same handler; the
/// method's id.
fn same<D: Method, T: Method>(declared: D, taken: T) -> u32 {
    assert_eq!((D::ID, D::NAME), (T::ID, T::NAME));
    assert_eq!(declared.encode(), taken.encode(), "{}", T::NAME);
    T::ID.0
}

#[test]
fn personal_sends_homes_what_it_takes() {
    let (nullifier, keys) = ([1; 32], vec![[2; 32], [3; 32]]);
    let error = PersonalError::Assigned;
    let mut held = [
        same(declared::Assigned {}, homes::Assigned {}),
        same(declared::Refused { error }, homes::Refused { error }),
        same(declared::Record { nullifier }, homes::Record { nullifier }),
        same(declared::Forget { nullifier }, homes::Forget { nullifier }),
        same(
            declared::Rekey { keys: keys.clone() },
            homes::Rekey { keys },
        ),
    ];
    let mut methods: Vec<u32> = declared::METHODS.iter().map(|(_, id)| id.0).collect();
    held.sort_unstable();
    methods.sort_unstable();
    assert_eq!(held.as_slice(), methods, "every method declared");
}
