mod any_unit;
pub(crate) mod eval;
mod unit;

pub(crate) use unit::{Logup, Unit};
// `AnyUnit` is re-exported through `crate::harness` for the
// unit-isolated prove API.
pub use any_unit::AnyUnit;

#[cfg(feature = "prover")]
pub use any_unit::AnyUnitProver;
#[cfg(feature = "prover")]
pub(crate) use unit::{Fill, UnitProver};

/// The name of the unit type `C`, without its path.
#[cfg(feature = "prover")]
pub(crate) fn unit_name<C>() -> &'static str {
    let path = core::any::type_name::<C>();
    path.rsplit("::").next().unwrap_or(path)
}
