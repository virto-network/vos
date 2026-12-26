//! The device's segment AIR masked: variant (c) (`docs/design/proving.md`
//! §5) over the device's units (`crate::device`), a component set the
//! masked prover and verifier take
//! (`vos_pvm_recursion_air::masking::MaskedComponents`).
//!
//! - **A unit masked** ([`MaskedUnitEval`]): its constraints and fractions,
//!   then its blinding columns `b` (one QM31) and their fraction
//!   `b / combine_B(1)`, joined to the unit's last batch of fractions, so the
//!   blinding adds neither an interaction column nor a degree; the unit's own
//!   batching (its `Logup`) otherwise. The constraints are bounded at
//!   `log_size + 2`.
//! - **The set** ([`DeviceComponents`]): the units a device shape names, in
//!   [`DEVICE_ORDER`](crate::device::DEVICE_ORDER), each at its log size;
//!   the relations drawn unit by unit in that order.
//! - **The public sum:** the claimed sum the public values fix stays
//!   unblinded, every other is blinded. It is DeviceIoUnit's alone,
//!   recomputed from the io-hash ([`device_bound_sums`]): the run's entry is
//!   the program's and its exit hidden but for φ9..12.
//!
//! Every unit pads to a floor of at least four times its `h`: the fixed
//! tables repeat their entries with no multiplicity, the boundaries add rows
//! that claim nothing. Each unit is at its program's log size
//! ([`DeviceSizes::Pinned`]), never the run's, so the shape does not depend
//! on the witness. The unmasked segment formats never read this module.

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::array::from_fn;

use num_traits::{One, Zero};
use stwo::core::air::Component;
use stwo::core::channel::{Blake2sM31Channel, Channel};
use stwo::core::fields::m31::BaseField;
use stwo::core::fields::qm31::SecureField;
use stwo_constraint_framework::{
    EvalAtRow, FrameworkComponent, FrameworkEval, InfoEvaluator, RelationEntry,
    TraceLocationAllocator,
};
use vos_pvm_recursion_air::masking::{
    BLIND_COLUMNS, BlindRelation, MASKED_LOG_CONSTRAINT_EXPANSION, MaskedComponents,
};

use crate::device::DeviceShape;
use crate::framework::{AnyUnit, Unit};
use crate::lookups::{Relations, UnitRelations};
use crate::{UnitVisitor, unit_idx};

#[cfg(feature = "prover")]
mod trace;
#[cfg(feature = "prover")]
pub use trace::{
    DeviceSizes, Evaluations, MaskedDeviceTrace, UnitTraces, device_preprocessed,
    device_table_sizes, masked_device_trace, wipe_column,
};

/// A unit's evaluation as the masked segment proves it: the unit's
/// constraints and fractions, its blinding columns and their fraction joined
/// to its last batch, at the bound `log_size + 2`.
pub struct MaskedUnitEval<C: Unit + 'static> {
    unit: C,
    log_size: u32,
    relations: C::Relations,
    blind: BlindRelation,
    /// The batch of each of the unit's fractions a row, then of the
    /// blinding's, joined to the last.
    batching: Vec<usize>,
}

impl<C: Unit + Copy + 'static> MaskedUnitEval<C> {
    fn new(unit: &C, log_size: u32, relations: C::Relations, blind: &BlindRelation) -> Self {
        Self {
            unit: *unit,
            log_size,
            relations,
            blind: blind.clone(),
            batching: C::LOGUP.batches(fractions(unit), 1),
        }
    }
}

/// The fractions `unit` adds a row: at least one for every segment unit,
/// each reading a relation (`Logup::batches` and the interaction's blinding
/// both take the last batch to exist).
fn fractions<C: Unit>(unit: &C) -> usize {
    let mut info = InfoEvaluator::empty();
    let trace_eval = unit.trace_eval(&mut info);
    unit.add_constraints(&mut info, trace_eval, &C::Relations::dummy());
    let n = info.logup.fracs.len();
    C::LOGUP.finalize(&mut info);
    n
}

impl<C: Unit + 'static> FrameworkEval for MaskedUnitEval<C> {
    fn log_size(&self) -> u32 {
        self.log_size
    }

    fn max_constraint_log_degree_bound(&self) -> u32 {
        self.log_size + MASKED_LOG_CONSTRAINT_EXPANSION
    }

    fn evaluate<E: EvalAtRow>(&self, mut eval: E) -> E {
        let trace_eval = self.unit.trace_eval(&mut eval);
        self.unit
            .add_constraints(&mut eval, trace_eval, &self.relations);
        let b: [E::F; BLIND_COLUMNS] = from_fn(|_| eval.next_trace_mask());
        eval.add_to_relation(RelationEntry::new(
            &self.blind,
            E::combine_ef(b),
            &[E::F::one()],
        ));
        eval.finalize_logup_batched(&self.batching);
        eval
    }
}

type Boxed = Box<crate::DynComponent>;

/// DeviceIoUnit's position among `active`'s units, a device mask's.
pub fn device_io_position(active: u32) -> Option<usize> {
    crate::device::is_device_mask(active)
        .then(|| {
            crate::device::device_units_of_mask(active)
                .position(|unit| unit == crate::device::device_unit::DEVICE_IO)
        })
        .flatten()
}

/// The device profile's masked segment (`crate::device`): the units a
/// device shape names, masked, at their log sizes, in
/// [`DEVICE_ORDER`](crate::device::DEVICE_ORDER); its CPU the program's
/// ([`DeviceShape`]), its memory ledger a row a word, the io-hash's claimed
/// sum (DeviceIoUnit's) its one public sum.
pub struct DeviceComponents {
    active: DeviceShape,
    log_sizes: Vec<u32>,
    components: Vec<Boxed>,
}

impl DeviceComponents {
    /// The units `active` names, in commitment order; `None` when it is not
    /// a device mask.
    pub fn units(active: DeviceShape) -> Option<Vec<usize>> {
        crate::device::is_device_mask(active.units)
            .then(|| crate::device::device_units_of_mask(active.units).collect())
    }
}

/// Calls `visitor` with the unit at `index`, as `active` holds it.
fn visit<V: UnitVisitor>(active: DeviceShape, index: usize, visitor: V) -> V::Output {
    match active.program_cpu() {
        Some(cpu) if index == unit_idx::CPU => visitor.visit(&cpu),
        _ => crate::visit_device_unit(index, visitor),
    }
}

/// A unit masked, its columns allocated after those before it.
struct Build<'a> {
    allocator: &'a mut TraceLocationAllocator,
    relations: &'a Relations,
    blind: &'a BlindRelation,
    log_size: u32,
    claimed_sum: SecureField,
}

impl UnitVisitor for Build<'_> {
    type Output = Boxed;

    fn visit<C>(self, unit: &C) -> Boxed
    where
        C: Unit + Copy + Sync + 'static,
        C::Relations: Sync + 'static,
    {
        Box::new(FrameworkComponent::new(
            self.allocator,
            MaskedUnitEval::new(
                unit,
                self.log_size,
                C::Relations::get(self.relations),
                self.blind,
            ),
            self.claimed_sum,
        ))
    }
}

/// A unit's relations drawn from a channel, those already drawn kept.
struct Draw<'a, Ch> {
    relations: &'a mut Relations,
    channel: &'a mut Ch,
}

impl<Ch: Channel> UnitVisitor for Draw<'_, Ch> {
    type Output = ();

    fn visit<C>(self, _: &C)
    where
        C: Unit + Copy + Sync + 'static,
        C::Relations: Sync + 'static,
    {
        C::Relations::draw(self.relations, self.channel);
    }
}

impl DeviceComponents {
    /// The units `active` names under `relations` and `blind`, at
    /// `log_sizes` with `claimed_sums`; `None` unless each count is the
    /// mask's.
    pub fn build(
        active: DeviceShape,
        relations: &Relations,
        blind: &BlindRelation,
        log_sizes: &[u32],
        claimed_sums: &[SecureField],
    ) -> Option<Self> {
        let units = Self::units(active)?;
        if units.len() != log_sizes.len() || claimed_sums.len() != log_sizes.len() {
            return None;
        }
        let allocator = &mut TraceLocationAllocator::default();
        let components = units
            .into_iter()
            .zip(log_sizes)
            .zip(claimed_sums)
            .map(|((unit, &log_size), &claimed_sum)| {
                visit(
                    active,
                    unit,
                    Build {
                        allocator,
                        relations,
                        blind,
                        log_size,
                        claimed_sum,
                    },
                )
            })
            .collect();
        Some(Self {
            active,
            log_sizes: log_sizes.to_vec(),
            components,
        })
    }
}

impl MaskedComponents for DeviceComponents {
    type Relations = Relations;
    type Active = DeviceShape;

    fn draw_relations(active: DeviceShape, channel: &mut impl Channel) -> Relations {
        let mut relations = Relations::default();
        for unit in Self::units(active).unwrap_or_default() {
            visit(
                active,
                unit,
                Draw {
                    relations: &mut relations,
                    channel: &mut *channel,
                },
            );
        }
        relations
    }

    fn new(
        active: DeviceShape,
        relations: &Relations,
        blind: &BlindRelation,
        log_sizes: &[u32],
        claimed_sums: &[SecureField],
    ) -> Option<Self> {
        Self::build(active, relations, blind, log_sizes, claimed_sums)
    }

    fn layout(active: DeviceShape, log_sizes: &[u32]) -> Option<Self> {
        let channel = &mut Blake2sM31Channel::default();
        let relations = Self::draw_relations(active, channel);
        let blind = BlindRelation::draw(channel);
        Self::build(
            active,
            &relations,
            &blind,
            log_sizes,
            &alloc::vec![SecureField::zero(); log_sizes.len()],
        )
    }

    fn active(&self) -> DeviceShape {
        self.active
    }

    fn log_sizes(&self) -> &[u32] {
        &self.log_sizes
    }

    fn public_sums(&self) -> Vec<usize> {
        device_io_position(self.active.units).into_iter().collect()
    }

    fn preprocessed_log_sizes(&self) -> Vec<u32> {
        Self::units(self.active)
            .unwrap_or_default()
            .into_iter()
            .zip(&self.log_sizes)
            .flat_map(|(unit, &log_size)| {
                AnyUnit::preprocessed_trace_sizes(crate::device_component(unit), log_size)
            })
            .collect()
    }

    fn components(&self) -> Vec<&dyn Component> {
        self.components
            .iter()
            .map(|component| &**component as &dyn Component)
            .collect()
    }

    fn bind<'a>(
        &'a self,
        relations: &Relations,
        blind: &BlindRelation,
        claimed_sums: &[SecureField],
    ) -> Option<Vec<Box<dyn Component + 'a>>> {
        let set = Self::build(self.active, relations, blind, &self.log_sizes, claimed_sums)?;
        Some(
            set.components
                .into_iter()
                .map(|component| component as Box<dyn Component + 'a>)
                .collect(),
        )
    }
}

/// The values a device proof's transcript mixes after the main tree's
/// root: its io-hash (φ9..12 at the halt, 32 LE bytes), one M31 a byte,
/// four a QM31. Nothing else of the run is public.
pub fn device_public_values(io: &[u8; 32]) -> Vec<SecureField> {
    io.chunks(4)
        .map(|bytes| SecureField::from_m31_array(from_fn(|i| BaseField::from(u32::from(bytes[i])))))
        .collect()
}

/// Whether DeviceIoUnit's claimed sum, among `claimed_sums` in the order of
/// `active`'s units, is the one io-hash `io` fixes under `relations`.
pub fn device_bound_sums(
    active: u32,
    io: &[u8; 32],
    relations: &Relations,
    claimed_sums: &[SecureField],
) -> bool {
    device_io_position(active)
        .and_then(|at| claimed_sums.get(at))
        .is_some_and(|&sum| {
            let io_relation: &crate::lookups::IoHashLookupElements = relations.as_ref();
            sum == crate::units::device_boundary::io_claimed_sum(io_relation, io)
        })
}

/// A unit of the device's masked segment of shape `shape` driven at
/// `log_size` through `eval`, under `relations` and `blind`: the masked
/// evaluation, which the degree audit walks. `unit` is its shared index
/// (`device::device_unit`).
pub fn drive_masked_device_unit<E: EvalAtRow>(
    shape: DeviceShape,
    unit: usize,
    log_size: u32,
    relations: &Relations,
    blind: &BlindRelation,
    eval: E,
) -> E {
    struct Drive<'a, E> {
        log_size: u32,
        relations: &'a Relations,
        blind: &'a BlindRelation,
        eval: E,
    }

    impl<E: EvalAtRow> UnitVisitor for Drive<'_, E> {
        type Output = E;

        fn visit<C>(self, unit: &C) -> E
        where
            C: Unit + Copy + Sync + 'static,
            C::Relations: Sync + 'static,
        {
            MaskedUnitEval::new(
                unit,
                self.log_size,
                C::Relations::get(self.relations),
                self.blind,
            )
            .evaluate(self.eval)
        }
    }

    visit(
        shape,
        unit,
        Drive {
            log_size,
            relations,
            blind,
            eval,
        },
    )
}
