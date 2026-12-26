//! A run's columns as a masked segment proves them: each active unit's
//! preprocessed, main and interaction columns, and its interaction trace
//! with its blinding fraction ([`UnitTraces::interaction`]), each unit at
//! the program's log size exactly ([`masked_device_trace`]).

use num_traits::Zero;
use rayon::prelude::*;
use stwo::core::fields::FieldExpOps;
use stwo::core::fields::m31::BaseField;
use stwo::core::fields::qm31::SecureField;
use stwo::core::utils::{bit_reverse_index, coset_index_to_circle_domain_index};
use stwo::prover::backend::simd::SimdBackend;
use stwo::prover::backend::simd::column::BaseColumn;
use stwo_constraint_framework::PREPROCESSED_TRACE_IDX;

use crate::framework::AnyUnitProver;
use crate::lookups::Relations;
use crate::prove::{
    SegmentError, check_run_length, check_stop, check_transfers, generate_component_traces,
    prepare_run, steps_fit, validate_memory_witnesses,
};
use crate::run::Run;
use crate::trace::component::ComponentTrace;
pub use crate::trace::component::Evaluations;
use crate::unit_idx;

/// A run's units, traced, in a unit set's order: what the masked prover
/// commits.
pub struct UnitTraces {
    components: Vec<&'static dyn AnyUnitProver>,
    traces: Vec<ComponentTrace>,
    /// The per-program CPU the first unit is, of whose trace only the
    /// columns it commits are read; `None` for the full CPU.
    cpu: Option<crate::units::ProgramCpuUnit>,
}

/// `column`'s values overwritten with zeros by volatile writes, which the
/// compiler keeps though nothing reads them after: a witness's column, once
/// it is no longer needed. The allocator gets the zeros back.
#[allow(unsafe_code)]
pub fn wipe_column(column: &mut BaseColumn) {
    use stwo::prover::backend::simd::m31::PackedBaseField;
    for packed in &mut column.data {
        // SAFETY: `packed` is a valid, aligned, exclusive reference.
        unsafe { core::ptr::write_volatile(packed, PackedBaseField::zero()) };
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

/// Each unit's main columns, the witness, wiped when the traces are
/// dropped ([`wipe_column`]); the preprocessed columns are the program's.
impl Drop for UnitTraces {
    fn drop(&mut self) {
        for trace in &mut self.traces {
            trace.original_trace.iter_mut().for_each(wipe_column);
        }
    }
}

/// A run's units, traced as the device's segment (`crate::device`).
pub struct MaskedDeviceTrace {
    /// The units, as a device mask.
    pub active: u32,
    /// Each unit's log size, in `DEVICE_ORDER`: the program's.
    pub log_sizes: Vec<u32>,
    /// φ9..12 at the halt, 32 LE bytes: the one public output.
    pub io: [u8; 32],
    units: UnitTraces,
}

impl core::ops::Deref for MaskedDeviceTrace {
    type Target = UnitTraces;

    fn deref(&self) -> &UnitTraces {
        &self.units
    }
}

impl core::ops::DerefMut for MaskedDeviceTrace {
    fn deref_mut(&mut self) -> &mut UnitTraces {
        &mut self.units
    }
}

impl MaskedDeviceTrace {
    /// The values mixed after the main tree's root: the io-hash
    /// ([`super::device_public_values`]).
    pub fn public(&self) -> Vec<SecureField> {
        super::device_public_values(&self.io)
    }
}

/// The log sizes a device segment is traced at.
#[derive(Clone, Copy, Debug)]
pub enum DeviceSizes<'a> {
    /// The program's, exactly: a run that needs more rows of a unit is
    /// refused ([`SegmentError::Shape`]), one that needs fewer is padded.
    Pinned(&'a [u32]),
    /// At least these: a reference run's sizes, for choosing a program's.
    AtLeast(&'a [u32]),
}

/// `run` traced as the device's segment of a program laid out
/// as `layout`, over the units `shape` names (a device mask) and its CPU,
/// each at its log size in `sizes`: the program's shape, never the run's.
/// The run is taken whole: its first touches are the layout's, its
/// registers at entry the layout's.
pub fn masked_device_trace(
    run: &mut Run,
    layout: &crate::device::DeviceLayout,
    shape: crate::device::DeviceShape,
    sizes: DeviceSizes<'_>,
) -> Result<MaskedDeviceTrace, SegmentError> {
    let (DeviceSizes::Pinned(log_sizes) | DeviceSizes::AtLeast(log_sizes)) = sizes;
    let active = shape.units;
    let units = super::DeviceComponents::units(shape).ok_or(SegmentError::MalformedShape)?;
    if units.len() != log_sizes.len() {
        return Err(SegmentError::MalformedShape);
    }
    check_run_length(run)?;
    check_transfers(run)?;
    check_stop(run)?;
    validate_memory_witnesses(run)?;
    prepare_run(run);
    run.device = Some(alloc::sync::Arc::new(crate::device::DeviceRun::of(
        run,
        layout.clone(),
    )));
    let components: Vec<_> = units
        .iter()
        .map(|&unit| crate::device_component(unit))
        .collect();
    let cpu = shape.program_cpu();
    run.cpu_rows_local = cpu.is_some();
    let pinned = matches!(sizes, DeviceSizes::Pinned(_));
    // A run is refused at its first unit past its size, before any later
    // unit is traced: the CPU, a row a step, before any.
    if pinned && units.first() == Some(&unit_idx::CPU) && !steps_fit(run, log_sizes[0]) {
        return Err(SegmentError::Shape {
            unit: unit_idx::CPU,
            overflow: true,
        });
    }
    let traces = generate_component_traces(run, &components, log_sizes, pinned).map_err(
        |(position, log_size)| SegmentError::Shape {
            unit: units[position],
            overflow: log_size > log_sizes[position],
        },
    )?;
    assert!(
        cpu.is_none() || units.first() == Some(&unit_idx::CPU),
        "the CPU is the first unit"
    );
    if let DeviceSizes::Pinned(log_sizes) = sizes
        && let Some((&unit, (trace, &pinned))) = units
            .iter()
            .zip(traces.iter().zip(log_sizes))
            .find(|(_, (trace, pinned))| trace.log_size != **pinned)
    {
        return Err(SegmentError::Shape {
            unit,
            overflow: trace.log_size > pinned,
        });
    }
    let mut io = [0u8; 32];
    for (bytes, register) in io
        .chunks_exact_mut(8)
        .zip(&run.final_regs[crate::units::device_boundary::IO_REGISTERS])
    {
        bytes.copy_from_slice(&register.to_le_bytes());
    }
    Ok(MaskedDeviceTrace {
        active,
        log_sizes: traces.iter().map(ComponentTrace::log_size).collect(),
        io,
        units: UnitTraces {
            components,
            traces,
            cpu,
        },
    })
}

/// The preprocessed columns of a device program laid out as `layout`,
/// `code` its kernel's empty run, at the shape `shape`,
/// `log_sizes`: what its program id's preprocessed root commits. Refused
/// as [`SegmentError::Shape`] when a table (the code, the jump table, the
/// data, a fixed table's entries, [`crate::shape::FIXED_TABLES`]) needs more
/// rows than its unit's log size: a release artifact's sizes are held to
/// them before any column is generated.
pub fn device_preprocessed(
    code: &Run,
    layout: &crate::device::DeviceLayout,
    shape: crate::device::DeviceShape,
    log_sizes: &[u32],
) -> Result<Evaluations, SegmentError> {
    let units = super::DeviceComponents::units(shape).ok_or(SegmentError::MalformedShape)?;
    if units.len() != log_sizes.len() {
        return Err(SegmentError::MalformedShape);
    }
    check_transfers(code)?;
    let run = empty_device_run(code, layout);
    for (&unit, &log_size) in units.iter().zip(log_sizes) {
        if table_log_size(unit, &run) > log_size {
            return Err(SegmentError::Shape {
                unit,
                overflow: true,
            });
        }
    }
    Ok(units
        .iter()
        .zip(log_sizes)
        .flat_map(|(&unit, &log_size)| {
            crate::device_component(unit).generate_preprocessed_trace(log_size, &run)
        })
        .collect())
}

/// The log size each unit of `shape` needs for its table alone, as a
/// device program fixes it before any run: the code, the jump table and
/// the data of `code` (a run of its kernel, its steps not read) laid out as
/// `layout`, a fixed table's entries ([`crate::shape::FIXED_TABLES`]), and
/// 0 for a unit of no table. No column is generated.
pub fn device_table_sizes(
    code: &Run,
    layout: &crate::device::DeviceLayout,
    shape: crate::device::DeviceShape,
) -> Result<Vec<u32>, SegmentError> {
    let units = super::DeviceComponents::units(shape).ok_or(SegmentError::MalformedShape)?;
    let run = empty_device_run(code, layout);
    Ok(units
        .iter()
        .map(|&unit| table_log_size(unit, &run))
        .collect())
}

/// The run of no step of the device program whose kernel `code` runs,
/// laid out as `layout`: what its tables are read from.
fn empty_device_run(code: &Run, layout: &crate::device::DeviceLayout) -> Run {
    let mut run = Run::new(Vec::new(), code.code.to_vec(), code.bitmask.to_vec())
        .with_jump_table(code.jump_table.to_vec());
    run.device = Some(alloc::sync::Arc::new(crate::device::DeviceRun::empty(
        layout.clone(),
    )));
    run
}

/// The log size device unit `unit` needs for its table alone in `run`, a
/// device program's empty run: 0 for a unit of none.
fn table_log_size(unit: usize, run: &Run) -> u32 {
    use crate::device::device_unit;
    match unit {
        device_unit::PROGRAM_MEMORY => crate::units::program_memory::table_log_size(run),
        device_unit::JUMP_TABLE => crate::units::jump_table::table_log_size(run),
        device_unit::DATA_TABLE => crate::units::word_memory::data::table_log_size(run),
        _ => crate::shape::FIXED_TABLES
            .iter()
            .find(|&&(table, _)| table == unit)
            .map_or(0, |&(_, least)| u32::from(least)),
    }
}

impl UnitTraces {
    /// The preprocessed columns, unit after unit.
    pub fn preprocessed(&self) -> Evaluations {
        self.traces
            .iter()
            .flat_map(|trace| trace.to_circle_evaluation(PREPROCESSED_TRACE_IDX))
            .collect()
    }

    /// Unit `unit`'s main columns (its position among the trace's units),
    /// in bit-reversed order, borrowed: the masked prover interpolates them
    /// a column at a time, with no copy of the trace.
    pub fn main(&self, unit: usize) -> Vec<&BaseColumn> {
        match (self.traces.get(unit), &self.cpu) {
            (None, _) => Vec::new(),
            (Some(trace), Some(cpu)) if unit == 0 => cpu.committed(trace).collect(),
            (Some(trace), _) => trace.original_trace.iter().collect(),
        }
    }

    /// Each unit's main columns, in bit-reversed order, to change: what a
    /// forged trace starts from. The soundness gates' seam alone. A cut
    /// CPU's columns are its full trace's: a change to a cut column reaches
    /// no proof.
    #[cfg(feature = "seeded-masks")]
    pub fn main_columns_mut(&mut self) -> impl Iterator<Item = &mut Vec<BaseColumn>> {
        self.traces
            .iter_mut()
            .map(|trace| &mut trace.original_trace)
    }

    /// Each unit's preprocessed columns, in bit-reversed order, to change: a
    /// table or code the prover chooses. The soundness gates' seam alone.
    #[cfg(feature = "seeded-masks")]
    pub fn preprocessed_columns_mut(&mut self) -> impl Iterator<Item = &mut Vec<BaseColumn>> {
        self.traces
            .iter_mut()
            .map(|trace| &mut trace.preprocessed_trace)
    }

    /// Each unit's interaction columns and claimed sum under `relations`,
    /// its blinding fraction `(numerator, denominator)` in `blinding` (on the
    /// first row of the coset, zero on every other) joined to its last batch:
    /// the running sum, the last column, takes it at the first row and its
    /// share of the shift on every row.
    pub fn interaction(
        &self,
        relations: &Relations,
        blinding: &[(SecureField, SecureField)],
    ) -> Vec<(Evaluations, SecureField)> {
        self.components
            .par_iter()
            .zip(&self.traces)
            .enumerate()
            .map(|(index, (component, trace))| {
                let (columns, claimed_sum) = match &self.cpu {
                    Some(cpu) if index == 0 => cpu.interaction_trace(trace, relations),
                    _ => component.generate_interaction_trace(trace, relations),
                };
                let blind = blinding
                    .get(index)
                    .map_or(SecureField::zero(), |&(numerator, denominator)| {
                        numerator * denominator.inverse()
                    });
                blinded(columns, claimed_sum, trace.log_size, blind)
            })
            .collect()
    }
}

/// `columns`, a unit's interaction trace, with `blind` added to its last
/// batch at the coset's first row: its running sum (the last four columns)
/// moved by `blind·(1 − (r + 1)/N)` at coset row `r` of `N`, which adds
/// `blind` at row 0 and `blind/N` to the shift, the claimed sum `blind`.
fn blinded(
    mut columns: Evaluations,
    claimed_sum: SecureField,
    log_size: u32,
    blind: SecureField,
) -> (Evaluations, SecureField) {
    if blind.is_zero() {
        return (columns, claimed_sum);
    }
    assert!(
        columns.len() >= 4,
        "a unit with no fraction has no running sum to blind"
    );
    let rows = 1usize << log_size;
    let step = blind * BaseField::from(rows as u32).inverse();
    let first = columns.len() - 4;
    let mut running = columns.split_off(first);
    let mut values: Vec<&mut [BaseField]> = running
        .iter_mut()
        .map(|column| column.values.as_mut_slice())
        .collect();
    let mut shift = blind;
    for row in 0..rows {
        shift -= step;
        let at = bit_reverse_index(coset_index_to_circle_domain_index(row, log_size), log_size);
        for (column, limb) in values.iter_mut().zip(shift.to_m31_array()) {
            column[at] += limb;
        }
    }
    columns.extend(running);
    (columns, claimed_sum + blind)
}

impl super::DeviceComponents {
    /// The units' provers, in the set's order.
    pub fn provers(&self) -> Vec<&dyn stwo::prover::ComponentProver<SimdBackend>> {
        self.components
            .iter()
            .map(|component| &**component)
            .collect()
    }
}
