#![cfg(feature = "debug-internals")]

//! Negative AIR gates for the register ledger: every read returns the
//! latest earlier write of its register.
//!
//! The forgery: `φ2 = φ2 + φ1` writes 12 to φ2 at timestamp 1, and the step
//! at timestamp 2 reads φ2 as its stale 5. The honest ledger refuses the
//! read: it follows the write of 12. A forger places it elsewhere in the
//! ledger, filling every column as the unit's own trace does, and the
//! ledger must still refuse it.

use crate::forge::{accepts, check_unit, traced};
use stwo::core::fields::m31::BaseField;
use vos_pvm::PVM_REGISTER_COUNT;
use vos_pvm::instruction::Opcode;
use vos_pvm::interpreter::Interpreter;
use vos_pvm_prover::AirColumn;
use vos_pvm_prover::Run;
use vos_pvm_prover::core::tracing::TracingPvm;
use vos_pvm_prover::framework_access::Relations;
use vos_pvm_prover::harness::{AnyUnit, AnyUnitProver};
use vos_pvm_prover::poseidon2::Poseidon2M31Channel;
use vos_pvm_prover::trace::builder::TraceBuilder;
use vos_pvm_prover::trace::component::ComponentTrace;
use vos_pvm_prover::units::register_memory::{Column as Ledger, RegEntry, build_entries};
use vos_pvm_prover::units::{
    RegisterMemoryBoundaryUnit, RegisterMemoryClosingUnit, RegisterMemoryUnit,
};

/// `φ2 = φ2 + φ1` (5 + 7 = 12), `φ3 = φ2 + φ2`, a trap; the second step
/// forged to read φ2 as 5 and write 10.
fn run() -> Run {
    let code = vec![
        Opcode::Add64 as u8,
        (1 << 4) | 2,
        2,
        Opcode::Add64 as u8,
        (2 << 4) | 2,
        3,
        Opcode::Trap as u8,
    ];
    let bitmask = vec![1, 0, 0, 1, 0, 0, 1];
    let mut registers = [0u64; PVM_REGISTER_COUNT];
    registers[1] = 7;
    registers[2] = 5;
    let pvm = Interpreter::new(
        code.clone(),
        bitmask.clone(),
        vec![],
        registers,
        vec![0; 1 << 16],
        10_000,
    );
    let mut tracer = TracingPvm::new(pvm);
    assert_eq!(tracer.run(), vos_pvm::ExitReason::Panic);
    let mut steps = tracer.into_trace();
    assert_eq!(steps[0].regs_after[2], 12);
    steps[1].regs_before[2] = 5;
    steps[1].regs_after[3] = 10;
    steps[2].regs_before[3] = 10;
    steps[2].regs_after[3] = 10;
    Run::new(steps, code, bitmask).with_initial_regs(registers)
}

/// A row of the ledger: an entry, or padding.
#[derive(Clone)]
enum Row {
    Entry(RegEntry),
    Padding,
}

impl Row {
    fn entry(&self) -> Option<&RegEntry> {
        match self {
            Row::Entry(entry) => Some(entry),
            Row::Padding => None,
        }
    }
}

fn field(value: i64) -> BaseField {
    if value >= 0 {
        BaseField::from(value as u32)
    } else {
        -BaseField::from((-value) as u32)
    }
}

/// The ledger trace of `rows`, every column derived as the unit's own trace
/// fill derives it; a read with no same-register predecessor takes its own
/// value as its previous one, which nothing else binds.
fn ledger(rows: &[Row]) -> ComponentTrace {
    let n = rows.len();
    let log_size = n.trailing_zeros();
    assert_eq!(n, 1 << log_size);
    let mut trace = TraceBuilder::<Ledger>::new(log_size);
    let key = |entry: &RegEntry| 2 * entry.timestamp + u64::from(entry.is_write);
    for (row, slot) in rows.iter().enumerate() {
        let next = rows[(row + 1) % n].entry();
        let chain_start = next.is_some_and(|next| {
            rows[row]
                .entry()
                .is_none_or(|entry| entry.reg_addr != next.reg_addr)
        });
        trace.fill_columns(row, chain_start, Ledger::ChainStartH);
        let Row::Entry(entry) = slot else {
            trace.fill_columns(row, true, Ledger::IsPadding);
            let next_register = next.map_or(0, |next| i64::from(next.reg_addr));
            trace.fill_columns_base_field(row, &[field(next_register - 1)], Ledger::OrderValH);
            continue;
        };
        trace.fill_columns(row, entry.reg_addr, Ledger::RegAddr);
        trace.fill_columns(row, entry.value, Ledger::Value);
        trace.fill_columns(row, entry.timestamp, Ledger::Ts0);
        trace.fill_columns(row, entry.is_write, Ledger::IsWrite);
        let previous = row
            .checked_sub(1)
            .and_then(|previous| rows[previous].entry())
            .filter(|previous| previous.reg_addr == entry.reg_addr);
        let previous_value = match previous {
            Some(previous) => previous.value,
            None if !entry.is_write => entry.value,
            None => 0,
        };
        trace.fill_columns(row, previous_value, Ledger::PrevValue);
        let same = next.is_some_and(|next| next.reg_addr == entry.reg_addr);
        trace.fill_columns(row, same, Ledger::IsSameRegNext);
        trace.fill_columns(row, next.is_some(), Ledger::BothRealH);
        let (value, delta) = match next {
            Some(next) if same => {
                let delta = key(next) - key(entry);
                (field(delta as i64), delta)
            }
            Some(next) => {
                let delta = i64::from(next.reg_addr) - i64::from(entry.reg_addr) - 1;
                (
                    field(delta),
                    u64::try_from(delta).expect("registers ascend"),
                )
            }
            None => (field(-i64::from(entry.reg_addr) - 1), 0),
        };
        trace.fill_columns_base_field(row, &[value], Ledger::OrderValH);
        let bits: [BaseField; 28] =
            core::array::from_fn(|bit| BaseField::from(((delta >> bit) & 1) as u32));
        trace.fill_columns_base_field(row, &bits, Ledger::OrderBits);
    }
    let preprocessed = traced(&RegisterMemoryUnit, &run()).preprocessed_trace;
    ComponentTrace {
        log_size,
        preprocessed_trace: preprocessed,
        original_trace: trace.finalize_bit_reversed().cols,
    }
}

fn assert_ledger(trace: &ComponentTrace) {
    let mut relations = Relations::default();
    let channel = &mut Poseidon2M31Channel::default();
    RegisterMemoryUnit.draw_relations(&mut relations, channel);
    let (interaction_trace, claimed_sum) =
        RegisterMemoryUnit.generate_interaction_trace(trace, &relations);
    RegisterMemoryUnit.debug_assert_constraints(trace, &interaction_trace, &relations, claimed_sum);
}

/// The honest ledger's entries, the stale reads apart.
fn entries() -> (Vec<RegEntry>, Vec<RegEntry>) {
    build_entries(&run())
        .into_iter()
        .partition(|entry| !(entry.reg_addr == 2 && entry.timestamp == 2))
}

fn padded(mut rows: Vec<Row>) -> Vec<Row> {
    rows.push(Row::Padding);
    rows.resize(rows.len().next_power_of_two().max(16), Row::Padding);
    rows
}

/// The refill is the unit's: the honest entries, refilled, satisfy it.
#[test]
fn the_refilled_honest_ledger_passes() {
    let mut run = run();
    run.steps[1].regs_before[2] = 12;
    run.steps[1].regs_after[3] = 24;
    run.steps[2].regs_before[3] = 24;
    run.steps[2].regs_after[3] = 24;
    let rows = build_entries(&run).into_iter().map(Row::Entry).collect();
    assert_ledger(&ledger(&padded(rows)));
}

/// The stale reads in their place in the sorted ledger, after the write of
/// 12: their previous value is the write's.
#[test]
fn a_read_returns_its_register_s_latest_write() {
    let run = run();
    let rows = build_entries(&run).into_iter().map(Row::Entry).collect();
    let forged = ledger(&padded(rows));
    if !in_child!("a_read_returns_its_register_s_latest_write") {
        return;
    }
    assert_ledger(&forged);
}

/// The stale reads past a padding row, after the honest ledger: there no
/// predecessor binds their previous value.
#[test]
fn a_read_follows_its_register_s_writes() {
    let (kept, stale) = entries();
    let mut rows: Vec<Row> = kept.into_iter().map(Row::Entry).collect();
    rows.push(Row::Padding);
    rows.extend(stale.into_iter().map(Row::Entry));
    let forged = ledger(&padded(rows));
    if !in_child!("a_read_follows_its_register_s_writes") {
        return;
    }
    assert_ledger(&forged);
}

/// Padding between the register ledger's real rows is harmless: the honest
/// ledger of `φ2 = φ2 + φ1; φ3 = φ2 + φ2`, turned so that its padding lies
/// between real rows, every cyclic neighbour kept, satisfies
/// RegisterMemoryUnit, each tuple consumed as before. Each real row after
/// padding starts a chain, which must be its register's `ts = 0` write, the
/// boundary unit's one a register, so each register is one chain wherever
/// padding lies.
#[test]
fn padding_between_the_ledgers_real_rows_is_harmless() {
    let code = vec![
        Opcode::Add64 as u8,
        (1 << 4) | 2,
        2,
        Opcode::Add64 as u8,
        (2 << 4) | 2,
        3,
        Opcode::Trap as u8,
    ];
    let bitmask = vec![1, 0, 0, 1, 0, 0, 1];
    let mut registers = [0u64; PVM_REGISTER_COUNT];
    registers[1] = 7;
    registers[2] = 5;
    let pvm = Interpreter::new(
        code.clone(),
        bitmask.clone(),
        vec![],
        registers,
        vec![0; 1 << 16],
        10_000,
    );
    let mut tracer = TracingPvm::new(pvm);
    assert_eq!(tracer.run(), vos_pvm::ExitReason::Panic);
    let run = Run::new(tracer.into_trace(), code, bitmask).with_initial_regs(registers);
    let honest = traced(&RegisterMemoryUnit, &run);
    assert_ledger(&honest);
    let rows = 1usize << honest.log_size;
    let stored: Vec<usize> = (0..rows)
        .map(|row| crate::forge::stored(honest.log_size, row))
        .collect();
    let natural: Vec<Vec<BaseField>> = honest
        .original_trace
        .iter()
        .map(|column| {
            (0..rows)
                .map(|row| column.as_slice()[stored[row]])
                .collect()
        })
        .collect();
    let padding = &natural[Ledger::IsPadding.offset()];
    let real = padding
        .iter()
        .filter(|&&flag| flag == BaseField::from(0))
        .count();
    let turn = |row: usize| (row + real / 2) % rows;
    let is_real = |row: usize| padding[turn(row)] == BaseField::from(0);
    assert!(real >= 2 && is_real(0) && is_real(rows - 1));
    assert!(padding.contains(&BaseField::from(1)));
    let mut turned = honest.clone();
    for (column, values) in turned.original_trace.iter_mut().zip(&natural) {
        for row in 0..rows {
            column.as_mut_slice()[stored[row]] = values[turn(row)];
        }
    }
    assert_ledger(&turned);
}

/// The register units' traces of a segment with no step: its registers
/// enter as `run()`'s, `ledger_final` closes the ledger and `stated` is the
/// final state the closing unit commits. The units' own fills give a run
/// without steps no closing row, so the closing trace is that of a run of
/// one step, whose registers it does not read.
fn stepless(ledger_final: [u64; 13], stated: [u64; 13]) -> [ComponentTrace; 3] {
    let mut run = run();
    run.steps.truncate(1);
    run.final_regs = stated;
    run.closing_unit_active = true;
    let closing_ts = run.steps[0].timestamp + 1;
    let entries = (0..13).flat_map(|register| {
        [
            (run.initial_regs[register], 0, true),
            (ledger_final[register], closing_ts, false),
        ]
        .map(|(value, timestamp, is_write)| {
            Row::Entry(RegEntry {
                reg_addr: register as u8,
                value,
                timestamp,
                is_write,
            })
        })
    });
    [
        traced(&RegisterMemoryBoundaryUnit, &run),
        traced(&RegisterMemoryClosingUnit, &run),
        ledger(&padded(entries.collect())),
    ]
}

/// A segment with no step leaves its registers as they entered. Stating
/// another final value is refused either way: carried into the ledger, by
/// its read consistency, the closing read being the write's successor; not
/// carried, by the logup, the closing unit's tuple being one the ledger
/// does not hold.
#[test]
fn a_segment_with_no_step_keeps_its_registers() {
    let units: [&dyn AnyUnitProver; 3] = [
        &RegisterMemoryBoundaryUnit,
        &RegisterMemoryClosingUnit,
        &RegisterMemoryUnit,
    ];
    let entering = run().initial_regs;
    let mut other = entering;
    other[9] += 1;
    assert!(accepts(&units, &stepless(entering, entering)), "the honest");
    assert!(!accepts(&units, &stepless(entering, other)));

    let forged = stepless(other, other);
    for (unit, trace) in units.iter().zip(&forged).take(2) {
        assert_eq!(check_unit(*unit, trace), Ok(()));
    }
    let refusal = check_unit(units[2], &forged[2]).expect_err("a read of another value");
    // The unit's constraints 0 and 1 hold its flags to bits; 2 to 9 are the
    // read consistency's, a byte each, the low one first.
    assert!(refusal.contains("constraint #2\n"), "{refusal}");
}
