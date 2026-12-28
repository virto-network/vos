//! What the gates share: a forgery's child process, a unit's constraint
//! check, and a trace's rows as stored (bit-reversed).

use stwo::core::fields::m31::BaseField;
#[cfg(feature = "debug-internals")]
use {
    vos_pvm_prover::Run, vos_pvm_prover::counts::Counts,
    vos_pvm_prover::framework_access::Relations, vos_pvm_prover::harness::AnyUnitProver,
    vos_pvm_prover::poseidon2::Poseidon2M31Channel,
    vos_pvm_prover::trace::component::ComponentTrace,
};

/// What refuses a gate's forgery.
#[cfg(feature = "debug-internals")]
#[derive(Clone, Copy, Debug)]
pub enum Refusal {
    /// A constraint of a unit, at a row of its trace: any one, the gate's own
    /// not told from another that the forgery breaks.
    Constraint,
    /// The logup sums of the whole trace, every unit's constraints holding.
    Unbalanced,
}

#[cfg(feature = "debug-internals")]
impl Refusal {
    /// Whether `output`, what a child prints from its forgery on, is this
    /// refusal.
    fn is_in(self, output: &str) -> bool {
        // Stwo's assertion evaluator: `row: #X, constraint #Y`.
        let constraint = output.contains(", constraint #");
        match self {
            Self::Constraint => constraint,
            Self::Unbalanced => !constraint && output.contains(UNBALANCED),
        }
    }
}

/// What a child prints once its forgery is made.
#[cfg(feature = "debug-internals")]
const FORGED: &str = "the forgery is made";

/// [`assert_accepted`]'s refusal of logup sums that do not balance.
#[cfg(feature = "debug-internals")]
const UNBALANCED: &str = "the lookups do not balance";

/// Whether this process is a gate's child whose forgery no check has read:
/// from [`in_child!`]'s return on.
#[cfg(feature = "debug-internals")]
static FORGING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Prints [`FORGED`] at a child's first check: what it does before that, a
/// row it looks for or a fill, is the forgery's set-up, whose failure is no
/// refusal.
#[cfg(feature = "debug-internals")]
fn forged() {
    if FORGING.swap(false, std::sync::atomic::Ordering::Relaxed) {
        eprintln!("{FORGED}");
    }
}

/// Run the calling test again in a child process, which forges and asserts
/// (`true` there); in the parent `false`, once the child has made its
/// forgery and failed by the [`Refusal`] given. Stwo's assertion evaluator
/// panics before finalizing its `LogupAtRow`, whose Drop guard aborts the
/// double panic: a refusal is the child's failure, and what it printed says
/// which.
#[cfg(feature = "debug-internals")]
macro_rules! in_child {
    ($test:expr, $refusal:expr) => {
        $crate::forge::in_child(module_path!(), $test, $refusal)
    };
}

/// [`in_child!`]'s body: `module` is the caller's `module_path!()`, whose
/// first segment is this binary's name, `test` its test's name.
#[cfg(feature = "debug-internals")]
pub fn in_child(module: &str, test: &str, refusal: Refusal) -> bool {
    const CHILD: &str = "VOS_GATE_CHILD";
    if std::env::var_os(CHILD).is_some() {
        FORGING.store(true, std::sync::atomic::Ordering::Relaxed);
        return true;
    }
    let module = module.split_once("::").map_or("", |(_, path)| path);
    let name = format!("{module}::{test}");
    // Uncaptured: an abort loses what the test harness holds.
    let child = std::process::Command::new(std::env::current_exe().expect("test executable"))
        .args(["--exact", "--nocapture"])
        .arg(&name)
        .env(CHILD, "1")
        .output()
        .expect("run the forgery in a child process");
    let output = String::from_utf8_lossy(&child.stderr);
    assert!(
        !child.status.success(),
        "SOUNDNESS GAP: the forgery of {name} was accepted:\n{output}"
    );
    let Some((_, checked)) = output.split_once(FORGED) else {
        panic!("{name} failed before its forgery was checked:\n{output}");
    };
    assert!(
        refusal.is_in(checked),
        "{name} was not refused as {refusal:?}:\n{output}"
    );
    false
}

/// `unit`'s trace of `run` with no other unit's before it: what it reads of
/// the others' counts is zero.
#[cfg(feature = "debug-internals")]
pub fn traced<C: AnyUnitProver>(unit: &C, run: &Run) -> ComponentTrace {
    unit.trace(run, &mut Counts::of(run))
}

/// Every one of `units`' traces of `run`, one after another.
#[cfg(feature = "debug-internals")]
pub fn traced_all(units: &[&dyn AnyUnitProver], run: &Run) -> Vec<ComponentTrace> {
    let mut counts = Counts::of(run);
    let traces = units.iter().map(|unit| unit.trace(run, &mut counts));
    traces.collect()
}

/// `unit`'s constraints over `trace`: a panic on a violation. What it looks
/// up is checked against the other units' ([`accepts`]).
#[cfg(feature = "debug-internals")]
pub fn assert_unit<C: AnyUnitProver + ?Sized>(unit: &C, trace: &ComponentTrace) {
    forged();
    let mut relations = Relations::default();
    let channel = &mut Poseidon2M31Channel::default();
    unit.draw_relations(&mut relations, channel);
    let (interaction_trace, claimed_sum) = unit.generate_interaction_trace(trace, &relations);
    unit.debug_assert_constraints(trace, &interaction_trace, &relations, claimed_sum);
}

/// [`assert_unit`], its violation returned as the panic's message.
#[cfg(feature = "debug-internals")]
pub fn check_unit<C: AnyUnitProver + ?Sized>(
    unit: &C,
    trace: &ComponentTrace,
) -> Result<(), String> {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| assert_unit(unit, trace))).map_err(
        |panic| {
            panic
                .downcast_ref::<String>()
                .cloned()
                .or_else(|| panic.downcast_ref::<&str>().map(|s| s.to_string()))
                .unwrap_or_else(|| "<non-string panic>".into())
        },
    )
}

/// Where row `row` of a `log_size` trace is stored: the finalized columns
/// are bit-reversed.
pub fn stored(log_size: u32, row: usize) -> usize {
    let rows: Vec<BaseField> = (0..1u32 << log_size).map(BaseField::from).collect();
    let order = vos_pvm_prover::trace::utils::finalize_columns(vec![rows]);
    order[0]
        .as_slice()
        .iter()
        .position(|&at| at == BaseField::from(row as u32))
        .expect("a row of the trace")
}

/// Column `offset`'s value at row `row`.
#[cfg(feature = "debug-internals")]
pub fn get(trace: &ComponentTrace, offset: usize, row: usize) -> u32 {
    trace.original_trace[offset].as_slice()[stored(trace.log_size, row)].0
}

/// Set column `offset`'s value at row `row`.
#[cfg(feature = "debug-internals")]
pub fn set_field(trace: &mut ComponentTrace, offset: usize, row: usize, value: BaseField) {
    let at = stored(trace.log_size, row);
    trace.original_trace[offset].as_mut_slice()[at] = value;
}

/// [`set_field`] with a `u32`.
#[cfg(feature = "debug-internals")]
pub fn set(trace: &mut ComponentTrace, offset: usize, row: usize, value: u32) {
    set_field(trace, offset, row, BaseField::from(value));
}

/// The first stored row `pred` holds on, reading a row's columns by offset.
#[cfg(feature = "debug-internals")]
pub fn find_row(
    trace: &ComponentTrace,
    pred: impl Fn(&dyn Fn(usize) -> BaseField) -> bool,
) -> usize {
    let n = trace.original_trace[0].as_slice().len();
    (0..n)
        .find(|&r| {
            let at = |off: usize| trace.original_trace[off].as_slice()[r];
            pred(&at)
        })
        .expect("no row matched the search predicate")
}

/// Whether every unit's constraints hold on `traces`, a panic where one
/// does not, and the logup sums of the whole trace balance.
#[cfg(feature = "debug-internals")]
pub fn accepts(components: &[&dyn AnyUnitProver], traces: &[ComponentTrace]) -> bool {
    use num_traits::Zero;
    forged();
    let mut relations = Relations::default();
    let channel = &mut Poseidon2M31Channel::default();
    for component in components {
        component.draw_relations(&mut relations, channel);
    }
    let mut total = stwo::core::fields::qm31::SecureField::zero();
    for (component, trace) in components.iter().zip(traces) {
        let (interaction_trace, claimed_sum) =
            component.generate_interaction_trace(trace, &relations);
        component.debug_assert_constraints(trace, &interaction_trace, &relations, claimed_sum);
        total += claimed_sum;
    }
    total.is_zero()
}

/// [`accepts`], a panic where the logup sums do not balance.
#[cfg(feature = "debug-internals")]
pub fn assert_accepted(components: &[&dyn AnyUnitProver], traces: &[ComponentTrace]) {
    assert!(accepts(components, traces), "{UNBALANCED}");
}
