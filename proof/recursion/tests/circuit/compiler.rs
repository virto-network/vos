//! The gate compiler (`recursion-air.md` §3) on every unit of the segment
//! AIR, its four equivalence tests:
//! 1. **constraint ≡ gate:** at random points, each compiled constraint
//!    equals the recording's, over M31 values (`ExtExpr::assign`) and over
//!    QM31 values, as the OODS point gives them;
//! 2. **gate ≡ verifier:** each unit's random linear combination equals the
//!    one Stwo's `PointEvaluator` accumulates from the unit's own
//!    `add_constraints`, at random points and on real proofs, where the
//!    compiled composition equals the proof's;
//! 3. **tamper:** every sample a unit reads moves its combination, and so
//!    the composition check (the samples no constraint reads are pinned);
//! 4. **counts:** each unit's rows are pinned, within 1% of the re-baselined
//!    count (`BASELINE`).
//!
//! A mis-compiled gate, a coefficient flipped or a term dropped, fails
//! tests 1 and 2 on every unit. A synthetic component covers what the units
//! do not: an inverse of a trace expression.

use crate::common::{self, prove_and_verify};

use std::collections::HashMap;
use std::sync::OnceLock;

use num_traits::{One, Zero};
use stwo::core::air::accumulation::PointEvaluationAccumulator;
use stwo::core::channel::Channel;
use stwo::core::fields::FieldExpOps;
use stwo::core::fields::m31::BaseField;
use stwo::core::fields::qm31::SecureField;
use stwo::core::pcs::TreeVec;
use stwo_constraint_framework::expr::ExprEvaluator;
use stwo_constraint_framework::preprocessed_columns::PreProcessedColumnId;
use stwo_constraint_framework::{
    EvalAtRow, FrameworkEval, InfoEvaluator, ORIGINAL_TRACE_IDX, PointEvaluator, RelationEntry,
};
use vos_pvm_prover::Proof;
use vos_pvm_prover::framework_access::{
    RelationChallenges, Relations, draw_all_relations, drive_unit_oods,
};
use vos_pvm_prover::poseidon2::Poseidon2M31Channel;
use vos_pvm_prover::recursion::reconstruct_oods_for_recursion;
use vos_pvm_prover::unit_idx;
use vos_pvm_recursion::compile::{self, Compiled, Operand, Recording, Row, compose};
use vos_pvm_recursion::{Context, NoValue, Value, Var};

use common::Rng;
use evaluate::{Evaluate, OodsValues, compose_values, row_value};

/// Each unit's log size at the window kernel's class 1, as the baseline
/// counted them.
const LOG_SIZES: [u32; unit_idx::COUNT] = [
    15, 14, 8, 16, 18, 9, 8, 4, 17, 4, 4, 4, 16, 8, 16, 8, 8, 6, 8, 8, 8, 15, 15, 15, 15, 16,
];

/// Each unit's fused gate rows in the re-baselined count, the full shape.
const BASELINE: [usize; unit_idx::COUNT] = [
    2901, 12307, 4758, 5341, 202, 4882, 709, 76, 191, 21, 28, 39, 48, 19, 126, 10, 12, 18, 11, 12,
    18, 859, 353, 141, 1199, 12,
];

/// Each unit's compiled rows, pinned: a change of a unit that changes its
/// recursion cost is seen here.
const PINNED: [usize; unit_idx::COUNT] = BASELINE;

/// The full shape's rows: the units' rows with what they share counted
/// once, then the relations' `α` powers.
const PINNED_SHAPE: (usize, usize) = (34293, 589);

fn lookup(seed: u64) -> Relations {
    let mut channel = Poseidon2M31Channel::default();
    channel.mix_u64(seed);
    let mut lookup = Relations::default();
    draw_all_relations(&mut lookup, &mut channel, unit_idx::ALL);
    lookup
}

/// Every unit recorded, and compiled alone.
struct Units {
    lookup: Relations,
    relations: Vec<RelationChallenges>,
    units: Vec<(Recording, Compiled)>,
}

fn units() -> &'static Units {
    static UNITS: OnceLock<Units> = OnceLock::new();
    UNITS.get_or_init(|| {
        let lookup = lookup(1);
        let relations = lookup.relation_challenges();
        let shape = compile::relations_of(&relations);
        let units = (0..unit_idx::COUNT)
            .map(|unit| {
                let recording = Recording::unit(unit, LOG_SIZES[unit], &lookup);
                let compiled = compile::compile(std::slice::from_ref(&recording), &shape);
                (recording, compiled)
            })
            .collect();
        Units {
            lookup,
            relations,
            units,
        }
    })
}

/// A component's values at a point: its samples `[tree][column][offset]`,
/// its preprocessed samples in the order it reads them, its claimed sum.
#[derive(Clone)]
struct Point {
    samples: [Vec<Vec<SecureField>>; 2],
    preprocessed: Vec<SecureField>,
    claimed_sum: SecureField,
}

fn random_point(recording: &Recording, rng: &mut Rng, m31: bool) -> Point {
    let value = |rng: &mut Rng| {
        if m31 {
            SecureField::from(rng.m31())
        } else {
            rng.qm31()
        }
    };
    let samples = [0, 1].map(|tree| {
        recording.offsets[tree]
            .iter()
            .map(|offsets| offsets.iter().map(|_| value(rng)).collect())
            .collect()
    });
    let mut by_id: HashMap<String, SecureField> = HashMap::new();
    let preprocessed = recording
        .preprocessed
        .iter()
        .map(|id| *by_id.entry(id.id.clone()).or_insert_with(|| value(rng)))
        .collect();
    Point {
        samples,
        preprocessed,
        claimed_sum: rng.qm31(),
    }
}

/// The recording's intermediates in the order they were made.
fn intermediates(recording: &Recording) -> Vec<String> {
    let expr = recording.expr();
    let mut names: Vec<&String> = expr
        .intermediates
        .keys()
        .chain(expr.ext_intermediates.keys())
        .collect();
    names.sort_by_key(|name| {
        name.trim_start_matches("intermediate")
            .parse::<usize>()
            .unwrap()
    });
    names.into_iter().cloned().collect()
}

/// Every relation challenge as the recording names it.
fn challenge_names(relations: &[RelationChallenges]) -> HashMap<String, SecureField> {
    let mut names = HashMap::new();
    for relation in relations {
        names.insert(format!("{}_z", relation.name), relation.z);
        for (i, &power) in relation.alpha_powers.iter().enumerate() {
            names.insert(format!("{}_alpha{i}", relation.name), power);
        }
    }
    names
}

/// The recorded constraints over QM31 values: evaluated as
/// `PointEvaluator` evaluates, its `combine_ef` the verifier's.
fn recorded(
    recording: &Recording,
    point: &Point,
    relations: &[RelationChallenges],
) -> Vec<SecureField> {
    type E = PointEvaluator<'static>;
    let expr = recording.expr();
    let mut columns = HashMap::new();
    for tree in 0..2 {
        for (column, offsets) in recording.offsets[tree].iter().enumerate() {
            for (k, &offset) in offsets.iter().enumerate() {
                columns.insert(
                    recording.column_key(tree, column, offset),
                    point.samples[tree][column][k],
                );
            }
        }
    }
    let mut base: HashMap<String, SecureField> = recording
        .preprocessed
        .iter()
        .zip(&point.preprocessed)
        .map(|(id, &value)| (id.id.clone(), value))
        .collect();
    base.insert(
        "column_size".into(),
        BaseField::from(1u32 << recording.log_size).into(),
    );
    let mut ext = challenge_names(relations);
    ext.insert("claimed_sum".into(), point.claimed_sum);
    for name in intermediates(recording) {
        if let Some(e) = expr.intermediates.get(&name) {
            let value = e.eval_expr::<E, _, _>(&columns, &base);
            base.insert(name, value);
        } else {
            let value =
                expr.ext_intermediates[&name].eval_expr::<E, _, _, _>(&columns, &base, &ext);
            ext.insert(name, value);
        }
    }
    expr.constraints
        .iter()
        .map(|c| c.eval_expr::<E, _, _, _>(&columns, &base, &ext))
        .collect()
}

/// The recorded constraints over M31 values, through `ExtExpr::assign`.
fn recorded_m31(
    recording: &Recording,
    point: &Point,
    relations: &[RelationChallenges],
) -> Vec<SecureField> {
    let m31 = |value: SecureField| {
        let [limb, rest @ ..] = value.to_m31_array();
        assert_eq!(rest, [BaseField::zero(); 3], "an M31 point");
        limb
    };
    let expr = recording.expr();
    let mut assignment: stwo_constraint_framework::expr::assignment::ExprVarAssignment =
        Default::default();
    for tree in 0..2 {
        for (column, offsets) in recording.offsets[tree].iter().enumerate() {
            for (k, &offset) in offsets.iter().enumerate() {
                assignment.0.insert(
                    recording.column_key(tree, column, offset),
                    m31(point.samples[tree][column][k]),
                );
            }
        }
    }
    for (id, &value) in recording.preprocessed.iter().zip(&point.preprocessed) {
        assignment.1.insert(id.id.clone(), m31(value));
    }
    assignment.1.insert(
        "column_size".into(),
        BaseField::from(1u32 << recording.log_size),
    );
    assignment.2 = challenge_names(relations);
    assignment.2.insert("claimed_sum".into(), point.claimed_sum);
    for name in intermediates(recording) {
        if let Some(e) = expr.intermediates.get(&name) {
            let value = e.assign(&assignment);
            assignment.1.insert(name, value);
        } else {
            let value = expr.ext_intermediates[&name].assign(&assignment);
            assignment.2.insert(name, value);
        }
    }
    expr.constraints
        .iter()
        .map(|c| c.assign(&assignment))
        .collect()
}

/// The compiled circuit's input values for `points`, one a component.
fn input_values(
    compiled: &Compiled,
    points: &[Point],
    relations: &[RelationChallenges],
) -> Vec<SecureField> {
    let mut preprocessed = vec![SecureField::zero(); compiled.preprocessed.len()];
    for (component, point) in compiled.components.iter().zip(points) {
        for (k, &index) in component.preprocessed.iter().enumerate() {
            preprocessed[index] = point.preprocessed[k];
        }
    }
    compiled.input_values(&OodsValues {
        samples: points
            .iter()
            .map(|point| [&point.samples[0][..], &point.samples[1][..]])
            .collect(),
        preprocessed,
        claimed_sums: points.iter().map(|point| point.claimed_sum).collect(),
        relations,
    })
}

/// The random linear combination under `coeff` that Stwo's
/// `PointEvaluator` accumulates from the component's own constraints, the
/// vanishing polynomial's inverse taken as one.
fn native(
    recording: &Recording,
    point: &Point,
    coeff: SecureField,
    drive: &dyn Fn(PointEvaluator<'_>) -> PointEvaluator<'_>,
) -> SecureField {
    let preprocessed: Vec<Vec<SecureField>> = point
        .preprocessed
        .iter()
        .map(|&value| vec![value])
        .collect();
    let mask = TreeVec::new(vec![
        preprocessed.iter().collect(),
        point.samples[0].iter().collect(),
        point.samples[1].iter().collect(),
    ]);
    let mut accumulator = PointEvaluationAccumulator::new(coeff);
    drive(PointEvaluator::new(
        mask,
        &mut accumulator,
        SecureField::one(),
        recording.log_size,
        point.claimed_sum,
    ));
    accumulator.finalize()
}

fn drive_unit(
    unit: usize,
    lookup: &Relations,
) -> impl Fn(PointEvaluator<'_>) -> PointEvaluator<'_> + '_ {
    drive_at(unit, LOG_SIZES[unit], lookup)
}

fn drive_at(
    unit: usize,
    log_size: u32,
    lookup: &Relations,
) -> impl Fn(PointEvaluator<'_>) -> PointEvaluator<'_> + '_ {
    move |eval| drive_unit_oods(unit, log_size, lookup, eval)
}

/// The compiled circuit built in a `Context`, its inputs guessed: each
/// component's constraint values.
fn emitted(compiled: &Compiled, inputs: &[SecureField]) -> Vec<Vec<SecureField>> {
    let mut context = Context::<SecureField>::new();
    let wires: Vec<Var> = inputs.iter().map(|&value| context.guess(value)).collect();
    let emitted = compiled.emit(&mut context, &wires);
    assert!(context.mismatches().is_empty());
    emitted
        .iter()
        .map(|values| values.iter().map(|&var| context.value(var)).collect())
        .collect()
}

/// The constraint values with input `changed` of `inputs` changed, given
/// the rows' values `honest` before the change: only the rows it reaches
/// are evaluated again.
fn retampered(
    compiled: &Compiled,
    inputs: &[SecureField],
    honest: &[SecureField],
    changed: usize,
) -> Vec<Vec<SecureField>> {
    let mut rows = honest.to_vec();
    let mut dirty = vec![false; rows.len()];
    for (r, row) in compiled.rows.iter().enumerate() {
        let reads = |operand: &Operand| match *operand {
            Operand::Input(i) => i == changed,
            Operand::Row(j) => dirty[j],
            Operand::One | Operand::Constant(_) => false,
        };
        let reached = match row {
            Row::Inverse(a) => reads(a),
            Row::Gate { operands, .. } => operands.iter().flatten().any(reads),
        };
        if reached {
            rows[r] = row_value(row, inputs, &rows[..r]);
            dirty[r] = true;
        }
    }
    compiled.values(inputs, &rows)
}

#[test]
fn each_constraint_is_its_recordings_on_every_unit() {
    let units = units();
    let mut rng = Rng::new(11);
    for (recording, compiled) in &units.units {
        for m31 in [true, false] {
            for _ in 0..2 {
                let point = random_point(recording, &mut rng, m31);
                let expected = if m31 {
                    recorded_m31(recording, &point, &units.relations)
                } else {
                    recorded(recording, &point, &units.relations)
                };
                let inputs = input_values(compiled, std::slice::from_ref(&point), &units.relations);
                assert_eq!(
                    compiled.evaluate(&inputs)[0],
                    expected,
                    "{}: compiled ≠ recorded (M31 point: {m31})",
                    recording.name
                );
                assert_eq!(
                    emitted(compiled, &inputs)[0],
                    expected,
                    "{}: emitted ≠ recorded",
                    recording.name
                );
            }
        }
    }
}

#[test]
fn each_units_combination_is_the_verifiers_at_random_points() {
    let units = units();
    let mut rng = Rng::new(12);
    for (unit, (recording, compiled)) in units.units.iter().enumerate() {
        for _ in 0..2 {
            let point = random_point(recording, &mut rng, false);
            let coeff = rng.qm31();
            let inputs = input_values(compiled, std::slice::from_ref(&point), &units.relations);
            let combination = compose_values(None, coeff, &compiled.evaluate(&inputs)[0]);
            assert_eq!(
                combination.unwrap(),
                native(recording, &point, coeff, &drive_unit(unit, &units.lookup)),
                "{}",
                recording.name
            );
        }
    }
}

/// A unit compiled under one draw of the relations' challenges is the
/// verifier's under another: its rows hold no challenge's value, each one
/// an input. And so is each unit of the full shape, compiled into one
/// circuit with what the units share counted once, evaluated and emitted.
#[test]
fn a_unit_compiled_under_one_draw_is_the_verifiers_under_another() {
    let units = units();
    let other = lookup(2);
    let relations = other.relation_challenges();
    assert_ne!(relations[0].z, units.relations[0].z, "the two draws differ");
    let mut rng = Rng::new(14);
    for (unit, (recording, compiled)) in units.units.iter().enumerate() {
        let point = random_point(recording, &mut rng, false);
        let coeff = rng.qm31();
        let inputs = input_values(compiled, std::slice::from_ref(&point), &relations);
        let combination = compose_values(None, coeff, &compiled.evaluate(&inputs)[0]);
        assert_eq!(
            combination.unwrap(),
            native(recording, &point, coeff, &drive_unit(unit, &other)),
            "{}",
            recording.name
        );
    }
    let recordings: Vec<Recording> = (0..unit_idx::COUNT)
        .map(|unit| Recording::unit(unit, LOG_SIZES[unit], &units.lookup))
        .collect();
    let shape = compile::compile(&recordings, &compile::relations_of(&units.relations));
    let mut points: Vec<Point> = recordings
        .iter()
        .map(|recording| random_point(recording, &mut rng, false))
        .collect();
    // A preprocessed column two units read is one input: one value.
    let mut by_id: HashMap<String, SecureField> = HashMap::new();
    for (recording, point) in recordings.iter().zip(&mut points) {
        for (id, value) in recording.preprocessed.iter().zip(&mut point.preprocessed) {
            *value = *by_id.entry(id.id.clone()).or_insert(*value);
        }
    }
    let coeff = rng.qm31();
    let inputs = input_values(&shape, &points, &relations);
    let values = shape.evaluate(&inputs);
    assert_eq!(emitted(&shape, &inputs), values, "the full shape, emitted");
    for (unit, (recording, point)) in recordings.iter().zip(&points).enumerate() {
        assert_eq!(
            compose_values(None, coeff, &values[unit]).unwrap(),
            native(recording, point, coeff, &drive_unit(unit, &other)),
            "{} in the full shape",
            recording.name
        );
    }
}

/// At random points, every input a unit reads moves its combination: no
/// read column is lost in compiling. Every sample a unit's mask holds is
/// read: the AIR carries no column, and no next-row mask, that no
/// constraint reads, each of which would cost every leaf its samples.
#[test]
fn every_sample_a_unit_reads_moves_its_combination() {
    let units = units();
    let mut rng = Rng::new(17);
    let mut never_read = Vec::new();
    for (unit, (recording, compiled)) in units.units.iter().enumerate() {
        let point = random_point(recording, &mut rng, false);
        let coeff = rng.qm31();
        let inputs = input_values(compiled, std::slice::from_ref(&point), &units.relations);
        let rows = compiled.evaluate_rows(&inputs);
        let honest = compose_values(None, coeff, &compiled.values(&inputs, &rows)[0]);
        for (i, input) in compiled.inputs.iter().enumerate() {
            let mut tampered = inputs.clone();
            tampered[i] += SecureField::one();
            let moved = compose_values(None, coeff, &retampered(compiled, &tampered, &rows, i)[0]);
            assert_ne!(
                moved, honest,
                "{}: {input:?} tampered, the combination stands",
                recording.name
            );
        }
        for tree in 0..2 {
            for (column, offsets) in recording.offsets[tree].iter().enumerate() {
                for &offset in offsets {
                    let sample = compile::Input::Sample {
                        unit: 0,
                        tree,
                        column,
                        offset,
                    };
                    if !compiled.inputs.contains(&sample) {
                        assert_eq!(tree, 0, "{}: an interaction column unread", recording.name);
                        never_read.push((unit, column, offset));
                    }
                }
            }
        }
    }
    assert!(
        never_read.is_empty(),
        "samples no constraint reads, (unit, column, offset): {never_read:?}"
    );
}

/// The recursion AIR's three components, a fold's child's AIR
/// (`vos_pvm_recursion::fold::child`), at the padded shape's log sizes: tests 1
/// and 2, each compiled constraint its recording's at random points over
/// M31 and QM31 values, emitted and evaluated, and each component's
/// combination the verifier's; and test 3, every input moving it.
#[test]
fn the_recursion_airs_components_compile_to_their_recordings() {
    use vos_pvm_recursion_air::{GateRelation, h8, p2, qm31};
    let mut channel = Poseidon2M31Channel::default();
    channel.mix_u64(13);
    let gate = GateRelation::draw(&mut channel);
    let relations = vec![RelationChallenges {
        name: "Gate".into(),
        z: gate.0.z,
        alpha_powers: gate.0.alpha_powers.to_vec(),
    }];
    let shape = compile::relations_of(&relations);
    let [p2_log, qm31_log, h8_log] = vos_pvm_prover::format::LEAF_FOLD_LOG_SIZES;
    let p2 = p2::P2Eval {
        log_size: p2_log,
        relation: gate.clone(),
    };
    let qm31 = qm31::Qm31Eval {
        log_size: qm31_log,
        relation: gate.clone(),
    };
    let h8 = h8::H8Eval {
        log_size: h8_log,
        relation: gate.clone(),
    };
    type Drive<'a> = Box<dyn Fn(PointEvaluator<'_>) -> PointEvaluator<'_> + 'a>;
    let components: [(Recording, Drive<'_>); 3] = [
        (Recording::of("p2", &p2), Box::new(|eval| p2.evaluate(eval))),
        (
            Recording::of("qm31", &qm31),
            Box::new(|eval| qm31.evaluate(eval)),
        ),
        (Recording::of("h8", &h8), Box::new(|eval| h8.evaluate(eval))),
    ];
    let mut rng = Rng::new(19);
    for (recording, drive) in &components {
        let compiled = compile::compile(std::slice::from_ref(recording), &shape);
        for m31 in [true, false] {
            let point = random_point(recording, &mut rng, m31);
            let expected = if m31 {
                recorded_m31(recording, &point, &relations)
            } else {
                recorded(recording, &point, &relations)
            };
            let inputs = input_values(&compiled, std::slice::from_ref(&point), &relations);
            assert_eq!(
                compiled.evaluate(&inputs)[0],
                expected,
                "{}",
                recording.name
            );
            assert_eq!(
                emitted(&compiled, &inputs)[0],
                expected,
                "{}",
                recording.name
            );
        }
        let point = random_point(recording, &mut rng, false);
        let coeff = rng.qm31();
        let inputs = input_values(&compiled, std::slice::from_ref(&point), &relations);
        let rows = compiled.evaluate_rows(&inputs);
        let honest = compose_values(None, coeff, &compiled.values(&inputs, &rows)[0]);
        assert_eq!(
            honest.unwrap(),
            native(recording, &point, coeff, drive),
            "{}: the verifier's combination",
            recording.name
        );
        for (i, input) in compiled.inputs.iter().enumerate() {
            let mut tampered = inputs.clone();
            tampered[i] += SecureField::one();
            let moved = compose_values(None, coeff, &retampered(&compiled, &tampered, &rows, i)[0]);
            assert_ne!(moved, honest, "{}: {input:?} tampered", recording.name);
        }
        eprintln!(
            "{}: {} constraints, {} rows",
            recording.name,
            compiled.components[0].constraints.len(),
            compiled.rows.len()
        );
    }
}

/// Mis-compiled gates, in rows across every unit: a flipped coefficient, a
/// dropped term, `a` and `b` swapped where their coefficients differ, an
/// operand re-pointed to its neighbouring input, and a relation's `z` and
/// `α` swapped throughout. Tests 1 and 2 refuse every one, the first
/// mutation of each kind on a unit through a `Context`.
#[test]
fn a_miscompiled_gate_fails_both_equivalence_tests_on_every_unit() {
    let units = units();
    let mut rng = Rng::new(13);
    let mut kinds = [0usize; 5];
    for (unit, (recording, compiled)) in units.units.iter().enumerate() {
        let point = random_point(recording, &mut rng, false);
        let coeff = rng.qm31();
        let recorded = recorded(recording, &point, &units.relations);
        let native = native(recording, &point, coeff, &drive_unit(unit, &units.lookup));
        let inputs = input_values(compiled, std::slice::from_ref(&point), &units.relations);
        let refused = |wrong: &Compiled, through_context: bool, what: &str| {
            let values = if through_context {
                emitted(wrong, &inputs).remove(0)
            } else {
                wrong.evaluate(&inputs).remove(0)
            };
            assert_ne!(values, recorded, "{}: {what} passes test 1", recording.name);
            assert_ne!(
                compose_values(None, coeff, &values).unwrap(),
                native,
                "{}: {what} passes test 2",
                recording.name
            );
        };
        // Up to six of the rows `admits`, every one if there are no more.
        let mut picks = |admits: &dyn Fn(&Row) -> bool| -> Vec<usize> {
            let rows: Vec<usize> = (0..compiled.rows.len())
                .filter(|&r| admits(&compiled.rows[r]))
                .collect();
            if rows.len() <= 6 {
                rows
            } else {
                (0..6).map(|_| rows[rng.below(rows.len())]).collect()
            }
        };

        let gates = picks(&|row| matches!(row, Row::Gate { .. }));
        for (pick, &r) in gates.iter().enumerate() {
            for flip in [true, false] {
                let mut wrong = compiled.clone();
                let Row::Gate { op, .. } = &mut wrong.rows[r] else {
                    unreachable!()
                };
                let coefficient = [&mut op.k_m, &mut op.k_a, &mut op.k_b, &mut op.k_c]
                    .into_iter()
                    .find(|k| **k != BaseField::zero())
                    .expect("a row reads a term");
                *coefficient = if flip {
                    -*coefficient
                } else {
                    BaseField::zero()
                };
                refused(&wrong, pick == 0, &format!("row {r} (flip {flip})"));
                kinds[usize::from(!flip)] += 1;
            }
        }

        let swappable = picks(&|row| {
            matches!(row, Row::Gate { op, operands: [Some(a), Some(b), _] }
                if op.k_a != op.k_b && a != b)
        });
        for (pick, &r) in swappable.iter().enumerate() {
            let mut wrong = compiled.clone();
            let Row::Gate { operands, .. } = &mut wrong.rows[r] else {
                unreachable!()
            };
            operands.swap(0, 1);
            refused(&wrong, pick == 0, &format!("row {r} with a and b swapped"));
            kinds[2] += 1;
        }

        let reading = picks(&|row| {
            matches!(row, Row::Gate { operands, .. }
                if operands.iter().any(|o| matches!(o, Some(Operand::Input(_)))))
        });
        for (pick, &r) in reading.iter().enumerate() {
            let mut wrong = compiled.clone();
            let Row::Gate { operands, .. } = &mut wrong.rows[r] else {
                unreachable!()
            };
            let operand = operands
                .iter_mut()
                .find_map(|o| match o {
                    Some(Operand::Input(i)) => Some(i),
                    _ => None,
                })
                .unwrap();
            *operand = if *operand + 1 < compiled.inputs.len() {
                *operand + 1
            } else {
                *operand - 1
            };
            refused(&wrong, pick == 0, &format!("row {r} re-pointed"));
            kinds[3] += 1;
        }

        let index = |input: compile::Input| compiled.inputs.iter().position(|&i| i == input);
        let pair = (0..compiled.relations.len()).find_map(|relation| {
            Some((
                index(compile::Input::Z(relation))?,
                index(compile::Input::Alpha(relation))?,
            ))
        });
        if let Some((z, alpha)) = pair {
            let swap = |operand: &mut Operand| match operand {
                Operand::Input(i) if *i == z => *i = alpha,
                Operand::Input(i) if *i == alpha => *i = z,
                _ => {}
            };
            let mut wrong = compiled.clone();
            for row in &mut wrong.rows {
                match row {
                    Row::Gate { operands, .. } => operands.iter_mut().flatten().for_each(swap),
                    Row::Inverse(operand) => swap(operand),
                }
            }
            refused(&wrong, true, "z and α swapped");
            kinds[4] += 1;
        }
    }
    eprintln!("mutations: flipped, dropped, swapped, re-pointed, z and α: {kinds:?}");
    assert!(kinds.iter().all(|&n| n > 0), "{kinds:?}");
}

#[test]
fn each_units_rows_are_pinned_within_one_percent_of_the_baseline() {
    let units = units();
    let mut report = Vec::new();
    for (unit, (recording, compiled)) in units.units.iter().enumerate() {
        let rows = compiled.gate_rows();
        report.push(format!(
            "{}: {rows} rows ({} baseline), {} constraints, {} inputs",
            recording.name,
            BASELINE[unit],
            compiled.components[0].constraints.len(),
            compiled.inputs.len()
        ));
        assert!(
            rows.abs_diff(BASELINE[unit]) * 100 <= BASELINE[unit],
            "{}: {rows} rows against the baseline's {}",
            recording.name,
            BASELINE[unit]
        );
        assert_eq!(rows, PINNED[unit], "{}: the pinned rows", recording.name);
    }
    let recordings: Vec<Recording> = (0..unit_idx::COUNT)
        .map(|unit| Recording::unit(unit, LOG_SIZES[unit], &units.lookup))
        .collect();
    let shape = compile::compile(&recordings, &compile::relations_of(&units.relations));
    eprintln!(
        "{}\nthe full shape: {} rows, {} α powers, {} inputs, {} preprocessed columns",
        report.join("\n"),
        shape.gate_rows(),
        shape.power_rows,
        shape.inputs.len(),
        shape.preprocessed.len()
    );
    assert_eq!((shape.gate_rows(), shape.power_rows), PINNED_SHAPE);
    for (unit, compiled) in units.units.iter().map(|(_, c)| c).enumerate() {
        assert_eq!(shape.component_rows(unit), compiled.gate_rows());
    }
}

/// The full shape compiled into one circuit at a random point, with the
/// composition and the logup sum: its wiring built without values is the
/// filled one's, and it proves and verifies.
#[test]
fn the_compiled_shape_proves_and_verifies() {
    let units = units();
    let recordings: Vec<Recording> = (0..unit_idx::COUNT)
        .map(|unit| Recording::unit(unit, LOG_SIZES[unit], &units.lookup))
        .collect();
    let compiled = compile::compile(&recordings, &compile::relations_of(&units.relations));
    let mut rng = Rng::new(14);
    let points: Vec<Point> = recordings
        .iter()
        .map(|recording| random_point(recording, &mut rng, false))
        .collect();
    let inputs = input_values(&compiled, &points, &units.relations);
    let (coeff, denom_inverse) = (rng.qm31(), rng.qm31());

    fn build<V: Value>(
        compiled: &Compiled,
        inputs: &[V],
        coeff: V,
        denom_inverse: V,
    ) -> (Context<V>, Var, Var) {
        let mut context = Context::<V>::new();
        let wires: Vec<Var> = inputs.iter().map(|&value| context.guess(value)).collect();
        let constraints = compiled.emit(&mut context, &wires);
        let coeff = context.guess(coeff);
        let acc = constraints
            .iter()
            .fold(None, |acc, values| {
                compose(&mut context, acc, coeff, values)
            })
            .unwrap();
        let denom_inverse = context.guess(denom_inverse);
        let composition = context.mul(acc, denom_inverse);
        let sums: Vec<Var> = compiled
            .inputs
            .iter()
            .zip(&wires)
            .filter(|(input, _)| matches!(input, compile::Input::ClaimedSum(_)))
            .map(|(_, &wire)| wire)
            .collect();
        let logup = sums[1..]
            .iter()
            .fold(sums[0], |sum, &wire| context.add(sum, wire));
        (context, composition, logup)
    }
    let (context, composition, logup) = build(&compiled, &inputs, coeff, denom_inverse);
    let values = compiled.evaluate(&inputs);
    assert_eq!(
        context.value(composition),
        Compiled::composition_value(&values, coeff, denom_inverse)
    );
    assert_eq!(
        context.value(logup),
        points
            .iter()
            .map(|point| point.claimed_sum)
            .sum::<SecureField>()
    );
    let rows = context.rows();
    eprintln!("the full shape's circuit: {rows:?} rows (p2, qm31, h8) before finalizing");
    let no_value = vec![NoValue; inputs.len()];
    let (wiring, ..) = build(&compiled, &no_value, NoValue, NoValue);
    let filled = context
        .finalize()
        .expect("the witness and the wiring check");
    assert_eq!(
        wiring.finalize().expect("the wiring checks").circuit,
        filled.circuit
    );
    prove_and_verify(&filled);
}

mod evaluate;
mod real;
mod synthetic;
