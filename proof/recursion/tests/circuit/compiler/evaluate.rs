//! The compiled circuit over values, without a context: each row's, each
//! constraint's and the composition's.

use num_traits::{One, Zero};
use stwo::core::fields::qm31::SecureField;
use vos_pvm_prover::framework_access::RelationChallenges;
use vos_pvm_recursion::Value;
use vos_pvm_recursion::compile::{Compiled, Input, Operand, Row};

/// The values of [`Compiled::inputs`] the verifier holds.
pub struct OodsValues<'a> {
    /// Per component, its main and interaction samples,
    /// `[tree][column][k]` at its column's `k`-th offset.
    pub samples: Vec<[&'a [Vec<SecureField>]; 2]>,
    /// The preprocessed samples, by [`Compiled::preprocessed`].
    pub preprocessed: Vec<SecureField>,
    pub claimed_sums: Vec<SecureField>,
    /// Each relation's challenges, any order: they are matched by name.
    pub relations: &'a [RelationChallenges],
}

/// [`vos_pvm_recursion::compile::compose`] over values.
pub fn compose_values(
    acc: Option<SecureField>,
    coeff: SecureField,
    constraints: &[SecureField],
) -> Option<SecureField> {
    constraints.iter().fold(acc, |acc, &c| {
        Some(match acc {
            None => c,
            Some(acc) => acc * coeff + c,
        })
    })
}

/// `row`'s value over `inputs` and `rows` (earlier rows).
pub fn row_value(row: &Row, inputs: &[SecureField], rows: &[SecureField]) -> SecureField {
    let value = |operand: &Operand| match *operand {
        Operand::Input(i) => inputs[i],
        Operand::Row(r) => rows[r],
        Operand::One => SecureField::one(),
        Operand::Constant(value) => value,
    };
    match row {
        Row::Inverse(a) => Value::inverse(value(a)),
        Row::Gate { op, operands } => {
            let [a, b, c] = operands.map(|o| o.as_ref().map_or(SecureField::zero(), value));
            op.apply(a, b, c)
        }
    }
}

/// [`Compiled`] over values.
pub trait Evaluate {
    /// The rows that evaluate the constraints, past the `α` powers.
    fn gate_rows(&self) -> usize;

    /// The input values `values` gives, in [`Compiled::inputs`]' order.
    ///
    /// # Panics
    /// When a relation is missing, or a sample's offset is not in its
    /// column's mask.
    fn input_values(&self, values: &OodsValues<'_>) -> Vec<SecureField>;

    /// Each row's value, over the input values `inputs`.
    fn evaluate_rows(&self, inputs: &[SecureField]) -> Vec<SecureField>;

    /// Each component's constraint values, over the input values `inputs`.
    fn evaluate(&self, inputs: &[SecureField]) -> Vec<Vec<SecureField>>;

    /// Each component's constraint values, given every row's value.
    fn values(&self, inputs: &[SecureField], rows: &[SecureField]) -> Vec<Vec<SecureField>>;

    /// The composition polynomial's value at the OODS point from the
    /// constraint values, as `Components::eval_composition_polynomial_at_point`:
    /// every component's constraints in one random linear combination under
    /// `coeff`, times the vanishing polynomial's inverse `denom_inverse`.
    fn composition_value(
        constraints: &[Vec<SecureField>],
        coeff: SecureField,
        denom_inverse: SecureField,
    ) -> SecureField;

    /// The rows each component reaches, past the `α` powers: its own cost,
    /// counting rows it shares with others.
    fn component_rows(&self, unit: usize) -> usize;
}

impl Evaluate for Compiled {
    fn gate_rows(&self) -> usize {
        self.rows.len() - self.power_rows
    }

    fn input_values(&self, values: &OodsValues<'_>) -> Vec<SecureField> {
        let relation = |r: usize| {
            values
                .relations
                .iter()
                .find(|c| c.name == self.relations[r].0)
                .unwrap_or_else(|| panic!("no challenges for {}", self.relations[r].0))
        };
        self.inputs
            .iter()
            .map(|input| match *input {
                Input::Sample {
                    unit,
                    tree,
                    column,
                    offset,
                } => {
                    let offsets = &self.components[unit].offsets[tree][column];
                    let k = offsets
                        .iter()
                        .position(|&o| o == offset)
                        .expect("an offset of the column's mask");
                    values.samples[unit][tree][column][k]
                }
                Input::Preprocessed(index) => values.preprocessed[index],
                Input::ClaimedSum(unit) => values.claimed_sums[unit],
                Input::Z(r) => relation(r).z,
                Input::Alpha(r) => relation(r).alpha_powers[1],
            })
            .collect()
    }

    fn evaluate_rows(&self, inputs: &[SecureField]) -> Vec<SecureField> {
        let mut rows = Vec::with_capacity(self.rows.len());
        for row in &self.rows {
            let value = row_value(row, inputs, &rows);
            rows.push(value);
        }
        rows
    }

    fn evaluate(&self, inputs: &[SecureField]) -> Vec<Vec<SecureField>> {
        let rows = self.evaluate_rows(inputs);
        self.values(inputs, &rows)
    }

    fn values(&self, inputs: &[SecureField], rows: &[SecureField]) -> Vec<Vec<SecureField>> {
        self.components
            .iter()
            .map(|component| {
                component
                    .constraints
                    .iter()
                    .map(|operand| match *operand {
                        Operand::Input(i) => inputs[i],
                        Operand::Row(r) => rows[r],
                        Operand::One => SecureField::from(1),
                        Operand::Constant(value) => value,
                    })
                    .collect()
            })
            .collect()
    }

    fn composition_value(
        constraints: &[Vec<SecureField>],
        coeff: SecureField,
        denom_inverse: SecureField,
    ) -> SecureField {
        let acc = constraints
            .iter()
            .fold(None, |acc, values| compose_values(acc, coeff, values));
        acc.unwrap_or_else(SecureField::zero) * denom_inverse
    }

    fn component_rows(&self, unit: usize) -> usize {
        let mut reached = vec![false; self.rows.len()];
        let mut stack: Vec<usize> = self.components[unit]
            .constraints
            .iter()
            .filter_map(|operand| match operand {
                Operand::Row(r) => Some(*r),
                _ => None,
            })
            .collect();
        while let Some(r) = stack.pop() {
            if std::mem::replace(&mut reached[r], true) {
                continue;
            }
            let operands = match &self.rows[r] {
                Row::Inverse(a) => vec![*a],
                Row::Gate { operands, .. } => operands.iter().flatten().copied().collect(),
            };
            stack.extend(operands.into_iter().filter_map(|operand| match operand {
                Operand::Row(r) => Some(r),
                _ => None,
            }));
        }
        reached[self.power_rows..].iter().filter(|&&r| r).count()
    }
}
