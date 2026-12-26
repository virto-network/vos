//! The chip's trace generation, the prover's half.

use super::*;
use crate::framework::BuiltInProverComponent;
use crate::side_note::SideNote;
use crate::trace::builder::{FinalizedTrace, TraceBuilder};

impl BuiltInProverComponent for Poseidon2Chip {
    fn generate_main_trace_min(
        &self,
        side_note: &mut SideNote,
        min_log_size: u32,
    ) -> FinalizedTrace {
        let ops = &side_note.poseidon2_ops;
        let log_size = crate::trace::utils::ceil_log2_at_least_lanes(ops.len()).max(min_log_size);
        let mut trace = TraceBuilder::<Column>::new(log_size);
        let mut columns = [vos_pvm_poseidon2::M31::ZERO; vos_pvm_recursion_air::p2::main::M];
        let to_base = |value: vos_pvm_poseidon2::M31| BaseField::from_u32_unchecked(value.value());
        let not_p = |bytes: &[u8]| {
            // A word that is p has none: its row's constraint fails.
            let sum: u32 = bytes.iter().map(|&byte| u32::from(byte)).sum();
            if sum == P_BYTE_SUM {
                BaseField::zero()
            } else {
                (BaseField::from(sum) - BaseField::from(P_BYTE_SUM)).inverse()
            }
        };
        let mut range: Vec<u8> = Vec::new();
        for row in 0..trace.num_rows() {
            let Some(op) = ops.get(row) else {
                // A padding row holds the permutation of zero.
                vos_pvm_recursion_air::p2::permutation_columns(
                    [vos_pvm_poseidon2::M31::ZERO; N_STATE],
                    &mut columns,
                );
                let sboxes: Vec<BaseField> =
                    columns[N_STATE..].iter().map(|&v| to_base(v)).collect();
                trace.fill_columns_base_field(row, &sboxes[..SBOXES], Column::SboxLow);
                trace.fill_columns_base_field(row, &sboxes[SBOXES..], Column::SboxHigh);
                continue;
            };
            // A word is read as the field reads it: a word at or above p
            // (which the live call refuses) reduced, its row's range checks
            // failing.
            let input: [vos_pvm_poseidon2::M31; N_STATE] = from_fn(|j| {
                vos_pvm_poseidon2::M31::new(
                    u32::from_le_bytes(op.input[4 * j..4 * j + 4].try_into().expect("four bytes"))
                        % vos_pvm_poseidon2::P,
                )
            });
            vos_pvm_recursion_air::p2::permutation_columns(input, &mut columns);
            let sboxes: Vec<BaseField> = columns[N_STATE..].iter().map(|&v| to_base(v)).collect();
            trace.fill_columns(row, op.ts, Column::Ts);
            trace.fill_columns(row, op.in_ptr.to_le_bytes(), Column::InPtr);
            trace.fill_columns(row, op.out_ptr.to_le_bytes(), Column::OutPtr);
            trace.fill_columns_bytes(row, &op.input, Column::Input);
            trace.fill_columns_bytes(row, &op.output, Column::Output);
            trace.fill_columns_base_field(row, &sboxes[..SBOXES], Column::SboxLow);
            trace.fill_columns_base_field(row, &sboxes[SBOXES..], Column::SboxHigh);
            let carries = |ptr: u32, n: usize| -> Vec<BaseField> {
                (0..n)
                    .map(|i| BaseField::from(u32::from((ptr & 0xff) as usize + i >= 256)))
                    .collect()
            };
            trace.fill_columns_base_field(row, &carries(op.in_ptr, INPUT_BYTES), Column::InCarry);
            trace.fill_columns_base_field(
                row,
                &carries(op.out_ptr, OUTPUT_BYTES),
                Column::OutCarry,
            );
            let increment = |ptr: u32| -> ([BaseField; 3], [BaseField; 2]) {
                let [_, p1, p2, p3] = ptr.to_le_bytes().map(u32::from);
                let (inc0, e0) = ((p1 + 1) & 0xff, (p1 + 1) >> 8);
                let (inc1, e1) = ((p2 + e0) & 0xff, (p2 + e0) >> 8);
                let inc2 = p3 + e1;
                (
                    [inc0, inc1, inc2].map(BaseField::from),
                    [e0, e1].map(BaseField::from),
                )
            };
            let (inc, carry) = increment(op.in_ptr);
            trace.fill_columns_base_field(row, &inc, Column::InInc);
            trace.fill_columns_base_field(row, &carry, Column::InIncCarry);
            let (inc, carry) = increment(op.out_ptr);
            trace.fill_columns_base_field(row, &inc, Column::OutInc);
            trace.fill_columns_base_field(row, &carry, Column::OutIncCarry);
            let input_not_p: Vec<BaseField> = op.input.chunks_exact(4).map(not_p).collect();
            let output_not_p: Vec<BaseField> = op.output.chunks_exact(4).map(not_p).collect();
            trace.fill_columns_base_field(row, &input_not_p, Column::InputNotP);
            trace.fill_columns_base_field(row, &output_not_p, Column::OutputNotP);
            trace.fill_columns(row, true, Column::IsReal);
            // A value past a byte (a top byte of 128 or more) has no entry:
            // its lookup does not balance.
            range.extend(range_checks().filter_map(|(from_output, byte, plus_128)| {
                let byte = if from_output {
                    op.output[byte]
                } else {
                    op.input[byte]
                };
                u8::try_from(u32::from(byte) + if plus_128 { 128 } else { 0 }).ok()
            }));
        }
        for value in range {
            side_note.add_range256(value);
        }
        trace.finalize_bit_reversed()
    }
}
