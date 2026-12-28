//! Blake2b compression precompile — 96 rows per hash (one per G-function call).
//!
//! G(a, b, c, d, mx, my):
//!   a1 = a + b + mx;  xor1 = d ^ a1;  d1 = xor1 >>> 32  (byte permutation)
//!   c1 = c + d1;      xor2 = b ^ c1;  b1 = xor2 >>> 24  (byte permutation)
//!   a' = a1 + b1 + my; xor3 = d1 ^ a'; d' = xor3 >>> 16  (byte permutation)
//!   c' = c1 + d';     xor4 = b1 ^ c'; b' = xor4 >>> 63  (1-bit carry)
//!
//! Each G-row emits 48 byte-wide AND lookups (six a byte, over eight bytes:
//! the four XORs' ANDs and two for the rotation's split) to the bitwise AND
//! table (`BitwiseAndByteLookupElements`), constraining the AND witnesses
//! the XORs derive from.

use crate::prelude::*;
use num_traits::{One, Zero};
use stwo_constraint_framework::{EvalAtRow, RelationEntry};

use crate::trace::eval::TraceEval;

use crate::{
    framework::Unit,
    lookups::{
        BitwiseAndByteLookupElements, Blake2bCallLookupElements, MemoryAccessLookupElements,
        Range256LookupElements,
    },
};

mod address;
mod boundary;
mod call;
mod columns;
mod compression;
mod consts;
#[cfg(feature = "prover")]
mod trace;

pub use boundary::{Blake2bBoundaryUnit, BoundaryColumn};
pub use call::Blake2bCall;
/// The compression in software: the guest shim's and the runtime's copy.
pub use vos_pvm_precompiles::blake2b_f as blake2b_compress;

use address::Addresses;
use columns::{Gates, PreprocessedColumn};
// Re-exported (gate tests tamper with a trace by its columns' offsets).
pub use columns::{Column, GateColumn, HelperColumn, StepColumn};
use compression::{Core, Schedule, add_compression_core};

#[derive(Clone, Copy)]
pub struct Blake2bUnit;

impl Unit for Blake2bUnit {
    // The carries' bounds, `is_real · c · (c-1) · (c-2)` and its kin, are
    // flattened to degree 2 by helper columns (`compression::constraints`'s
    // `carry_bounds`), within the bound CpuUnit uses.
    const LOG_CONSTRAINT_DEGREE_BOUND: u32 = 1;

    type PreprocessedColumn = PreprocessedColumn;
    type MainColumn = Column;
    type Relations = (
        Range256LookupElements,
        BitwiseAndByteLookupElements,
        MemoryAccessLookupElements,
        Blake2bCallLookupElements,
    );

    fn add_constraints<E: EvalAtRow>(
        &self,
        eval: &mut E,
        trace_eval: TraceEval<PreprocessedColumn, Column, E>,
        relations: &(
            Range256LookupElements,
            BitwiseAndByteLookupElements,
            MemoryAccessLookupElements,
            Blake2bCallLookupElements,
        ),
    ) {
        let (range256_lookup, bitwise_lookup, mem_lookup, blake2b_call_lookup) = relations;
        let one = E::F::one();
        let row = trace_eval.row();
        let next = trace_eval.next_row();
        let fixed = trace_eval.fixed();

        // ── IsReal anchor ──────────────────────────────────────────────
        // A compression's first row consumes the CPU's call and reads `h`
        // and `m`; its last row writes the digest. Nothing outside this
        // unit relates the two rows, so IsReal is boolean, constant across
        // the 96 rows (ContinuityGate is 0 at the row-95 block boundary and
        // on the last trace row, whose next row wraps to row 0), and 0 in
        // the trailing partial block, which has no row 95. A real first row
        // therefore implies a real last row, chained to it by GateH.
        //
        // These and the address relations are emitted before the first
        // lookup, so a violation unwinds before the evaluator holds pending
        // logup state.
        let is_real = &row.gates.is_real;
        eval.add_constraint(is_real.clone() * (is_real.clone() - one.clone()));
        eval.add_constraint(
            fixed.continuity_gate.clone() * (next.gates.is_real.clone() - is_real.clone()),
        );
        eval.add_constraint(fixed.is_tail.clone() * is_real.clone());

        // ── Addresses: `h_ptr + i`, `m_ptr + k` as u32 byte limbs ─────
        let h_addr = Addresses::<E, 64> {
            ptr: &row.h_ptr,
            carry: &row.h_addr_carry,
            limbs: &row.h_addr_limbs,
            inc: &row.h_ptr_inc,
            inc_carry: &row.h_ptr_inc_carry,
        };
        let m_addr = Addresses::<E, 128> {
            ptr: &row.m_ptr,
            carry: &row.m_addr_carry,
            limbs: &row.m_addr_limbs,
            inc: &row.m_ptr_inc,
            inc_carry: &row.m_ptr_inc_carry,
        };
        h_addr.constrain(eval, is_real);
        m_addr.constrain(eval, is_real);

        // T[8..16] = 0 — the ECALL handler only uses the low 8 bytes of t,
        // so the upper half must be zero for the binding to CpuUnit TLow
        // to be unambiguous.  Gated by is_real so padding rows are inert.
        for i in 8..16 {
            eval.add_constraint(is_real.clone() * row.step.t[i].clone());
        }

        // Arithmetic compression core (G-function, V-chain, output
        // derivation, BitwiseAnd / Range256 lookups, the GateH / InitGateH /
        // OutputGateH helper definitions) — shared with Blake2bBoundaryUnit.
        let core = Core {
            step: &row.step,
            next: &next.step,
            gates: &row.gates,
            helpers: &row.helpers,
            schedule: Schedule {
                is_first: &fixed.is_first_of_compression,
                is_last: &fixed.is_last_of_compression,
                is_g_idx: &fixed.is_g_idx,
                is_mx_slot: &fixed.is_mx_slot,
                is_my_slot: &fixed.is_my_slot,
            },
        };
        add_compression_core(eval, &core, range256_lookup, bitwise_lookup);

        let Gates {
            gate_h: gate,
            init_gate_h: init_gate,
            output_gate_h: output_gate,
            ..
        } = &row.gates;

        // ── ECALL memory binding ──────────────────────
        // HPtr / MPtr / CallTs are witnessed per row and constant within a
        // compression.
        for i in 0..4 {
            eval.add_constraint(gate.clone() * (next.h_ptr[i].clone() - row.h_ptr[i].clone()));
            eval.add_constraint(gate.clone() * (next.m_ptr[i].clone() - row.m_ptr[i].clone()));
        }
        for i in 0..8 {
            eval.add_constraint(gate.clone() * (next.call_ts[i].clone() - row.call_ts[i].clone()));
        }

        // Limb 0 of every address and the increments are bytes on the rows
        // that emit them: `h` on the first and last rows, `m` on the first.
        h_addr.add_range_lookups(
            eval,
            range256_lookup,
            &(init_gate.clone() + output_gate.clone()),
        );
        m_addr.add_range_lookups(eval, range256_lookup, init_gate);

        // ── Memory-access tuples (addr[4], value, ts[8], is_write, is_closing) ──
        // Their address limbs are bytes by the addresses' carry identity and
        // range checks above, so their 16-bit halves are the address's, which
        // the word ledger's group test rests on (`word_memory`).
        let f_zero = E::F::zero();
        let mut access = |addr: [E::F; 4], value: E::F, is_write: E::F, mult: &E::F| {
            let mut tuple: Vec<E::F> = Vec::with_capacity(15);
            tuple.extend(addr);
            tuple.push(value);
            tuple.extend_from_slice(&row.call_ts);
            tuple.push(is_write);
            tuple.push(f_zero.clone()); // is_closing = 0
            eval.add_to_relation(RelationEntry::new(mem_lookup, mult.clone().into(), &tuple));
        };
        // 64 h reads and 128 m reads on the first row.
        for i in 0..64usize {
            access(
                h_addr.address(i),
                row.step.h[i / 8][i % 8].clone(),
                f_zero.clone(),
                init_gate,
            );
        }
        for k in 0..128usize {
            access(
                m_addr.address(k),
                row.step.m[k / 8][k % 8].clone(),
                f_zero.clone(),
                init_gate,
            );
        }
        // 64 digest writes on the last row, at that row's `h` addresses
        // (Output is populated on the last row only).
        for i in 0..64usize {
            access(
                h_addr.address(i),
                row.step.output[i].clone(),
                one.clone(),
                output_gate,
            );
        }

        // ── Consumer linking to CpuUnit ECALL step ──
        // Tuple (h_ptr[0..4], m_ptr[0..4], T[0..8], F, CallTs[0..8]) = 25 limbs,
        // multiplicity −InitGateH so CpuUnit's producer (+is_blake_ecall)
        // balances.
        let mut tuple: Vec<E::F> = Vec::with_capacity(25);
        tuple.extend_from_slice(&row.h_ptr);
        tuple.extend_from_slice(&row.m_ptr);
        tuple.extend_from_slice(&row.step.t[..8]);
        tuple.push(row.step.f.clone());
        tuple.extend_from_slice(&row.call_ts);
        eval.add_to_relation(RelationEntry::new(
            blake2b_call_lookup,
            (-init_gate.clone()).into(),
            &tuple,
        ));
    }
}

#[cfg(feature = "prover")]
mod fill;

#[cfg(all(test, feature = "prover"))]
mod tests {
    use super::consts::IV;
    use super::trace::g_traced;
    use super::*;
    use vos_pvm_precompiles::blake2b_g;

    #[test]
    fn test_blake2b_compress() {
        let h = IV;
        let m = [0u64; 16];
        let result = blake2b_compress(&h, &m, 0, true);
        assert_ne!(result, [0u64; 8]);
        let result2 = blake2b_compress(&h, &m, 0, true);
        assert_eq!(result, result2);
    }

    #[test]
    fn test_g_traced_consistency() {
        // Verify g_traced produces the same outputs as blake2b_g
        let mut v1 = [0u64; 16];
        v1[0] = 0x6A09E667F3BCC908;
        v1[4] = 0xBB67AE8584CAA73B;
        v1[8] = 0x3C6EF372FE94F82B;
        v1[12] = 0xA54FF53A5F1D36F1;
        let mx = 0x0123456789ABCDEF;
        let my = 0xFEDCBA9876543210;

        let mut v2 = v1;
        blake2b_g(&mut v2, 0, 4, 8, 12, mx, my);

        let m_full = [0u64; 16];
        let h_full = [0u64; 8];
        let row = g_traced(
            &v1, &m_full, &h_full, 0u128, false, v1[0], v1[4], v1[8], v1[12], mx, my,
        );
        assert_eq!(u64::from_le_bytes(row.a_out), v2[0]);
        assert_eq!(u64::from_le_bytes(row.b_out), v2[4]);
        assert_eq!(u64::from_le_bytes(row.c_out), v2[8]);
        assert_eq!(u64::from_le_bytes(row.d_out), v2[12]);
        // State snapshot captured before the G-call should match v1.
        for k in 0..16 {
            assert_eq!(u64::from_le_bytes(row.v[k]), v1[k]);
        }
    }
}
