//! The units an instruction needs: what `vos-pvm-compiler` derives of a
//! kernel's code, and what the prover selects for a step.

use vos_pvm::instruction::Opcode;
use vos_pvm_compiler::shape as derived_shape;
use vos_pvm_prover::{opcode_component_mask, unit_idx};

/// The derivation's units are the AIR's (their order is one table,
/// `vos_abi::records::segment_unit`): the units every proof holds, and,
/// opcode by opcode, the units a step of it activates. An optional unit
/// without its arm in `UnitActivity::is_active` panics here, named.
#[test]
fn derive_reads_the_airs_units() {
    assert_eq!(derived_shape::ALWAYS, unit_idx::ALWAYS);
    let mut opcodes = 0;
    for byte in 0..=u8::MAX {
        let Some(op) = Opcode::from_byte(byte) else {
            continue;
        };
        opcodes += 1;
        assert_eq!(
            derived_shape::opcode_units(op) | unit_idx::ALWAYS,
            opcode_component_mask(op),
            "{op:?}"
        );
    }
    assert!(opcodes > 100, "{opcodes}");
}
