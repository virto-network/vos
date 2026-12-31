//! The programs of each ELF given, a line each: its hash, the ELF's name
//! and what it is, the chip's program, a kernel or a reference by its
//! place in the derivation, or the whole ELF linked, for one no install
//! takes (the agent kernel among them). Two builds that print the same
//! lines run the same programs, whatever their ELFs' own hashes.
//!
//! ```text
//! cargo run -p vos-pvm-compiler --example programs -- a.elf b.elf
//! ```

use vos_pvm_compiler::{derive, link_elf_spi};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    for path in std::env::args().skip(1) {
        let elf = std::fs::read(&path)?;
        let name = path.rsplit('/').next().unwrap_or(&path);
        let programs: Vec<(String, Vec<u8>)> = match derive(&elf) {
            Ok(derived) => (0..)
                .map(|at: u32| at.to_string())
                .zip(derived.programs())
                .collect(),
            Err(_) => vec![("linked".into(), link_elf_spi(&elf)?)],
        };
        for (what, program) in &programs {
            let hash = vos_abi::ids::digest(program);
            let hash: String = hash.iter().map(|byte| format!("{byte:02x}")).collect();
            println!("{hash}  {name} {what}");
        }
    }
    Ok(())
}
