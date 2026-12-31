//! The programs of each ELF given, a line each: its hash, the ELF's name
//! and what it is, the chip's program, a kernel or a reference by its
//! place in the derivation. An ELF no install takes is linked whole:
//! `linked` for one with no schema, which is no chip (the agent kernel
//! among them), and `refused: <why>`, the error's variant, for a chip whose
//! derivation is refused. Two builds that print the same
//! lines run the same programs, whatever their ELFs' own hashes.
//!
//! ```text
//! cargo run -p vos-pvm-compiler --example programs -- a.elf b.elf
//! ```

use vos_pvm_compiler::{DeriveError, derive, link_elf_spi, schema};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    for path in std::env::args().skip(1) {
        let elf = std::fs::read(&path)?;
        let name = path.rsplit('/').next().unwrap_or(&path);
        let programs: Vec<(String, Vec<u8>)> = match derive(&elf) {
            Ok(derived) => (0..)
                .map(|at: u32| at.to_string())
                .zip(derived.programs())
                .collect(),
            Err(error) => {
                let what = match schema(&elf) {
                    Err(DeriveError::NoSchema) => "linked".into(),
                    _ => format!("refused: {}", variant(&error)),
                };
                vec![(what, link_elf_spi(&elf)?)]
            }
        };
        for (what, program) in &programs {
            let hash = vos_abi::ids::digest(program);
            let hash: String = hash.iter().map(|byte| format!("{byte:02x}")).collect();
            println!("{hash}  {name} {what}");
        }
    }
    Ok(())
}

/// The name of `error`'s variant, without what it holds.
fn variant(error: &DeriveError) -> String {
    let shown = format!("{error:?}");
    let name = shown.split(|c: char| !c.is_alphanumeric()).next();
    name.unwrap_or_default().into()
}
