//! The person's space on this machine, claimed at a home: `space
//! <vos-agent.elf> <parts> <home's code> <directory>`. `just personal-parts`
//! writes the parts, and `just test-home` runs a home and prints its code.
//!
//! Its keys lie in files that anyone who reads the directory can use
//! (`file_keys.rs`): it is for trying a space out.

mod file_keys;

use std::io::Write;
use std::path::Path;

use vos_embed::personal::{Claim, Home, Personal, Phase};
use vos_embed::{Device, Error};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let [kernel, parts, home, directory] = &arguments[..] else {
        return Err("give the agent kernel, the parts, a home's code and a directory".into());
    };
    let directory = Path::new(directory);
    let device = Device::open(directory.join("device"), &std::fs::read(kernel)?).wait()?;
    let keys = file_keys::FileKeys::new(directory.join("keys-for-trying-out"));
    let space = device.personal(&std::fs::read(parts)?, keys).wait()?;

    let status = space.status();
    match (status.phase, status.home) {
        (Phase::Local, _) => claim(&space, &home.parse()?)?,
        // Cut short: it ends at its own home.
        (Phase::Claiming, Some(home)) => claim(&space, &home)?,
        (Phase::Held, _) => space.sync().wait()?,
        (Phase::Removed | Phase::Stuck, _) => {
            let forgetting = space.forget()?;
            println!("This device lost its space: {:?}", forgetting.loss());
            if yes("Forget it?") {
                forgetting.confirm().wait()?;
            }
        }
        (phase, _) => println!("{phase:?}"),
    }
    println!("{:#?}", space.status());
    device.close().wait()?;
    Ok(())
}

fn claim(space: &Personal, home: &Home) -> Result<(), Error> {
    println!("claiming, which takes minutes");
    if let Claim::Write(kit) = space.claim(home, "a computer").wait()? {
        if kit.voids_earlier() {
            println!("The words shown before are void.");
        }
        println!("Write these words down:\n\n{}\n", kit.words());
        println!("They are good at this home:\n\n{}\n", kit.home());
        if !yes("Did you write them down?") {
            // Dropped, the kit claims nothing.
            return Ok(());
        }
        kit.written().wait()?;
    }
    Ok(())
}

fn yes(question: &str) -> bool {
    print!("{question} (yes) ");
    let _ = std::io::stdout().flush();
    let mut answer = String::new();
    std::io::stdin().read_line(&mut answer).is_ok() && answer.trim() == "yes"
}
