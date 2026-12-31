//! An agent with one chip, the counter, on this device:
//! `counter <vos-agent.elf> <counter.elf> <directory>`.

use vos_embed::Device;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let [kernel, chip, directory] = &arguments[..] else {
        return Err("give the agent kernel, a chip and a directory".into());
    };

    let device = Device::open(directory, &std::fs::read(kernel)?).wait()?;
    println!("opened {directory}");

    let agent = device.create().wait()?;
    println!("made agent {}", agent.id().0);

    let counter = agent.install(&std::fs::read(chip)?).wait()?;
    println!("installed chip {}", counter.id().0);

    let total: u64 = counter.call("increment", &5u64).wait()?;
    println!("increment(5) = {total}");

    let value: u64 = counter.query("value", &()).wait()?;
    println!("value() = {value}");
    Ok(())
}
