//! Writes the file of programs an app ships for the person's space:
//! `parts <vos-agent.elf> <vos-credential-book.elf> <vos-device-book.elf>
//! <vos-credentials.elf> <file>`. `just personal-parts` runs it.

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let [agent, credential_book, device_book, credentials, file] = &arguments[..] else {
        return Err("give the four programs and the file to write".into());
    };
    let parts = vos_embed::personal::parts(
        &std::fs::read(agent)?,
        &std::fs::read(credential_book)?,
        &std::fs::read(device_book)?,
        &std::fs::read(credentials)?,
    )?;
    std::fs::write(file, &parts)?;
    println!("{file}: {} bytes", parts.len());
    Ok(())
}
