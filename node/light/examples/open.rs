//! The device's personal space opened over the library's own host, and its
//! status printed each time it changes until it closes.
//!
//! ```text
//! open DIR AGENT CREDENTIAL-BOOK DEVICE-BOOK AUTH
//! ```
//!
//! The directory, and the release artifacts an app ships (`vos_light::release`).
//! A device that holds no space prints one status and waits: nothing of it
//! runs until a flow (`Personal::claim`, say) needs the network.

use std::path::Path;
use std::time::Duration;

use vos_light::space::{
    Artifacts, CREDENTIAL_BOOK, DEVICE_BOOK, Error, OwnSettings, Parts, Running, Waited,
};

fn main() -> Result<(), Error> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [directory, agent, credentials, devices, auth] = &args[..] else {
        panic!("open DIR AGENT CREDENTIAL-BOOK DEVICE-BOOK AUTH");
    };
    let read = |path: &String| std::fs::read(path).expect("a release artifact");
    let parts = Parts {
        artifacts: Artifacts {
            agent: read(agent),
            books: vec![
                (CREDENTIAL_BOOK, read(credentials)),
                (DEVICE_BOOK, read(devices)),
            ],
        },
        auth: read(auth),
    };
    let space = Running::open(Path::new(directory), &parts, &OwnSettings::default())?;
    let mut waited = Waited::Changed;
    while waited != Waited::Closed {
        let status = space.status()?;
        println!("{:?}, network {:?}", status.phase, status.network);
        waited = space.wait_changed(status.version, Duration::MAX);
    }
    Ok(())
}
