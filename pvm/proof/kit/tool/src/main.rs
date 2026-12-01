// SPDX-License-Identifier: GPL-3.0-or-later
//! VOS's verifier kit: the crates a venue links to judge VOS statements,
//! vendored for a chain's runtime (Kreivo's `vendor/vos-verifier/`), and the
//! check that a vendored kit is exactly VOS's at the commit it names.
//!
//! The kit holds:
//! - `vos-anchor`, `vos-statement`, `vos-pvm-final-verifier`,
//!   `vos-pvm-recair-air` and `vos-pvm-poseidon2`: their sources, and
//!   manifests made concrete (no workspace inheritance; each other by path;
//!   Stwo a git dependency at VOS's pin, without default features; no
//!   dev-dependencies, tests or bins, which stay in VOS);
//! - `fixtures/`: the golden fixtures `vos-statement`'s `fixtures` feature
//!   reads (`../fixtures` from its manifest);
//! - `conformance/`: the conformance vectors G1–G17 (`spaces.json`) and the
//!   mutation lists (`mutations.json`), which VOS's reference mock generates;
//! - the licence texts, each its path in VOS and its name in the kit: the
//!   GPL-3.0 the five crates, the fixtures, the conformance vectors and this
//!   tool are under (`VENDOR` says so; the data files carry no header, so
//!   their bytes stay the fixtures'), and the Apache-2.0 beside the MIT text
//!   in `vos-pvm-poseidon2`'s `src/packed/` (Plonky3's, MIT or Apache-2.0);
//! - this tool's source, `vos-kit/` (its manifest, its lock and `src/`: its
//!   own workspace);
//! - `VENDOR`: the repository (for information), the commit, the tag, the
//!   Stwo pin and the tree's hash;
//! - `.gitattributes`, so a checkout keeps the kit's bytes.
//!
//! Usage, in a VOS checkout (`just vendor-verifier`, `just vos-sync`):
//!
//! ```text
//! vos-kit vendor <dir> [--repo <VOS repository>] [--rev <tag or commit>]
//! ```
//!
//! writes the kit into `<dir>`: from the working tree, or from `--rev`'s
//! commit. A kit vendored from uncommitted sources says so in `VENDOR`, and
//! no sync accepts it; a release vendors from a tag, and a sync refuses a
//! kit that names none (`--allow-untagged`, against a local clone alone, for
//! VOS's own checks). It refuses conformance vectors that do not describe
//! the fixtures it carries: a proof of another length or hash, a patch or a
//! byte range past its fixture.
//!
//! ```text
//! vos-kit sync <dir> [--vos <local clone or https:// URL>] [--allow-untagged] [--scratch <dir>]
//! ```
//!
//! recomputes the tree's hash against `VENDOR`'s, checks that the tag
//! `VENDOR` names is the commit it names (fetching nothing the clone lacks),
//! then vendors the kit anew from that tag, by the tag's own copy of this
//! tool (built with cargo, `--locked`), and refuses any difference, file by
//! file: the sources, the manifests, the fixtures, the conformance vectors
//! and `VENDOR` itself. `--vos` defaults to VOS's canonical repository,
//! cloned bare without blobs; `VENDOR`'s repository is never used.
//! `--scratch` is where the clone, the tool and the reference kit go
//! (default: the system's temporary directory); the sync removes what it
//! wrote there. It needs git and cargo.
//!
//! ```text
//! vos-kit hash <dir>
//! ```
//!
//! prints a kit's tree hash.
//!
//! A consumer never runs the kit's own copy of this tool, which the kit's
//! changes could replace: `vos-sync.sh`, kept outside the kit, takes the
//! tool from the tag in VOS's canonical repository and runs that, and
//! refuses a kit whose `VENDOR` names another tag than the one the consumer
//! expects. The tags are not signed: push access to the canonical
//! repository is what the sync's trust rests on.
//!
//! The kit ships no lock file for its crates: a consumer's build resolves
//! their dependencies on its own lock. `pvm/proof/kit/Cargo.lock` is the one
//! VOS's `just check-kit` builds the kit on.

mod git;
mod kit;
mod manifest;
mod sync;

use std::path::PathBuf;
use std::process::ExitCode;

/// A refusal: what the tool says before it exits with 1.
#[derive(Debug)]
pub struct KitError(pub String);

impl std::fmt::Display for KitError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// Fails with `message`.
pub fn fail<T>(message: impl Into<String>) -> Result<T, KitError> {
    Err(KitError(message.into()))
}

const USAGE: &str = "usage:
  vos-kit vendor <dir> [--repo <VOS repository>] [--rev <tag or commit>]
  vos-kit sync <dir> [--vos <local clone or https:// URL>] [--allow-untagged] [--scratch <dir>]
  vos-kit hash <dir>";

/// The command line: a command, its one positional argument, its options
/// with a value and its flags.
struct Arguments {
    command: String,
    dir: PathBuf,
    options: Vec<(String, String)>,
    flags: Vec<String>,
}

impl Arguments {
    fn parse(valued: &[&str], flags: &[&str]) -> Result<Self, KitError> {
        let mut args = std::env::args().skip(1);
        let Some(command) = args.next() else {
            return fail(USAGE);
        };
        let mut dir = None;
        let mut options = Vec::new();
        let mut set = Vec::new();
        while let Some(arg) = args.next() {
            if valued.contains(&arg.as_str()) {
                let Some(value) = args.next() else {
                    return fail(format!("{arg} takes a value\n{USAGE}"));
                };
                options.push((arg, value));
            } else if flags.contains(&arg.as_str()) {
                set.push(arg);
            } else if arg.starts_with("--") || dir.is_some() {
                return fail(format!("unexpected {arg}\n{USAGE}"));
            } else {
                dir = Some(PathBuf::from(arg));
            }
        }
        let Some(dir) = dir else {
            return fail(USAGE);
        };
        Ok(Self {
            command,
            dir,
            options,
            flags: set,
        })
    }

    fn option(&self, name: &str) -> Option<&str> {
        self.options
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    }

    fn flag(&self, name: &str) -> bool {
        self.flags.iter().any(|flag| flag == name)
    }
}

fn run() -> Result<(), KitError> {
    let command = std::env::args().nth(1).unwrap_or_default();
    match command.as_str() {
        "vendor" => {
            let arguments = Arguments::parse(&["--repo", "--rev"], &[])?;
            kit::vendor(
                &arguments.dir,
                arguments.option("--repo").map(PathBuf::from),
                arguments.option("--rev"),
            )
        }
        "sync" => {
            let arguments = Arguments::parse(&["--vos", "--scratch"], &["--allow-untagged"])?;
            sync::sync(
                &arguments.dir,
                arguments.option("--vos"),
                arguments.flag("--allow-untagged"),
                arguments.option("--scratch").map(PathBuf::from),
            )
        }
        "hash" => {
            let arguments = Arguments::parse(&[], &[])?;
            debug_assert_eq!(arguments.command, "hash");
            println!("{}", kit::tree_hash(&kit::read_kit(&arguments.dir)?));
            Ok(())
        }
        _ => fail(USAGE),
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("vos-kit: {error}");
            ExitCode::FAILURE
        }
    }
}
