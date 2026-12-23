// SPDX-License-Identifier: GPL-3.0-or-later
//! The sync check's own test (`just check-kit`), on a scratch clone of VOS
//! with a test tag at `VOS_KIT_REV` (default `HEAD`):
//! - a kit vendored at the tag syncs, by `vos-kit` and by the consumer's
//!   bootstrap `vos-sync.nu` given the tag it expects, its paths absolute
//!   or relative to the consumer's directory; a kit vendored at
//!   another tag syncs by `vos-kit` and is refused by the bootstrap given
//!   the first;
//! - a fixture the conformance vectors do not describe (a byte of the wrap
//!   changed) is refused by the vendoring;
//! - one byte changed in any vendored file is refused, whether `VENDOR`'s
//!   hash is left as it was or recomputed over the change; so is a file
//!   added or removed;
//! - a kit whose own tool is replaced by one that accepts anything passes
//!   that tool and is refused by the bootstrap, which runs the tag's;
//! - `VENDOR` naming no tag, a malformed commit or tag, or a tag of another
//!   commit is refused.
//!
//! The scratch directory is `VOS_KIT_SCRATCH` (default: under the target's
//! tmp directory). The tag's tool, which each sync builds, builds into a
//! target directory kept beside it (`VOS_KIT_TARGET_DIR`), so its
//! dependencies build once; the tampered kit's own tool builds into another,
//! and the bootstrap into one of its own each run.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const TAG: &str = "kit-check";

/// The file the vendoring's `fixtures` holds the masked wrap in.
const WRAP: &str = "proof/fixtures/wrap.proof";

fn git(args: &[&str]) -> String {
    let done = Command::new("git").args(args).output().expect("git");
    assert!(
        done.status.success(),
        "git {}: {}",
        args.join(" "),
        String::from_utf8_lossy(&done.stderr)
    );
    String::from_utf8_lossy(&done.stdout).trim().to_string()
}

fn flip(path: &Path) {
    let mut content =
        std::fs::read(path).unwrap_or_else(|error| panic!("{}: {error}", path.display()));
    let middle = content.len() / 2;
    content[middle] ^= 0x01;
    std::fs::write(path, content).unwrap();
}

fn copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_dir(&entry.path(), &target);
        } else {
            std::fs::copy(entry.path(), target).unwrap();
        }
    }
}

struct Check {
    scratch: PathBuf,
    clone: PathBuf,
    target: PathBuf,
}

impl Check {
    fn kit(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_vos-kit"))
            .args(args)
            .env("VOS_KIT_TARGET_DIR", &self.target)
            .output()
            .expect("vos-kit")
    }

    fn sync(&self, kit: &Path) -> Output {
        let work = self.scratch.join("work");
        self.kit(&[
            "sync",
            kit.to_str().unwrap(),
            "--vos",
            self.clone.to_str().unwrap(),
            "--scratch",
            work.to_str().unwrap(),
        ])
    }

    fn bootstrap(&self, kit: &Path, expected: &str) -> Output {
        self.bootstrap_in(Path::new("."), kit, expected, &self.clone)
    }

    /// The bootstrap run in `dir`.
    fn bootstrap_in(&self, dir: &Path, kit: &Path, expected: &str, clone: &Path) -> Output {
        let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("../vos-sync.nu");
        Command::new("nu")
            .current_dir(dir)
            .arg(script)
            .arg(kit)
            .arg(expected)
            .arg(clone)
            .env("VOS_SYNC_SCRATCH", self.scratch.join("work"))
            .output()
            .expect("nu")
    }

    fn copy(&self, kit: &Path) -> PathBuf {
        let tampered = self.scratch.join("tampered");
        let _ = std::fs::remove_dir_all(&tampered);
        copy_dir(kit, &tampered);
        tampered
    }

    /// `VENDOR`'s tree hash recomputed over `kit` as it now is.
    fn rehash(&self, kit: &Path) {
        let done = self.kit(&["hash", kit.to_str().unwrap()]);
        accepted(&done, "hashing");
        vendor_line(
            kit,
            "tree",
            Some(String::from_utf8_lossy(&done.stdout).trim()),
        );
    }
}

fn refused(done: &Output, why: &str, case: &str) {
    let stderr = String::from_utf8_lossy(&done.stderr);
    assert!(
        !done.status.success() && stderr.contains(why),
        "{case}: not refused ({why:?}):\n{}{stderr}",
        String::from_utf8_lossy(&done.stdout)
    );
}

fn accepted(done: &Output, case: &str) {
    assert!(
        done.status.success(),
        "{case}: refused:\n{}{}",
        String::from_utf8_lossy(&done.stdout),
        String::from_utf8_lossy(&done.stderr)
    );
}

/// `VENDOR`'s `key` set to `value` (a TOML string), or removed.
fn vendor_line(kit: &Path, key: &str, value: Option<&str>) {
    let vendor = kit.join("VENDOR");
    let prefix = format!("{key} = ");
    let mut lines: Vec<String> = std::fs::read_to_string(&vendor)
        .unwrap()
        .lines()
        .filter(|line| !line.starts_with(&prefix))
        .map(str::to_string)
        .collect();
    if let Some(value) = value {
        lines.push(format!("{key} = \"{value}\""));
    }
    std::fs::write(vendor, lines.join("\n") + "\n").unwrap();
}

#[test]
fn the_sync_refuses_every_kit_but_the_tags() {
    let here = Path::new(env!("CARGO_MANIFEST_DIR"));
    let repo = PathBuf::from(git(&[
        "-C",
        here.to_str().unwrap(),
        "rev-parse",
        "--show-toplevel",
    ]));
    let repo = repo.to_str().unwrap();
    let rev = std::env::var("VOS_KIT_REV").unwrap_or_else(|_| "HEAD".to_string());
    let tmp = Path::new(env!("CARGO_TARGET_TMPDIR"));
    let scratch =
        std::env::var_os("VOS_KIT_SCRATCH").map_or_else(|| tmp.join("kit-check"), PathBuf::from);
    let _ = std::fs::remove_dir_all(&scratch);
    std::fs::create_dir_all(&scratch).unwrap();

    let commit = git(&[
        "-C",
        repo,
        "rev-parse",
        "--verify",
        &format!("{rev}^{{commit}}"),
    ]);
    let clone = scratch.join("vos.git");
    let common = git(&[
        "-C",
        repo,
        "rev-parse",
        "--path-format=absolute",
        "--git-common-dir",
    ]);
    git(&[
        "clone",
        "--quiet",
        "--bare",
        "--shared",
        "--no-tags",
        &common,
        clone.to_str().unwrap(),
    ]);
    let at = clone.to_str().unwrap();
    git(&["-C", at, "tag", TAG, &commit]);
    git(&[
        "-C",
        at,
        "tag",
        &format!("{TAG}-other"),
        &format!("{commit}^"),
    ]);
    git(&["-C", at, "tag", &format!("{TAG}-also"), &commit]);
    let check = Check {
        scratch: scratch.clone(),
        clone: clone.clone(),
        target: tmp.join("kit-tool-target"),
    };

    let kit = scratch.join("kit");
    let kit_arg = kit.to_str().unwrap();
    accepted(
        &check.kit(&["vendor", kit_arg, "--repo", at, "--rev", TAG]),
        "vendoring at the test tag",
    );
    accepted(&check.sync(&kit), "a kit vendored at a tag");
    accepted(
        &check.bootstrap(&kit, TAG),
        "a kit vendored at a tag, by the bootstrap",
    );
    let relative = |path: &Path| PathBuf::from(path.file_name().unwrap());
    accepted(
        &check.bootstrap_in(&scratch, &relative(&kit), TAG, &relative(&clone)),
        "a kit vendored at a tag, by the bootstrap from its directory",
    );

    // A kit of another tag is VOS's there, and not the tag the consumer
    // expects.
    let other = scratch.join("other");
    let also = format!("{TAG}-also");
    accepted(
        &check.kit(&[
            "vendor",
            other.to_str().unwrap(),
            "--repo",
            at,
            "--rev",
            &also,
        ]),
        "vendoring at another tag",
    );
    accepted(&check.sync(&other), "a kit vendored at another tag");
    refused(
        &check.bootstrap(&other, TAG),
        &format!("names tag {also}, expected {TAG}"),
        "a kit of another tag, by the bootstrap",
    );
    std::fs::remove_dir_all(&other).unwrap();

    // The wrap changed under the vectors: the vendoring refuses it.
    let checkout = scratch.join("checkout");
    git(&[
        "clone",
        "--quiet",
        "--shared",
        "--branch",
        TAG,
        at,
        checkout.to_str().unwrap(),
    ]);
    flip(&checkout.join(WRAP));
    refused(
        &check.kit(&[
            "vendor",
            scratch.join("stale").to_str().unwrap(),
            "--repo",
            checkout.to_str().unwrap(),
        ]),
        "do not describe the kit's fixtures",
        "a wrap the conformance vectors do not describe",
    );
    std::fs::remove_dir_all(&checkout).unwrap();

    let victims = [
        "vos-statement/src/lib.rs",
        "vos-pvm-wrap-verifier/Cargo.toml",
        "fixtures/wrap.proof",
        "vos-kit/src/main.rs",
        ".gitattributes",
    ];
    for victim in victims {
        let tampered = check.copy(&kit);
        flip(&tampered.join(victim));
        refused(
            &check.sync(&tampered),
            "differ from VENDOR's hash",
            &format!("{victim}, a byte flipped"),
        );
        check.rehash(&tampered);
        refused(
            &check.sync(&tampered),
            &format!("differs {victim}"),
            &format!("{victim}, a byte flipped and rehashed"),
        );
    }

    let added = |kit: &Path| std::fs::write(kit.join("vos-anchor/src/extra.rs"), "").unwrap();
    let removed = |kit: &Path| std::fs::remove_file(kit.join("fixtures/statements.cases")).unwrap();
    type Change<'a> = (&'a str, &'a dyn Fn(&Path), &'a str);
    let changes: [Change; 2] = [
        ("a file added", &added, "not VOS's vos-anchor/src/extra.rs"),
        (
            "a file removed",
            &removed,
            "missing fixtures/statements.cases",
        ),
    ];
    for (case, change, why) in changes {
        let tampered = check.copy(&kit);
        change(&tampered);
        refused(&check.sync(&tampered), "differ from VENDOR's hash", case);
        check.rehash(&tampered);
        refused(&check.sync(&tampered), why, &format!("{case}, rehashed"));
    }

    // The kit's own tool replaced by one that accepts anything, beside a
    // change: it passes itself; the bootstrap runs the tag's and refuses.
    let tampered = check.copy(&kit);
    std::fs::write(tampered.join("vos-statement/src/lib.rs"), "// not VOS's\n").unwrap();
    std::fs::write(
        tampered.join("vos-kit/src/main.rs"),
        "fn main() {\n    println!(\"the kit is VOS's\");\n}\n",
    )
    .unwrap();
    check.rehash(&tampered);
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let lying = Command::new(cargo)
        .args(["run", "--quiet", "--locked", "--manifest-path"])
        .arg(tampered.join("vos-kit/Cargo.toml"))
        .arg("--")
        .arg("sync")
        .arg(&tampered)
        .env("CARGO_TARGET_DIR", tmp.join("kit-tampered-target"))
        .output()
        .expect("cargo");
    accepted(&lying, "the tampered kit's own tool");
    refused(
        &check.bootstrap(&tampered, TAG),
        "differs vos-statement/src/lib.rs",
        "a tampered kit, by the bootstrap",
    );

    // `VENDOR`'s names, outside the hash, each refused.
    let short = &commit[..12];
    let other_tag = format!("{TAG}-other");
    let missing_tag = format!("{TAG}-none");
    let names: [(&str, &str, Option<&str>, &str); 5] = [
        ("no tag", "tag", None, "names no tag"),
        (
            "a short commit",
            "commit",
            Some(short),
            "is not 40 hex digits",
        ),
        (
            "a tag read as an option",
            "tag",
            Some("-x"),
            "is not a tag name",
        ),
        (
            "a tag of another commit",
            "tag",
            Some(&other_tag),
            "VENDOR says",
        ),
        ("a tag VOS lacks", "tag", Some(&missing_tag), "holds no tag"),
    ];
    for (case, key, value, why) in names {
        let tampered = check.copy(&kit);
        vendor_line(&tampered, key, value);
        refused(&check.sync(&tampered), why, &format!("VENDOR with {case}"));
    }
    let tampered = check.copy(&kit);
    vendor_line(&tampered, "tag", None);
    refused(
        &check.bootstrap(&tampered, TAG),
        "names no tag",
        "VENDOR with no tag, by the bootstrap",
    );

    let _ = std::fs::remove_dir_all(&scratch);
    println!(
        "the sync check refuses a one-byte change in each of {} vendored files, a file added and one \
         removed, a kit's own tool, VENDOR's untagged, malformed or moved names and a tag the consumer \
         does not expect; the vendoring refuses a wrap its vectors do not describe",
        victims.len()
    );
}
