// SPDX-License-Identifier: GPL-3.0-or-later
//! `vos-kit sync`: a vendored kit checked against the commit its `VENDOR`
//! names, vendored anew there by that commit's own copy of this tool.

use std::path::{Path, PathBuf};
use std::process::Command;

use crate::git::{self, files_at, no_lazy_fetch};
use crate::kit::{TOOL, read_kit, tree_hash, vendor_file};
use crate::{KitError, fail};

/// VOS's canonical repository, which a sync clones unless `--vos` names
/// another: never the kit's `VENDOR`, which the kit's own changes could
/// rewrite.
const CANONICAL: &str = "https://codeberg.org/Virto/VOS.git";

/// Whether `tag` is a tag's name as `VENDOR` gives one.
fn tag_name(tag: &str) -> bool {
    let mut bytes = tag.bytes();
    let allowed = |byte: u8| byte.is_ascii_alphanumeric() || b"._/".contains(&byte);
    bytes.next().is_some_and(allowed) && bytes.all(|byte| allowed(byte) || byte == b'-')
}

/// A directory of the sync's own, removed when dropped.
struct Scratch(PathBuf);

impl Scratch {
    fn new(base: Option<PathBuf>) -> Result<Self, KitError> {
        let base = base.unwrap_or_else(std::env::temp_dir);
        std::fs::create_dir_all(&base)
            .map_err(|error| KitError(format!("{}: {error}", base.display())))?;
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.subsec_nanos());
        for attempt in 0..1000u32 {
            let dir = base.join(format!("vos-sync-{}-{nanos}-{attempt}", std::process::id()));
            if std::fs::create_dir(&dir).is_ok() {
                return Ok(Self(dir));
            }
        }
        fail(format!("no scratch directory under {}", base.display()))
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The VOS repository to sync against, and whether it is local: an
/// `https://` URL, cloned bare without blobs, or a local clone, which only
/// `--vos` names.
fn vos_repository(spec: &str, scratch: &Path) -> Result<(PathBuf, bool), KitError> {
    if spec.starts_with("https://") {
        let clone = scratch.join("vos.git");
        let done = Command::new("git")
            .args([
                "clone",
                "--quiet",
                "--bare",
                "--filter=blob:none",
                "--",
                spec,
            ])
            .arg(&clone)
            .output()
            .map_err(|error| KitError(format!("git: {error}")))?;
        if !done.status.success() {
            return fail(format!(
                "cloning {spec}: {}",
                String::from_utf8_lossy(&done.stderr).trim()
            ));
        }
        return Ok((clone, false));
    }
    let path = PathBuf::from(spec);
    if !path.is_dir() || !git::git_ok(&path, &["rev-parse", "--git-dir"]) {
        return fail(format!(
            "{spec} is neither an https:// URL nor a local git repository"
        ));
    }
    let path = path
        .canonicalize()
        .map_err(|error| KitError(format!("{spec}: {error}")))?;
    Ok((path, true))
}

/// The kit vendored anew at `rev` (commit `commit`) of `repo` into
/// `reference`, by that commit's own copy of this tool, built `--locked`.
fn vendor_at(
    repo: &Path,
    commit: &str,
    rev: &str,
    scratch: &Path,
    reference: &Path,
) -> Result<(), KitError> {
    let tool = scratch.join("tool");
    for (path, content) in files_at(repo, commit, &[TOOL])? {
        let target = tool.join(&path[TOOL.len() + 1..]);
        std::fs::create_dir_all(target.parent().expect("a file's directory"))
            .and_then(|()| std::fs::write(&target, content))
            .map_err(|error| KitError(format!("{}: {error}", target.display())))?;
    }
    if !tool.join("Cargo.toml").is_file() {
        return fail(format!("VOS at {commit} holds no {TOOL}"));
    }
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let mut command = Command::new(cargo);
    command
        .args(["run", "--quiet", "--locked", "--manifest-path"])
        .arg(tool.join("Cargo.toml"))
        .args(["--", "vendor"])
        .arg(reference)
        .arg("--repo")
        .arg(repo)
        .args(["--rev", rev]);
    // A target directory of the sync's own: cargo keys a workspace root's
    // build by its path relative to itself, so in a shared one a binary
    // built from other sources (a kit's own tool) can pass as this one,
    // fresh. `VOS_KIT_TARGET_DIR` names one the caller keeps for this
    // commit's tool alone (`vos-sync.sh`'s, VOS's own test's).
    let target = std::env::var_os("VOS_KIT_TARGET_DIR")
        .map_or_else(|| scratch.join("target"), PathBuf::from);
    command
        .env_remove("CARGO_TARGET_DIR")
        .env("CARGO_TARGET_DIR", target);
    let done = command
        .output()
        .map_err(|error| KitError(format!("cargo: {error}")))?;
    if !done.status.success() {
        return fail(format!(
            "vendoring VOS {rev} anew: {}",
            String::from_utf8_lossy(&done.stderr).trim()
        ));
    }
    Ok(())
}

/// `vos-kit sync`.
pub fn sync(
    directory: &Path,
    vos: Option<&str>,
    allow_untagged: bool,
    scratch: Option<PathBuf>,
) -> Result<(), KitError> {
    let files = read_kit(directory)?;
    if !files.contains_key(crate::kit::VENDOR) {
        return fail(format!("{} has no VENDOR file", directory.display()));
    }
    let vendored = vendor_file(&files)?;
    if vendored.get("dirty").and_then(toml::Value::as_bool) == Some(true) {
        return fail("the kit was vendored from uncommitted sources: vendor it from a tag");
    }
    let commit = vendored
        .get("commit")
        .and_then(toml::Value::as_str)
        .unwrap_or_default();
    if commit.len() != 40
        || !commit
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    {
        return fail(format!("VENDOR's commit {commit:?} is not 40 hex digits"));
    }
    let tag = match vendored.get("tag") {
        None => None,
        Some(toml::Value::String(tag)) if tag_name(tag) => Some(tag.as_str()),
        Some(tag) => return fail(format!("VENDOR's tag {tag} is not a tag name")),
    };
    if tag.is_none() && !allow_untagged {
        return fail("VENDOR names no tag: a kit is vendored from a VOS tag");
    }
    let computed = tree_hash(&files);
    let said = vendored
        .get("tree")
        .and_then(toml::Value::as_str)
        .unwrap_or_default();
    if computed != said {
        return fail(format!(
            "the kit's files differ from VENDOR's hash (a file edited, added or removed): {computed}, VENDOR says {said}"
        ));
    }

    let expected = {
        let scratch = Scratch::new(scratch)?;
        let (repo, local) = vos_repository(vos.unwrap_or(CANONICAL), &scratch.0)?;
        if tag.is_none() && !local {
            return fail("an untagged kit syncs against a local clone alone");
        }
        if let Some(tag) = tag {
            let Some(tagged) = no_lazy_fetch(
                &repo,
                &[
                    "rev-parse",
                    "--verify",
                    "--quiet",
                    &format!("refs/tags/{tag}^{{commit}}"),
                ],
            ) else {
                return fail(format!("{} holds no tag {tag}", repo.display()));
            };
            if tagged != commit {
                return fail(format!(
                    "tag {tag} is {tagged} in {}, VENDOR says {commit}",
                    repo.display()
                ));
            }
        } else if no_lazy_fetch(&repo, &["cat-file", "-e", &format!("{commit}^{{commit}}")])
            .is_none()
        {
            return fail(format!(
                "{} holds no commit {commit}: fetch it",
                repo.display()
            ));
        }
        let reference = scratch.0.join("reference");
        vendor_at(&repo, commit, tag.unwrap_or(commit), &scratch.0, &reference)?;
        read_kit(&reference)?
    };

    let mut report: Vec<String> = Vec::new();
    report.extend(
        expected
            .keys()
            .filter(|path| !files.contains_key(*path))
            .map(|path| format!("missing {path}")),
    );
    report.extend(
        files
            .keys()
            .filter(|path| !expected.contains_key(*path))
            .map(|path| format!("not VOS's {path}")),
    );
    report.extend(
        files
            .iter()
            .filter(|(path, content)| expected.get(*path).is_some_and(|other| other != *content))
            .map(|(path, _)| format!("differs {path}")),
    );
    let rev = tag.unwrap_or(commit);
    if !report.is_empty() {
        return fail(format!(
            "the kit is not VOS's at {rev}:\n  {}",
            report.join("\n  ")
        ));
    }
    println!("the kit is VOS's at {rev}: {computed}");
    Ok(())
}
