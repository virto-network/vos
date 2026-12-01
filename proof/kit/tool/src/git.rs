// SPDX-License-Identifier: GPL-3.0-or-later
//! VOS's files a kit is made from: the working tree's tracked files, or a
//! commit's, read with git.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::Path;
use std::process::{Command, Stdio};

use crate::{KitError, fail};

/// `git -C repo args`, its standard output; a failure is the tool's.
pub fn git(repo: &Path, args: &[&str]) -> Result<Vec<u8>, KitError> {
    let done = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(args)
        .output()
        .map_err(|error| KitError(format!("git: {error}")))?;
    if !done.status.success() {
        return fail(format!(
            "git {}: {}",
            args.join(" "),
            String::from_utf8_lossy(&done.stderr).trim()
        ));
    }
    Ok(done.stdout)
}

/// Whether `git -C repo args` succeeds.
pub fn git_ok(repo: &Path, args: &[&str]) -> bool {
    Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(args)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|status| status.success())
}

/// `git -C repo args`, fetching no missing object: a partial clone
/// otherwise asks the server for any commit by its hash. Its standard
/// output if it succeeds.
pub fn no_lazy_fetch(repo: &Path, args: &[&str]) -> Option<String> {
    let done = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(args)
        .env("GIT_NO_LAZY_FETCH", "1")
        .output()
        .ok()?;
    done.status
        .success()
        .then(|| String::from_utf8_lossy(&done.stdout).trim().to_string())
}

/// VOS's files a kit is made from, by path, and where they come from.
pub struct Tree {
    pub files: BTreeMap<String, Vec<u8>>,
    pub repository: String,
    pub commit: String,
    pub tag: Option<String>,
    pub dirty: bool,
}

impl Tree {
    pub fn read(&self, path: &str) -> Result<&[u8], KitError> {
        match self.files.get(path) {
            Some(content) => Ok(content),
            None => fail(format!("{path} is not in VOS at {}", self.commit)),
        }
    }

    /// The paths under `directory`, in order.
    pub fn under(&self, directory: &str) -> Vec<&str> {
        let prefix = format!("{}/", directory.trim_end_matches('/'));
        self.files
            .keys()
            .filter(|path| path.starts_with(&prefix))
            .map(String::as_str)
            .collect()
    }
}

/// The working tree's tracked files under `sources`.
pub fn worktree(repo: &Path, sources: &[&str]) -> Result<Tree, KitError> {
    let commit = String::from_utf8_lossy(&git(repo, &["rev-parse", "HEAD"])?)
        .trim()
        .to_string();
    let mut args = vec!["ls-files", "-z", "--"];
    args.extend_from_slice(sources);
    let listed = git(repo, &args)?;
    let mut files = BTreeMap::new();
    for path in listed
        .split(|&byte| byte == 0)
        .filter(|path| !path.is_empty())
    {
        let path = String::from_utf8_lossy(path).into_owned();
        match std::fs::read(repo.join(&path)) {
            Ok(content) => files.insert(path, content),
            Err(_) => {
                return fail(format!(
                    "{path} is tracked but missing from the working tree"
                ));
            }
        };
    }
    let mut args = vec!["diff", "--quiet", "HEAD", "--"];
    args.extend_from_slice(sources);
    let dirty = !git_ok(repo, &args);
    Ok(Tree {
        repository: repository(&files)?,
        files,
        commit,
        tag: None,
        dirty,
    })
}

/// The files under `sources` of commit `rev`, a tag or a commit.
pub fn at(repo: &Path, rev: &str, sources: &[&str]) -> Result<Tree, KitError> {
    let tag_ref = format!("refs/tags/{rev}");
    let tag =
        git_ok(repo, &["rev-parse", "--verify", "--quiet", &tag_ref]).then(|| rev.to_string());
    let name = if tag.is_some() { tag_ref.as_str() } else { rev };
    let commit = String::from_utf8_lossy(&git(
        repo,
        &["rev-parse", "--verify", &format!("{name}^{{commit}}")],
    )?)
    .trim()
    .to_string();
    let files = files_at(repo, &commit, sources)?;
    Ok(Tree {
        repository: repository(&files)?,
        files,
        commit,
        tag,
        dirty: false,
    })
}

/// Every regular file under `sources` at `commit`, by path; links and
/// submodules left out.
pub fn files_at(
    repo: &Path,
    commit: &str,
    sources: &[&str],
) -> Result<BTreeMap<String, Vec<u8>>, KitError> {
    let mut args = vec!["ls-tree", "-r", "-z", "--full-tree", commit, "--"];
    args.extend_from_slice(sources);
    let listed = git(repo, &args)?;
    let mut entries = Vec::new();
    for entry in listed
        .split(|&byte| byte == 0)
        .filter(|entry| !entry.is_empty())
    {
        let entry = String::from_utf8_lossy(entry);
        let Some((meta, path)) = entry.split_once('\t') else {
            return fail(format!("git ls-tree: {entry}"));
        };
        let meta: Vec<&str> = meta.split(' ').collect();
        if let [mode, "blob", object] = meta[..]
            && mode != "120000"
        {
            entries.push((path.to_string(), object.to_string()));
        }
    }
    let mut batch = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(["cat-file", "--batch"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| KitError(format!("git cat-file: {error}")))?;
    let mut input = batch.stdin.take().expect("piped");
    let objects: String = entries
        .iter()
        .map(|(_, object)| format!("{object}\n"))
        .collect();
    let writer = std::thread::spawn(move || input.write_all(objects.as_bytes()));
    let mut output = BufReader::new(batch.stdout.take().expect("piped"));
    let mut files = BTreeMap::new();
    for (path, object) in entries {
        let mut header = String::new();
        output
            .read_line(&mut header)
            .map_err(|error| KitError(format!("git cat-file: {error}")))?;
        let size = match header.trim_end().split(' ').collect::<Vec<_>>()[..] {
            [found, "blob", size] if found == object => size.parse::<usize>().ok(),
            _ => None,
        };
        let Some(size) = size else {
            return fail(format!("git cat-file: {path}: {}", header.trim_end()));
        };
        let mut content = vec![0; size + 1];
        output
            .read_exact(&mut content)
            .map_err(|error| KitError(format!("git cat-file: {path}: {error}")))?;
        content.pop();
        files.insert(path, content);
    }
    drop(output);
    let _ = writer.join();
    let done = batch
        .wait_with_output()
        .map_err(|error| KitError(format!("git cat-file: {error}")))?;
    if !done.status.success() {
        return fail(format!(
            "git cat-file: {}",
            String::from_utf8_lossy(&done.stderr).trim()
        ));
    }
    Ok(files)
}

/// The workspace's repository, as its root manifest names it.
fn repository(files: &BTreeMap<String, Vec<u8>>) -> Result<String, KitError> {
    let Some(root) = files.get("Cargo.toml") else {
        return fail("no Cargo.toml at VOS's root");
    };
    let manifest = crate::manifest::parse(root, "Cargo.toml")?;
    Ok(manifest
        .get("workspace")
        .and_then(|workspace| workspace.get("package"))
        .and_then(|package| package.get("repository"))
        .and_then(|repository| repository.as_str())
        .unwrap_or_default()
        .to_string())
}
