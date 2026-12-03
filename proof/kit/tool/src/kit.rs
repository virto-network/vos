// SPDX-License-Identifier: GPL-3.0-or-later
//! The kit's files, made from VOS's tree; its tree hash; a kit read from
//! and written to a directory.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use blake2::digest::consts::U32;
use blake2::{Blake2b, Digest};
use serde_json::Value;

use crate::git::{self, Tree};
use crate::manifest::{self, Manifests};
use crate::{KitError, fail};

/// This tool's source in VOS: a sync builds and runs the vendored commit's.
pub const TOOL: &str = "proof/kit/tool";

/// The vendored crates, by package, and their directories in VOS.
pub const CRATES: [(&str, &str); 5] = [
    ("vos-anchor", "pvm/anchor"),
    ("vos-statement", "proof/statement"),
    ("vos-pvm-wrap-verifier", "proof/wrap-verifier"),
    ("vos-pvm-recursion-air", "proof/recursion-air"),
    ("vos-pvm-poseidon2", "pvm/poseidon2"),
];

/// Features left in VOS: `vos-statement`'s `pvm-guest` builds the JAM
/// refine program, a bin. Its code compiles out of the kit, and an
/// optional dependency only it enabled goes with it.
pub const DROPPED_FEATURES: [(&str, &[&str]); 1] = [("vos-statement", &["pvm-guest"])];

/// The golden fixtures `vos-statement`'s `fixtures` reader takes: the
/// final proofs and the cases.
const FIXTURES: &str = "proof/fixtures";
const FIXTURE_FILES: [&str; 2] = ["statements.cases", "wrap*.proof"];

/// The conformance vectors, each its path in VOS and its name under
/// `conformance/`, which the reference mock writes (`just conformance`);
/// the vendor and the sync carry and check them as every other file.
const CONFORMANCE: [(&str, &str); 2] = [
    ("tools/kreivo/conformance/spaces.json", "spaces.json"),
    ("tools/kreivo/conformance/mutations.json", "mutations.json"),
];

/// The licence texts, each its path in VOS and its name in the kit.
const LICENSES: [(&str, &str); 2] = [
    ("LICENSE-GPL-3.0", "LICENSE-GPL-3.0"),
    ("pvm/LICENSE-APACHE-2.0", "LICENSE-APACHE-2.0"),
];

/// The kit's own files, beside the crates.
pub const VENDOR: &str = "VENDOR";
pub const KIT_TOOL: &str = "vos-kit";

/// The tree hash's domain.
const TREE_DOMAIN: &[u8] = b"vos/kit/tree/v1";

/// The VOS paths a kit is made from.
pub fn sources() -> Vec<&'static str> {
    let mut sources = vec!["Cargo.toml", TOOL, FIXTURES];
    sources.extend(CRATES.iter().map(|(_, directory)| *directory));
    sources.extend(CONFORMANCE.iter().map(|(path, _)| *path));
    sources.extend(LICENSES.iter().map(|(path, _)| *path));
    sources
}

/// `name` matches `pattern`, whose `*` matches any run of characters.
fn matches(pattern: &str, name: &str) -> bool {
    match pattern.split_once('*') {
        None => pattern == name,
        Some((head, tail)) => {
            name.len() >= head.len()
                && name.starts_with(head)
                && (head.len()..=name.len()).any(|at| matches(tail, &name[at..]))
        }
    }
}

/// The kit's files, by path in it.
pub fn kit(tree: &Tree) -> Result<BTreeMap<String, Vec<u8>>, KitError> {
    let manifests = Manifests::new(tree)?;
    let mut files = BTreeMap::new();
    for (crate_name, directory) in CRATES {
        files.insert(
            format!("{crate_name}/Cargo.toml"),
            manifests.write(crate_name)?,
        );
        let bins = format!("{directory}/src/bin/");
        for path in tree.under(&format!("{directory}/src")) {
            if !path.starts_with(&bins) {
                let relative = &path[directory.len() + 1..];
                files.insert(format!("{crate_name}/{relative}"), tree.files[path].clone());
            }
        }
    }
    let fixtures: Vec<&str> = tree
        .under(FIXTURES)
        .into_iter()
        .filter(|path| {
            let name = &path[FIXTURES.len() + 1..];
            !name.contains('/') && FIXTURE_FILES.iter().any(|pattern| matches(pattern, name))
        })
        .collect();
    if fixtures.is_empty() {
        return fail(format!("no fixtures under {FIXTURES}"));
    }
    for path in fixtures {
        let name = &path[FIXTURES.len() + 1..];
        files.insert(format!("fixtures/{name}"), tree.files[path].clone());
    }
    for (path, name) in CONFORMANCE {
        files.insert(format!("conformance/{name}"), tree.read(path)?.to_vec());
    }
    vectors_fit(&files)?;
    for (path, name) in LICENSES {
        files.insert(name.to_string(), tree.read(path)?.to_vec());
    }
    let tool = tree.under(TOOL);
    if !tool.iter().any(|path| path.ends_with("/Cargo.lock")) {
        return fail(format!("{TOOL} holds no Cargo.lock"));
    }
    for path in tool {
        let relative = &path[TOOL.len() + 1..];
        if !(relative == "Cargo.toml" || relative == "Cargo.lock" || relative.starts_with("src/")) {
            continue;
        }
        files.insert(format!("{KIT_TOOL}/{relative}"), tree.files[path].clone());
    }
    // A checkout that converts line endings would change the kit's bytes.
    files.insert(".gitattributes".to_string(), b"* -text\n".to_vec());

    let toml = |value: &str| serde_json::to_string(value).expect("a string encodes");
    let mut lines = vec![
        "# The VOS verifier kit: the crates a venue links to judge VOS".to_string(),
        "# statements, the golden fixtures and the conformance vectors, vendored".to_string(),
        "# by `vos-kit vendor`. Every file here is generated: change it in VOS".to_string(),
        "# and vendor again. VOS's `vos-sync.sh <this directory> <tag>` checks".to_string(),
        "# it against the commit below.".to_string(),
        "#".to_string(),
        "# Licence: the GPL-3.0-or-later (`LICENSE-GPL-3.0`) covers the five".to_string(),
        "# crates, the golden fixtures, the conformance vectors and `vos-kit/`;".to_string(),
        "# `vos-pvm-poseidon2`'s `src/packed/` keeps Plonky3's MIT notice, beside".to_string(),
        "# `LICENSE-APACHE-2.0`.".to_string(),
        format!("repository = {}", toml(&tree.repository)),
        format!("commit = {}", toml(&tree.commit)),
    ];
    if let Some(tag) = &tree.tag {
        lines.push(format!("tag = {}", toml(tag)));
    }
    if tree.dirty {
        lines.push("dirty = true".to_string());
    }
    lines.push(format!("stwo = {}", toml(&manifests.stwo()?)));
    lines.push(format!("tree = {}", toml(&tree_hash(&files))));
    files.insert(
        VENDOR.to_string(),
        format!("{}\n", lines.join("\n")).into_bytes(),
    );
    Ok(files)
}

/// The conformance vectors describe the fixtures the kit carries:
/// `mutations.json`'s proof is the kit's by length and BLAKE2b-256, each
/// patch lies within the bytes it patches, and every `{fixture, from, to}`
/// of `spaces.json` names a fixture of the kit and lies within it. A
/// fixture written anew without the vectors fails here: the reference mock
/// writes them (`tools/kreivo/conformance`, `just conformance` on the node
/// side).
fn vectors_fit(files: &BTreeMap<String, Vec<u8>>) -> Result<(), KitError> {
    const STALE: &str = "the conformance vectors (tools/kreivo/conformance, written by the reference mock) do not describe the kit's fixtures";
    let json = |name: &str| -> Result<Value, KitError> {
        serde_json::from_slice(&files[name]).map_err(|error| KitError(format!("{name}: {error}")))
    };
    let fixture = |name: &Value| -> Result<&Vec<u8>, KitError> {
        match name
            .as_str()
            .and_then(|name| files.get(&format!("fixtures/{name}")))
        {
            Some(content) => Ok(content),
            None => fail(format!(
                "{STALE}: they name a fixture {name} the kit does not carry"
            )),
        }
    };
    let number = |value: &Value| value.as_i64().unwrap_or(i64::MIN);
    let within = |patches: &Value, length: usize, what: &str| -> Result<(), KitError> {
        for patch in patches.as_array().into_iter().flatten() {
            let (offset, removed) = (number(&patch["offset"]), number(&patch["removed"]));
            if !(0 <= offset
                && offset <= offset.saturating_add(removed)
                && offset.saturating_add(removed) <= length as i64)
            {
                return fail(format!(
                    "{STALE}: {} patches past {what}'s {length} bytes",
                    patch["name"]
                ));
            }
        }
        Ok(())
    };

    let mutations = json("conformance/mutations.json")?;
    let proof = fixture(&mutations["proof"])?;
    let digest = hex(&Blake2b::<U32>::digest(proof));
    let (length, hashed) = (&mutations["proof_length"], &mutations["proof_blake2b_256"]);
    if length.as_u64() != Some(proof.len() as u64) || hashed.as_str() != Some(digest.as_str()) {
        return fail(format!(
            "{STALE}: mutations.json names a {} of {length} bytes ({hashed}), the kit's is {} bytes ({digest})",
            mutations["proof"].as_str().unwrap_or_default(),
            proof.len()
        ));
    }
    let proof_name = mutations["proof"].as_str().unwrap_or_default();
    for list in ["proof_mutants", "masked_field_mutants"] {
        within(&mutations[list], proof.len(), proof_name)?;
    }
    let Some(statement) = mutations["statement"]
        .as_str()
        .map(unhex)
        .unwrap_or(Some(Vec::new()))
    else {
        return fail(format!("{STALE}: mutations.json's statement is not hex"));
    };
    within(
        &mutations["statement_mutants"],
        statement.len(),
        "the statement",
    )?;

    fn ranges<'a>(value: &'a Value, found: &mut Vec<&'a Value>) {
        match value {
            Value::Object(entries) if entries.contains_key("fixture") => found.push(value),
            Value::Object(entries) => entries.values().for_each(|item| ranges(item, found)),
            Value::Array(items) => items.iter().for_each(|item| ranges(item, found)),
            _ => {}
        }
    }
    let spaces = json("conformance/spaces.json")?;
    let mut cuts = Vec::new();
    ranges(&spaces, &mut cuts);
    for cut in cuts {
        let length = fixture(&cut["fixture"])?.len() as i64;
        let (from, to) = (number(&cut["from"]), number(&cut["to"]));
        if !(0 <= from && from <= to && to <= length) {
            return fail(format!(
                "{STALE}: spaces.json cuts {} at {from}..{to}, past its {length} bytes",
                cut["fixture"].as_str().unwrap_or_default()
            ));
        }
    }
    Ok(())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// `text`'s bytes as hex digits, or none if it is not hex.
fn unhex(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) || !text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).ok())
        .collect()
}

/// BLAKE2b-256 over every file but `VENDOR`, by path: each its path's
/// length (4, LE), its path, its length (8, LE) and its bytes.
pub fn tree_hash(files: &BTreeMap<String, Vec<u8>>) -> String {
    let mut hasher = Blake2b::<U32>::new();
    hasher.update(TREE_DOMAIN);
    for (path, content) in files.iter().filter(|(path, _)| *path != VENDOR) {
        hasher.update((path.len() as u32).to_le_bytes());
        hasher.update(path.as_bytes());
        hasher.update((content.len() as u64).to_le_bytes());
        hasher.update(content);
    }
    format!("blake2b-256:{}", hex(&hasher.finalize()))
}

/// Every file under `directory`, by its path there.
pub fn read_kit(directory: &Path) -> Result<BTreeMap<String, Vec<u8>>, KitError> {
    if !directory.is_dir() {
        return fail(format!("{} is not a directory", directory.display()));
    }
    let mut files = BTreeMap::new();
    let mut todo = vec![directory.to_path_buf()];
    while let Some(dir) = todo.pop() {
        let entries = std::fs::read_dir(&dir)
            .map_err(|error| KitError(format!("{}: {error}", dir.display())))?;
        for entry in entries {
            let path = entry.map_err(|error| KitError(error.to_string()))?.path();
            let relative = path
                .strip_prefix(directory)
                .expect("under the kit")
                .to_string_lossy()
                .replace('\\', "/");
            let kind = std::fs::symlink_metadata(&path)
                .map_err(|error| KitError(format!("{relative}: {error}")))?
                .file_type();
            if kind.is_symlink() {
                return fail(format!("{relative} is a link: a kit holds files alone"));
            } else if kind.is_dir() {
                todo.push(path);
            } else if kind.is_file() {
                let content = std::fs::read(&path)
                    .map_err(|error| KitError(format!("{relative}: {error}")))?;
                files.insert(relative, content);
            } else {
                return fail(format!("{relative} is not a file"));
            }
        }
    }
    Ok(files)
}

/// `files` written into `directory`, a kit there replaced.
pub fn write_kit(directory: &Path, files: &BTreeMap<String, Vec<u8>>) -> Result<(), KitError> {
    let io = |error: std::io::Error| KitError(format!("{}: {error}", directory.display()));
    if directory.exists() && std::fs::read_dir(directory).map_err(io)?.next().is_some() {
        if !directory.join(VENDOR).is_file() {
            return fail(format!(
                "{} holds files and no kit: refusing to replace it",
                directory.display()
            ));
        }
        std::fs::remove_dir_all(directory).map_err(io)?;
    }
    for (path, content) in files {
        let target = directory.join(path);
        std::fs::create_dir_all(target.parent().expect("a file's directory")).map_err(io)?;
        std::fs::write(&target, content).map_err(io)?;
    }
    Ok(())
}

/// `vos-kit vendor`: the kit written into `dir`, from the working tree of
/// `repo` (default: the current directory's repository) or from `rev`.
pub fn vendor(dir: &Path, repo: Option<PathBuf>, rev: Option<&str>) -> Result<(), KitError> {
    let repo = match repo {
        Some(repo) => repo,
        None => PathBuf::from(
            String::from_utf8_lossy(&git::git(
                Path::new("."),
                &["rev-parse", "--show-toplevel"],
            )?)
            .trim(),
        ),
    };
    let tree = match rev {
        Some(rev) => git::at(&repo, rev, &sources())?,
        None => {
            if !repo.join(TOOL).join("Cargo.toml").is_file() {
                return fail(format!("{} is not a VOS checkout", repo.display()));
            }
            git::worktree(&repo, &sources())?
        }
    };
    let files = kit(&tree)?;
    write_kit(dir, &files)?;
    let note = if tree.dirty {
        " (uncommitted sources: no sync accepts it)"
    } else {
        ""
    };
    println!(
        "vendored VOS {} into {}: {}{note}",
        tree.tag.as_deref().unwrap_or(&tree.commit),
        dir.display(),
        tree_hash(&files)
    );
    Ok(())
}

/// `VENDOR`'s fields, parsed.
pub fn vendor_file(files: &BTreeMap<String, Vec<u8>>) -> Result<toml::Table, KitError> {
    match files.get(VENDOR) {
        Some(content) => manifest::parse(content, VENDOR),
        None => fail("the kit has no VENDOR file"),
    }
}
