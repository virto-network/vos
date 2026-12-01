// SPDX-License-Identifier: GPL-3.0-or-later
//! The vendored crates' manifests, made concrete from VOS's workspace: no
//! workspace inheritance, each other by path, the tests, dev-dependencies
//! and bins left in VOS.

use toml::{Table, Value};

use crate::git::Tree;
use crate::kit::{CRATES, DROPPED_FEATURES};
use crate::{KitError, fail};

/// The package keys a vendored manifest keeps.
const PACKAGE_KEYS: [&str; 6] = [
    "name",
    "version",
    "edition",
    "rust-version",
    "license",
    "description",
];

/// Package tables VOS keeps for itself: `metadata.vos` names the test
/// features a production build refuses, a check of VOS's tree, not of the
/// kit's.
const PACKAGE_DROPPED: [&str; 1] = ["metadata"];

/// The keys of a dependency a vendored manifest keeps, in its order.
const DEPENDENCY_KEYS: [&str; 9] = [
    "package",
    "version",
    "path",
    "git",
    "rev",
    "tag",
    "default-features",
    "features",
    "optional",
];

/// The sections left in VOS.
const DROPPED: [&str; 5] = ["dev-dependencies", "bin", "test", "bench", "example"];

/// The sections a vendored manifest keeps.
const KEPT: [&str; 5] = [
    "package",
    "lib",
    "features",
    "dependencies",
    "build-dependencies",
];

/// `bytes`, the manifest at `path`, parsed.
pub fn parse(bytes: &[u8], path: &str) -> Result<Table, KitError> {
    let text = std::str::from_utf8(bytes).map_err(|_| KitError(format!("{path}: not UTF-8")))?;
    text.parse::<Table>()
        .map_err(|error| KitError(format!("{path}: {error}")))
}

/// A TOML key, bare when it can be.
fn key(key: &str) -> String {
    if !key.is_empty()
        && key
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
    {
        key.to_string()
    } else {
        string(key)
    }
}

/// A TOML basic string.
fn string(value: &str) -> String {
    serde_json::to_string(value).expect("a string encodes")
}

/// `value` as a TOML value on one line.
fn value(value: &Value) -> Result<String, KitError> {
    Ok(match value {
        Value::Boolean(flag) => flag.to_string(),
        Value::Integer(number) => number.to_string(),
        Value::String(text) => string(text),
        Value::Array(items) => format!(
            "[{}]",
            items
                .iter()
                .map(self::value)
                .collect::<Result<Vec<_>, _>>()?
                .join(", ")
        ),
        Value::Table(entries) => format!(
            "{{ {} }}",
            entries
                .iter()
                .map(|(name, item)| Ok(format!("{} = {}", key(name), self::value(item)?)))
                .collect::<Result<Vec<_>, KitError>>()?
                .join(", ")
        ),
        other => return fail(format!("no TOML for {other}")),
    })
}

/// A table `[name]` and its entries, then a blank line.
fn table(name: &str, entries: &Table) -> Result<Vec<String>, KitError> {
    let mut lines = vec![format!("[{name}]")];
    for (name, item) in entries {
        lines.push(format!("{} = {}", key(name), value(item)?));
    }
    lines.push(String::new());
    Ok(lines)
}

/// A dependency's specification as a table.
fn spec_table(spec: &Value) -> Table {
    match spec {
        Value::String(version) => {
            Table::from_iter([("version".to_string(), Value::String(version.clone()))])
        }
        Value::Table(entries) => entries.clone(),
        other => Table::from_iter([("version".to_string(), other.clone())]),
    }
}

/// `path`'s `..` and `.` resolved, never leaving the repository.
fn normalize(path: &str) -> Result<String, KitError> {
    let mut parts: Vec<&str> = Vec::new();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                if parts.pop().is_none() {
                    return fail(format!("{path} leaves the repository"));
                }
            }
            part => parts.push(part),
        }
    }
    Ok(parts.join("/"))
}

/// The directory of vendored `crate_name` in VOS.
fn directory(crate_name: &str) -> &'static str {
    CRATES
        .iter()
        .find(|(name, _)| *name == crate_name)
        .map(|(_, directory)| *directory)
        .expect("a vendored crate")
}

pub struct Manifests<'a> {
    tree: &'a Tree,
    package: Table,
    dependencies: Table,
    lints: Option<Value>,
}

impl<'a> Manifests<'a> {
    pub fn new(tree: &'a Tree) -> Result<Self, KitError> {
        let root = parse(tree.read("Cargo.toml")?, "Cargo.toml")?;
        let workspace = root
            .get("workspace")
            .and_then(Value::as_table)
            .cloned()
            .unwrap_or_default();
        let section = |name: &str| {
            workspace
                .get(name)
                .and_then(Value::as_table)
                .cloned()
                .unwrap_or_default()
        };
        Ok(Self {
            tree,
            package: section("package"),
            dependencies: section("dependencies"),
            lints: workspace.get("lints").cloned(),
        })
    }

    /// The Stwo revision VOS pins.
    pub fn stwo(&self) -> Result<String, KitError> {
        match self
            .dependencies
            .get("stwo")
            .and_then(Value::as_table)
            .and_then(|stwo| stwo.get("rev"))
            .and_then(Value::as_str)
        {
            Some(rev) => Ok(rev.to_string()),
            None => fail("the workspace pins no Stwo revision"),
        }
    }

    fn dependency(
        &self,
        crate_name: &str,
        name: &str,
        spec: &Value,
        mut workspace_relative: bool,
    ) -> Result<Table, KitError> {
        let mut spec = spec_table(spec);
        if spec.remove("workspace").and_then(|flag| flag.as_bool()) == Some(true) {
            let Some(base) = self.dependencies.get(name) else {
                return fail(format!(
                    "{crate_name}: {name} is not a workspace dependency"
                ));
            };
            let mut base = spec_table(base);
            let mut features = match base.get("features") {
                Some(Value::Array(items)) => items.clone(),
                _ => Vec::new(),
            };
            if let Some(Value::Array(items)) = spec.remove("features") {
                features.extend(items);
            }
            for (key, value) in spec {
                base.insert(key, value);
            }
            if !features.is_empty() {
                base.insert("features".to_string(), Value::Array(features));
            }
            spec = base;
            workspace_relative = true;
        }
        let unknown: Vec<&str> = spec
            .keys()
            .map(String::as_str)
            .filter(|key| !DEPENDENCY_KEYS.contains(key))
            .collect();
        if !unknown.is_empty() {
            return fail(format!(
                "{crate_name}: {name} has keys the kit does not vendor: {unknown:?}"
            ));
        }
        if spec.contains_key("git") && !spec.contains_key("rev") && !spec.contains_key("tag") {
            return fail(format!(
                "{crate_name}: {name} is a git dependency at no revision"
            ));
        }
        if let Some(path) = spec.get("path").and_then(Value::as_str) {
            let base = if workspace_relative {
                String::new()
            } else {
                format!("{}/", directory(crate_name))
            };
            let target = normalize(&format!("{base}{path}"))?;
            let Some((package, _)) = CRATES.iter().find(|(_, directory)| *directory == target)
            else {
                return fail(format!(
                    "{crate_name}: {name} ({target}) is not a vendored crate"
                ));
            };
            spec.insert("path".to_string(), Value::String(format!("../{package}")));
        }
        Ok(DEPENDENCY_KEYS
            .iter()
            .filter_map(|key| spec.get(*key).map(|value| (key.to_string(), value.clone())))
            .collect())
    }

    /// Vendored `crate_name`'s manifest.
    pub fn write(&self, crate_name: &str) -> Result<Vec<u8>, KitError> {
        let directory = directory(crate_name);
        let path = format!("{directory}/Cargo.toml");
        let manifest = parse(self.tree.read(&path)?, &path)?;
        let mut unknown: Vec<&str> = manifest
            .keys()
            .map(String::as_str)
            .filter(|key| !DROPPED.contains(key) && !KEPT.contains(key) && *key != "lints")
            .collect();
        unknown.sort();
        if !unknown.is_empty() {
            return fail(format!(
                "{crate_name}: sections the kit does not vendor: {unknown:?}"
            ));
        }
        let package = self.package_of(crate_name, directory, &manifest)?;
        let mut lib = manifest
            .get("lib")
            .and_then(Value::as_table)
            .cloned()
            .unwrap_or_default();
        for key in ["test", "doctest", "bench"] {
            lib.insert(key.to_string(), Value::Boolean(false));
        }
        let mut sections: Vec<(&str, Table)> = Vec::new();
        for kind in ["dependencies", "build-dependencies"] {
            let Some(entries) = manifest.get(kind).and_then(Value::as_table) else {
                continue;
            };
            if entries.is_empty() {
                continue;
            }
            let mut vendored = Table::new();
            for (name, spec) in entries {
                vendored.insert(
                    name.clone(),
                    Value::Table(self.dependency(crate_name, name, spec, false)?),
                );
            }
            sections.push((kind, vendored));
        }
        let (features, expected) =
            self.features_of(crate_name, directory, &manifest, &mut sections)?;

        let mut lines: Vec<String> = [
            format!("# Vendored from VOS's `{directory}/Cargo.toml` by `vos-kit`: the"),
            "# workspace's fields and dependencies made concrete; the tests,".to_string(),
            "# dev-dependencies and bins left in VOS. Change it there and vendor".to_string(),
            "# again.".to_string(),
            String::new(),
        ]
        .into();
        lines.extend(table("package", &package)?);
        lines.extend(table("lib", &lib)?);
        if !features.is_empty() {
            lines.extend(table("features", &features)?);
        }
        for (kind, entries) in &sections {
            lines.extend(table(kind, entries)?);
        }
        for (tool, entries) in self.lints_of(crate_name, &manifest, &expected)? {
            lines.extend(table(&format!("lints.{tool}"), &entries)?);
        }
        let text = lines.join("\n");
        Ok(format!("{}\n", text.trim_end_matches('\n')).into_bytes())
    }

    /// The crate's package table, the workspace's values made concrete,
    /// never published, built or searched for targets.
    fn package_of(
        &self,
        crate_name: &str,
        directory: &str,
        manifest: &Table,
    ) -> Result<Table, KitError> {
        let mut package = Table::new();
        let entries = manifest
            .get("package")
            .and_then(Value::as_table)
            .cloned()
            .unwrap_or_default();
        for (key, value) in entries {
            if PACKAGE_DROPPED.contains(&key.as_str()) {
                continue;
            }
            if !PACKAGE_KEYS.contains(&key.as_str()) {
                return fail(format!("{crate_name}: package.{key} is not vendored"));
            }
            let inherited = value
                .as_table()
                .and_then(|table| table.get("workspace"))
                .and_then(Value::as_bool)
                == Some(true);
            let value = if inherited {
                match self.package.get(&key) {
                    Some(value) => value.clone(),
                    None => {
                        return fail(format!(
                            "{crate_name}: package.{key} inherits no workspace value"
                        ));
                    }
                }
            } else {
                value
            };
            package.insert(key, value);
        }
        let name = package
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or_default();
        if name != crate_name {
            return fail(format!("{directory} is {name}, not {crate_name}"));
        }
        for key in [
            "publish",
            "build",
            "autobins",
            "autoexamples",
            "autotests",
            "autobenches",
        ] {
            package.insert(key.to_string(), Value::Boolean(false));
        }
        Ok(package)
    }

    /// The crate's features without those the kit leaves in VOS, and of
    /// those, the ones its sources read; its optional dependencies no
    /// feature names dropped from `sections`.
    fn features_of(
        &self,
        crate_name: &str,
        directory: &str,
        manifest: &Table,
        sections: &mut [(&str, Table)],
    ) -> Result<(Table, Vec<String>), KitError> {
        let mut features = manifest
            .get("features")
            .and_then(Value::as_table)
            .cloned()
            .unwrap_or_default();
        let dropped = |target: &str| -> &'static [&'static str] {
            DROPPED_FEATURES
                .iter()
                .find(|(name, _)| *name == target)
                .map(|(_, features)| *features)
                .unwrap_or(&[])
        };
        // A dropped feature's code compiles out: it stays an expected cfg
        // value, so a source that reads it builds without a warning.
        let mut expected = Vec::new();
        for feature in dropped(crate_name) {
            if features.remove(*feature).is_none() {
                return fail(format!(
                    "{crate_name}: no feature {feature} to leave in VOS"
                ));
            }
            let needle = format!("feature = \"{feature}\"");
            let bins = format!("{directory}/src/bin/");
            let read = self
                .tree
                .under(&format!("{directory}/src"))
                .into_iter()
                .any(|path| {
                    !path.starts_with(&bins)
                        && self.tree.files[path]
                            .windows(needle.len())
                            .any(|window| window == needle.as_bytes())
                });
            if read {
                expected.push(feature.to_string());
            }
        }
        let items = |enables: &Value| -> Vec<String> {
            enables
                .as_array()
                .map(|items| {
                    items
                        .iter()
                        .filter_map(Value::as_str)
                        .map(str::to_string)
                        .collect()
                })
                .unwrap_or_default()
        };
        for (feature, enables) in &features {
            for item in items(enables) {
                let (target, enabled) = item.split_once('/').unwrap_or((&item, ""));
                if dropped(target.trim_end_matches('?')).contains(&enabled) {
                    return fail(format!(
                        "{crate_name}: feature {feature} enables {item}, which the kit leaves in VOS"
                    ));
                }
            }
        }
        let named = |item: &str| -> String {
            let item = item.strip_prefix("dep:").unwrap_or(item);
            item.split('/')
                .next()
                .unwrap_or(item)
                .trim_end_matches('?')
                .to_string()
        };
        let referenced: Vec<String> = features
            .values()
            .flat_map(&items)
            .map(|item| named(&item))
            .collect();
        for (_, entries) in sections.iter_mut() {
            entries.retain(|name, spec| {
                let optional = spec.get("optional").and_then(Value::as_bool) == Some(true);
                !optional || referenced.iter().any(|item| item == name)
            });
        }
        let names: Vec<&String> = sections
            .iter()
            .flat_map(|(_, entries)| entries.keys())
            .collect();
        for (feature, enables) in &features {
            for item in items(enables) {
                let dependency = named(&item);
                if !names.contains(&&dependency) && !features.contains_key(&dependency) {
                    return fail(format!(
                        "{crate_name}: feature {feature} names {item}, not vendored"
                    ));
                }
            }
        }
        Ok((features, expected))
    }

    /// The crate's lints, the workspace's made concrete, with the dropped
    /// features it reads as expected cfg values.
    fn lints_of(
        &self,
        crate_name: &str,
        manifest: &Table,
        expected: &[String],
    ) -> Result<Vec<(String, Table)>, KitError> {
        let mut lints = manifest.get("lints").cloned();
        let inherits = lints
            .as_ref()
            .and_then(Value::as_table)
            .and_then(|table| table.get("workspace"))
            .and_then(Value::as_bool)
            == Some(true);
        if inherits {
            if self.lints.is_none() {
                return fail(format!("{crate_name}: lints inherit no workspace lints"));
            }
            lints = self.lints.clone();
        }
        let mut tools: Vec<(String, Table)> = lints
            .as_ref()
            .and_then(Value::as_table)
            .map(|table| {
                table
                    .iter()
                    .map(|(tool, entries)| {
                        (
                            tool.clone(),
                            entries.as_table().cloned().unwrap_or_default(),
                        )
                    })
                    .collect()
            })
            .unwrap_or_default();
        if !expected.is_empty() {
            let at = match tools.iter().position(|(tool, _)| tool == "rust") {
                Some(at) => at,
                None => {
                    tools.push(("rust".to_string(), Table::new()));
                    tools.len() - 1
                }
            };
            let rust = &mut tools[at].1;
            if rust.contains_key("unexpected_cfgs") {
                return fail(format!(
                    "{crate_name}: its own unexpected_cfgs lint and dropped features"
                ));
            }
            let values = expected
                .iter()
                .map(|feature| format!("\"{feature}\""))
                .collect::<Vec<_>>()
                .join(", ");
            rust.insert(
                "unexpected_cfgs".to_string(),
                Value::Table(Table::from_iter([
                    ("level".to_string(), Value::String("warn".to_string())),
                    (
                        "check-cfg".to_string(),
                        Value::Array(vec![Value::String(format!(
                            "cfg(feature, values({values}))"
                        ))]),
                    ),
                ])),
            );
        }
        Ok(tools)
    }
}
