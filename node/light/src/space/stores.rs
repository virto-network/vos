//! The light node's stores under the personal space's directory: one a
//! generation, the device's the newest, each made whole before it is
//! named; and its local chips, installed and brought up to date at each
//! open, their held operations run again.

use std::path::{Path, PathBuf};

use vos_agent_abi::Decode;
use vos_agent_abi::ids::InstanceId;
use vos_agent_abi::result::Outcome;

use super::state::{self, State};
use super::{Artifacts, Error, store_failed};
use crate::group::DeviceGroup;
use crate::store::Change;
use crate::{Config, Light};

/// The light node's store, under the personal space's directory: the
/// directory of the first store, and the prefix of each later one's, which
/// a leave makes anew (`light_dir`); the device's is the newest.
pub const LIGHT: &str = "light";

/// The directory of the light node's store of `generation` under
/// `directory`.
pub(super) fn light_dir(directory: &Path, generation: u32) -> PathBuf {
    match generation {
        0 => directory.join(LIGHT),
        n => directory.join(format!("{LIGHT}.{n}")),
    }
}

/// The device's store under `directory`, and its generation: the
/// newest, each one there made whole before it is named ([`fresh`]); none
/// at all, a fresh install, made now. One this build does not read, or
/// one its first batch did not make the device's, is refused, and left as
/// it is.
pub(super) fn open(directory: &Path, artifacts: &Artifacts) -> Result<(u32, Light), Error> {
    let generations = generations(directory)?;
    let Some(generation) = generations.iter().copied().max() else {
        return Ok((
            0,
            fresh(directory, artifacts, 0, &State::default(), Vec::new())?,
        ));
    };
    let light = Light::open(
        &light_dir(directory, generation),
        &artifacts.agent,
        Config::default(),
    )
    .map_err(|error| Error::NeedsRepair(format!("its store: {error}")))?;
    if !state::ready(light.store())? {
        return Err(Error::NeedsRepair(
            "its store was not made the device's".into(),
        ));
    }
    Ok((generation, light))
}

/// Where a store of `generation` is made before it is named.
pub(super) fn partial(directory: &Path, generation: u32) -> PathBuf {
    let mut dir = light_dir(directory, generation).into_os_string();
    dir.push(".partial");
    PathBuf::from(dir)
}

/// A store made anew as generation `generation`, its local chips
/// installed, made the device's by its first batch, which writes `state` and
/// the rows `owed` beside it: all of it under a partial directory, renamed to
/// the generation's once written, so a store cut short is never one the next
/// open takes. A generation already there is refused: nothing named is written
/// over.
pub(super) fn fresh(
    directory: &Path,
    artifacts: &Artifacts,
    generation: u32,
    state: &State,
    owed: Vec<Change>,
) -> Result<Light, Error> {
    let dir = light_dir(directory, generation);
    if dir.exists() {
        return Err(Error::NeedsRepair(format!(
            "its store of generation {generation} is there already"
        )));
    }
    let making = partial(directory, generation);
    if making.exists() {
        std::fs::remove_dir_all(&making).map_err(store_failed)?;
    }
    create_private(&making).map_err(store_failed)?;
    {
        let light =
            Light::open(&making, &artifacts.agent, Config::default()).map_err(store_failed)?;
        install(&light, &artifacts.books)?;
        light
            .store()
            .write_group_rows([state.first_rows(), owed].concat())
            .map_err(store_failed)?;
    }
    std::fs::rename(&making, &dir).map_err(store_failed)?;
    std::fs::File::open(directory)
        .and_then(|directory| directory.sync_all())
        .map_err(store_failed)?;
    Light::open(&dir, &artifacts.agent, Config::default()).map_err(store_failed)
}

/// The generations of the stores under `directory` (a partial one is
/// none).
fn generations(directory: &Path) -> Result<Vec<u32>, Error> {
    let entries = match std::fs::read_dir(directory) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(store_failed(error)),
    };
    let mut generations = Vec::new();
    for entry in entries {
        let entry = entry.map_err(store_failed)?;
        if !entry.path().is_dir() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        let generation = match name.strip_prefix(LIGHT) {
            Some("") => Some(0),
            Some(rest) => rest.strip_prefix('.').and_then(|rest| rest.parse().ok()),
            None => None,
        };
        generations.extend(generation);
    }
    Ok(generations)
}

/// The stores of generations other than `generation` under `directory`,
/// deleted: a leave's old store, or the new one a leave cut short before
/// it was the device's.
pub(super) fn drop_others(directory: &Path, generation: u32) {
    let current = light_dir(directory, generation);
    let Ok(entries) = std::fs::read_dir(directory) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name();
        let name = name.to_string_lossy();
        let ours = name == LIGHT
            || name
                .strip_prefix(LIGHT)
                .is_some_and(|rest| rest.starts_with('.'));
        if ours && path != current && path.is_dir() {
            let _ = std::fs::remove_dir_all(&path);
        }
    }
}

/// Each local chip in `books` installed, or upgraded in place: one not
/// installed, or installed at a release before the package's, as the store
/// records it. Whether one was.
pub(super) fn install(light: &Light, books: &[(InstanceId, Vec<u8>)]) -> Result<bool, Error> {
    let mut changed = false;
    for (instance, package) in books {
        let package = crate::release::Package::decode_exact(package)
            .ok_or_else(|| store_failed("a local chip's package does not decode"))?;
        let at = light.release(*instance).map_err(store_failed)?;
        if at.is_some_and(|at| at >= package.release) {
            continue;
        }
        match light.install(*instance, &package, Vec::new()) {
            Ok(Outcome::Done(_)) => changed = true,
            Ok(other) => {
                return Err(store_failed(format!(
                    "a local chip's install answered {other:?}"
                )));
            }
            Err(error) => return Err(store_failed(error)),
        }
    }
    Ok(changed)
}

/// The operations `light` holds for the chips in `books` run again, and
/// the devices whose operations are quarantined named to `group`'s user:
/// those an install or a replay found invalid, and those a process was
/// killed before naming. What a replay cannot run, or a store that fails
/// it, leaves held for the next open.
pub(super) fn replay(
    light: &Light,
    books: &[(InstanceId, Vec<u8>)],
    mut group: Option<&mut DeviceGroup>,
) -> Result<(), Error> {
    for (instance, _) in books {
        let _ = light.replay(*instance);
        if let Some(group) = &mut group {
            let quarantined = light.quarantined(*instance).unwrap_or_default();
            let alarms = group.garbage(&quarantined).map_err(store_failed)?;
            group.keep(&alarms).map_err(store_failed)?;
        }
    }
    Ok(())
}

/// `directory` and its parents made, the owner's alone.
pub(super) fn create_private(directory: &Path) -> Result<(), String> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder
        .create(directory)
        .map_err(|error| format!("{}: {error}", directory.display()))
}
