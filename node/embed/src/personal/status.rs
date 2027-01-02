//! How the person's space is at one moment.

use std::time::{Duration, SystemTime};

use vos_light::job;
use vos_light::space::{self as light, Running};
use vos_personal::wire::{Signer, Standing as Standings};

use super::Home;

/// How the space is ([`Personal::status`](super::Personal::status)): what this
/// device last read, which may be past by the time it is shown.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Status {
    /// The number of this status, for
    /// [`changed`](super::Personal::changed): another one each time anything
    /// here changes. It is of this opening alone.
    pub version: u64,
    /// Where the space is.
    pub phase: Phase,
    /// What Tor is doing.
    pub network: Network,
    /// Where the claim under way is.
    pub under_way: Option<Stage>,
    /// The home the space, or its claim, is at: where to claim again. Its code
    /// may differ from the one claimed with, as the home's addresses change.
    pub home: Option<Home>,
    /// The devices of the space, this one among them.
    pub devices: Vec<Member>,
    /// The changes to the set of devices that wait out their delay.
    pub changes: Vec<Change>,
    /// When the home was last read through, by this device's clock: none
    /// before the first time since the space opened.
    pub synced: Option<SystemTime>,
    /// When this reads otherwise by the clock alone: nothing tells then, so a
    /// screen reads the status again at that time.
    pub turns: Option<SystemTime>,
}

/// Where the space is.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Phase {
    /// The device holds no space: what it has is its own.
    Local,
    /// The device holds a claim whose words are written, and which has not
    /// ended. With no [`Status::under_way`], nothing ends it by itself: claim
    /// again at [`Status::home`].
    Claiming,
    /// The device is in a space.
    Held,
    /// The device was taken out of its space, as by a restore from the words
    /// elsewhere: forget it, and claim another.
    Removed,
    /// The device cannot follow its space any more: forget it, and claim
    /// another.
    Stuck,
    /// What the device holds of the space does not read, and is left as it is.
    Repair(String),
}

/// What Tor is doing. It rests between two readings of the home.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Network {
    /// It does not run.
    Off,
    /// It starts, which takes up to a minute the first time.
    Starting,
    /// It started: not that the home answers.
    Started,
    /// It did not start. What needs it next tries again.
    Failed(NetworkError),
}

/// Why Tor did not start.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum NetworkError {
    /// The device's clock is wrong: the person sets it.
    Clock,
    /// The device is offline, or the network it is on blocks Tor.
    Blocked,
    /// Anything else.
    Other,
}

/// Where a claim is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Stage {
    /// It reaches the home.
    Reaching,
    /// It waits for the person to write the words down.
    Words,
    /// It makes this device's proof and sends it.
    Proving,
    /// It waits for the home to write the space down.
    Writing,
    /// It reads the space for the first time.
    Joining,
}

/// A device's number in its space.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeviceId(pub u32);

/// A device of the space.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Member {
    /// Its number in the space.
    pub id: DeviceId,
    /// What it calls itself, which nothing vouches for: none where this device
    /// cannot read it.
    pub label: Option<String>,
    /// It is this device.
    pub this: bool,
    /// How its changes to the set of devices take effect.
    pub admin: Admin,
    /// How it stands in the set.
    pub standing: Standing,
}

/// How a device's changes to the set take effect, while there are others.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Admin {
    /// At once, where the set allows it.
    Immediate,
    /// After a delay, in which another device can stop them.
    Delayed,
}

/// How a device stands in the set.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Standing {
    /// It is being added, and the others have not confirmed it.
    Adding,
    /// It is new, and changes nothing in the set until then, where known.
    New {
        /// When that ends.
        until: Option<SystemTime>,
    },
    /// It is in the set.
    Active,
    /// It is in the set until then, unless the removal is stopped.
    Removing {
        /// When it is out.
        at: SystemTime,
    },
    /// It is out of the set.
    Gone,
}

/// A change to the set of devices that waits out its delay.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Change {
    /// What it does.
    pub kind: ChangeKind,
    /// The device it is about, where it names one.
    pub device: Option<DeviceId>,
    /// The device that asked for it: none where the recovery words did.
    pub by: Option<DeviceId>,
    /// When it takes effect.
    pub at: SystemTime,
}

/// What a change to the set of devices does.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ChangeKind {
    /// It adds a device.
    Add,
    /// It removes the device.
    Remove,
    /// It gives the device another admin key.
    AdminKey,
    /// It replaces the recovery words.
    Words,
    /// It starts the set again with the devices it names.
    Regroup,
    /// It gives the space to another device, which has the recovery words.
    Restore,
}

fn time(ms: u64) -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_millis(ms)
}

impl Status {
    /// Before the space is open.
    pub(super) fn none() -> Self {
        Self {
            version: 0,
            phase: Phase::Local,
            network: Network::Off,
            under_way: None,
            home: None,
            devices: Vec::new(),
            changes: Vec::new(),
            synced: None,
            turns: None,
        }
    }

    /// The status of `running`.
    pub(super) fn of(running: &Running) -> Self {
        let status = match running.status() {
            Ok(status) => status,
            Err(error) => {
                // No number is 0, so this is ready.
                let version = running.changed(0);
                let version = smol::block_on(smol::future::poll_once(version));
                return Self {
                    version: version.flatten().unwrap_or(0),
                    phase: Phase::Repair(error.to_string()),
                    ..Self::none()
                };
            }
        };
        Self {
            version: status.version,
            phase: phase(status.phase),
            network: network(status.network),
            under_way: status.under_way.map(stage),
            devices: status
                .devices
                .iter()
                .map(|device| member(device, &status))
                .collect(),
            changes: status.operations.iter().filter_map(change).collect(),
            synced: status.synced.map(time),
            turns: status.turns.map(time),
            home: status.home.and_then(Home::of),
        }
    }

    /// This as it stays once the space closed.
    pub(super) fn closed(self) -> Self {
        Self {
            network: Network::Off,
            under_way: None,
            ..self
        }
    }
}

fn phase(phase: light::Phase) -> Phase {
    let unknown = |what| Phase::Repair(format!("the device holds {what}, which nothing here ends"));
    match phase {
        light::Phase::None => Phase::Local,
        light::Phase::Claiming => Phase::Claiming,
        light::Phase::Held => Phase::Held,
        light::Phase::Removed => Phase::Removed,
        light::Phase::Stuck => Phase::Stuck,
        light::Phase::Joining => unknown("a pairing"),
        light::Phase::Restoring { .. } => unknown("a restore"),
    }
}

fn network(network: light::Network) -> Network {
    match network {
        light::Network::Off => Network::Off,
        light::Network::Starting => Network::Starting,
        light::Network::Started => Network::Started,
        light::Network::Failed(why) => Network::Failed(match why {
            light::NetworkError::Clock => NetworkError::Clock,
            light::NetworkError::Blocked => NetworkError::Blocked,
            light::NetworkError::Other => NetworkError::Other,
        }),
    }
}

fn stage(stage: light::Stage) -> Stage {
    match stage {
        light::Stage::Reaching => Stage::Reaching,
        light::Stage::Words => Stage::Words,
        light::Stage::Proving => Stage::Proving,
        light::Stage::WritingKit => Stage::Writing,
        // The rest are of a pairing and a leave, which nothing here begins.
        light::Stage::Joining
        | light::Stage::Scanned
        | light::Stage::Checked
        | light::Stage::HandingOver
        | light::Stage::Approving
        | light::Stage::Leaving => Stage::Joining,
    }
}

fn member(device: &light::Device, status: &light::Status) -> Member {
    let removal = status.operations.iter().find_map(|open| match open {
        job::Notice::Operation {
            kind: job::Kind::Remove,
            target: Some(target),
            matures,
            ..
        } if *target == device.id => Some(time(*matures)),
        _ => None,
    });
    let newcomer = || {
        let mut newcomers = status.newcomers.iter();
        newcomers.find(|newcomer| newcomer.device == device.id)
    };
    let standing = match (device.standing, removal) {
        _ if device.adding => Standing::Adding,
        (Standings::Removed | Standings::Dropped, _) => Standing::Gone,
        (_, Some(at)) => Standing::Removing { at },
        (Standings::Probation, None) => Standing::New {
            until: newcomer().and_then(|newcomer| newcomer.ends).map(time),
        },
        (Standings::Active, None) => Standing::Active,
    };
    Member {
        id: DeviceId(device.id),
        label: device.label.clone(),
        this: device.me,
        admin: match device.strong {
            true => Admin::Immediate,
            false => Admin::Delayed,
        },
        standing,
    }
}

fn change(open: &job::Notice) -> Option<Change> {
    let job::Notice::Operation {
        kind,
        target,
        by,
        matures,
        ..
    } = open
    else {
        return None;
    };
    Some(Change {
        kind: match kind {
            job::Kind::Add => ChangeKind::Add,
            job::Kind::Remove => ChangeKind::Remove,
            job::Kind::Replace => ChangeKind::AdminKey,
            job::Kind::Rotate => ChangeKind::Words,
            job::Kind::Regroup => ChangeKind::Regroup,
            job::Kind::Restore => ChangeKind::Restore,
        },
        device: target.map(DeviceId),
        by: match by {
            Signer::Device(device) => Some(DeviceId(*device)),
            Signer::Kit(_) => None,
        },
        at: time(*matures),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn device(id: u32, standing: Standings) -> light::Device {
        light::Device {
            id,
            label: Some(format!("device {id}")),
            strong: false,
            standing,
            seen: 0,
            removed: standing == Standings::Removed,
            me: id == 0,
            adding: false,
        }
    }

    fn operation(kind: job::Kind, target: Option<u32>, by: Signer, matures: u64) -> job::Notice {
        job::Notice::Operation {
            index: 1,
            by,
            kind,
            target,
            matures,
            contested: false,
            rival: None,
            at: None,
            cannot_resolve: false,
            kit_only: false,
            verified: true,
        }
    }

    fn status(operations: Vec<job::Notice>) -> light::Status {
        light::Status {
            version: 1,
            under_way: None,
            network: light::Network::Off,
            phase: light::Phase::Held,
            home: None,
            agent: None,
            device: Some(0),
            owed: 0,
            kit: None,
            adds: None,
            newcomers: vec![vos_light::group::Newcomer {
                device: 2,
                label: None,
                ends: Some(7_000),
            }],
            handovers: Vec::new(),
            devices: Vec::new(),
            operations,
            synced: None,
            turns: None,
        }
    }

    /// A device's standing is the set's, with what waits against it and when
    /// its probation ends.
    #[test]
    fn a_member_is_as_the_set_has_it() {
        let removal = operation(job::Kind::Remove, Some(1), Signer::Device(0), 9_000);
        let other = operation(job::Kind::Replace, Some(3), Signer::Device(0), 9_000);
        let status = status(vec![other, removal]);
        let standing = |device: &light::Device| member(device, &status).standing;
        let removing = Standing::Removing { at: time(9_000) };
        assert_eq!(standing(&device(0, Standings::Active)), Standing::Active);
        assert_eq!(standing(&device(1, Standings::Active)), removing);
        assert_eq!(standing(&device(1, Standings::Probation)), removing);
        assert_eq!(standing(&device(1, Standings::Removed)), Standing::Gone);
        assert_eq!(standing(&device(3, Standings::Active)), Standing::Active);
        assert_eq!(standing(&device(3, Standings::Dropped)), Standing::Gone);
        let new = |until| Standing::New { until };
        assert_eq!(
            standing(&device(2, Standings::Probation)),
            new(Some(time(7_000)))
        );
        assert_eq!(standing(&device(3, Standings::Probation)), new(None));

        let adding = light::Device {
            adding: true,
            strong: true,
            ..device(4, Standings::Active)
        };
        let adding = member(&adding, &status);
        assert_eq!(adding.id, DeviceId(4));
        assert_eq!(adding.label.as_deref(), Some("device 4"));
        assert_eq!(
            (adding.standing, adding.admin, adding.this),
            (Standing::Adding, Admin::Immediate, false)
        );
        let this = member(&device(0, Standings::Active), &status);
        assert_eq!((this.admin, this.this), (Admin::Delayed, true));
    }

    /// A change names what it does, the device it is about and who asked; what
    /// is no change is none.
    #[test]
    fn a_change_names_its_device_and_who_asked() {
        let by = Signer::Device(5);
        let kinds = [
            (job::Kind::Add, ChangeKind::Add),
            (job::Kind::Remove, ChangeKind::Remove),
            (job::Kind::Replace, ChangeKind::AdminKey),
            (job::Kind::Rotate, ChangeKind::Words),
            (job::Kind::Regroup, ChangeKind::Regroup),
            (job::Kind::Restore, ChangeKind::Restore),
        ];
        for (given, kind) in kinds {
            let told = change(&operation(given, Some(1), by, 9_000));
            let expected = Change {
                kind,
                device: Some(DeviceId(1)),
                by: Some(DeviceId(5)),
                at: time(9_000),
            };
            assert_eq!(told, Some(expected));
        }
        let words = operation(job::Kind::Add, None, Signer::Kit(0), 1);
        let words = change(&words).unwrap();
        assert_eq!((words.device, words.by), (None, None));
        assert_eq!(change(&job::Notice::Removed), None);
    }

    /// What this crate does not begin is told, and not taken for a claim.
    #[test]
    fn a_phase_nothing_here_ends_is_told() {
        for (given, told) in [
            (light::Phase::None, Phase::Local),
            (light::Phase::Claiming, Phase::Claiming),
            (light::Phase::Held, Phase::Held),
            (light::Phase::Removed, Phase::Removed),
            (light::Phase::Stuck, Phase::Stuck),
        ] {
            assert_eq!(phase(given), told);
        }
        assert!(matches!(phase(light::Phase::Joining), Phase::Repair(_)));
        assert_eq!(stage(light::Stage::Words), Stage::Words);
        assert_eq!(stage(light::Stage::WritingKit), Stage::Writing);
    }
}
