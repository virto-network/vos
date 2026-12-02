//! The caller's table of classes of traffic.

use std::sync::Arc;
use std::time::Duration;

use crate::Refused;
use crate::budget::FRAME_COST;

/// A class of traffic: its index in the [`Classes`] table. It travels as
/// the byte that opens each stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(transparent)]
pub struct Class(pub u8);

impl From<Class> for usize {
    fn from(class: Class) -> Self {
        usize::from(class.0)
    }
}

/// The most classes a table holds.
pub const MAX_CLASSES: usize = 16;

/// How a class's frames take streams over QUIC. Over byte streams a
/// class is one stream per peer whichever it is, and only the send queue
/// it gives differs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Streams {
    /// A long-lived stream per id, so a stream's frames keep their order.
    /// A peer's send queue of the class holds four of its largest frames.
    PerId,
    /// A stream per frame. A peer's send queue of the class holds one of
    /// its largest frames, and a connection has four of its frames in
    /// flight at once.
    PerFrame,
}

/// A class of traffic as the caller defines it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClassSpec {
    /// Over QUIC, a stream of a higher priority is sent first. Over byte
    /// streams, how classes share what carries them is the carrier's.
    pub priority: i32,
    /// The most bytes a frame may hold, checked on send, and on receipt
    /// before anything is allocated. A frame's length travels as a `u32`,
    /// so a bound above it is taken as `u32::MAX`.
    pub max_frame: usize,
    /// The frames its arrival queue holds before a stream's reader waits
    /// for the consumer (and the sender, for flow control).
    pub arrivals: usize,
    pub streams: Streams,
    /// A frame that has waited in its peer's send queue longer than this
    /// when the connection takes it is dropped: for frames that say
    /// something only while they are fresh. A live connection takes each
    /// frame at once, so the age counts only a wait for a connection (a
    /// dial, a backoff, a redial); a frame the connection holds is not
    /// aged. Over byte streams a class's frames are taken one at a time,
    /// so the age also counts the wait behind the class's earlier frames.
    /// `None` keeps every frame, however late; a zero age drops
    /// every frame that waited at all.
    pub max_age: Option<Duration>,
}

/// The caller's table of classes: class `n` is its `n`th entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Classes(Arc<[ClassSpec]>);

/// The most frames a class's arrival queue may hold, which is allocated
/// when the queue is made.
pub const MAX_ARRIVALS: usize = 1 << 20;

/// Why a table of classes was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum InvalidClasses {
    /// No class, or more than [`MAX_CLASSES`].
    Count(usize),
    /// A class whose frames may hold no byte.
    NoFrame(Class),
    /// A class whose arrival queue holds no frame, or more than
    /// [`MAX_ARRIVALS`].
    NoArrival(Class),
}

impl std::fmt::Display for InvalidClasses {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Count(count) => write!(f, "{count} classes, not 1 to {MAX_CLASSES}"),
            Self::NoFrame(Class(class)) => write!(f, "class {class}'s frame bound is 0"),
            Self::NoArrival(Class(class)) => write!(
                f,
                "class {class}'s arrival queue holds no frame, or more than {MAX_ARRIVALS}"
            ),
        }
    }
}

impl std::error::Error for InvalidClasses {}

impl Classes {
    /// A table of `classes`, refused if it would take no frame of some
    /// class.
    pub fn new(classes: impl Into<Vec<ClassSpec>>) -> Result<Self, InvalidClasses> {
        let classes: Vec<ClassSpec> = classes.into();
        if classes.is_empty() || classes.len() > MAX_CLASSES {
            return Err(InvalidClasses::Count(classes.len()));
        }
        for (class, spec) in (0..).map(Class).zip(&classes) {
            if spec.max_frame == 0 {
                return Err(InvalidClasses::NoFrame(class));
            }
            if spec.arrivals == 0 || spec.arrivals > MAX_ARRIVALS {
                return Err(InvalidClasses::NoArrival(class));
            }
        }
        Ok(Self(classes.into()))
    }

    /// The definition of `class`, if the table has it.
    pub fn get(&self, class: Class) -> Option<&ClassSpec> {
        self.0.get(usize::from(class))
    }

    /// The count of classes.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Never: a table holds one class at least.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Each class with its definition.
    pub fn iter(&self) -> impl Iterator<Item = (Class, &ClassSpec)> {
        (0..).map(Class).zip(self.0.iter())
    }

    /// Refuse a frame of `bytes` that `class` does not take.
    pub(crate) fn check(&self, class: Class, bytes: usize) -> Result<(), Refused> {
        if self.get(class).is_none() {
            return Err(Refused::UnknownClass);
        }
        if bytes > self.max_frame(class) {
            return Err(Refused::TooLarge);
        }
        Ok(())
    }

    /// The bound on a frame of `class`, which the table holds.
    pub(crate) fn max_frame(&self, class: Class) -> usize {
        self.0[usize::from(class)].max_frame.min(u32::MAX as usize)
    }

    /// The budget of frames of `class` queued for one peer: four of its
    /// largest frames' worth, or one for a class of streams per frame.
    pub(crate) fn queue(&self, class: Class) -> usize {
        let frames = match self.0[usize::from(class)].streams {
            Streams::PerFrame => 1,
            Streams::PerId => 4,
        };
        self.max_frame(class).saturating_mul(frames)
    }

    /// `frames` of each class's largest frames, with what each costs
    /// beyond its bytes.
    pub(crate) fn frames(&self, frames: usize) -> Vec<usize> {
        self.iter()
            .map(|(class, _)| {
                self.max_frame(class)
                    .saturating_add(FRAME_COST)
                    .saturating_mul(frames)
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec() -> ClassSpec {
        ClassSpec {
            priority: 0,
            max_frame: 1,
            arrivals: 1,
            streams: Streams::PerId,
            max_age: None,
        }
    }

    #[test]
    fn a_table_that_takes_no_frame_of_a_class_is_refused() {
        assert_eq!(Classes::new([]), Err(InvalidClasses::Count(0)));
        assert_eq!(
            Classes::new([spec(); MAX_CLASSES + 1]),
            Err(InvalidClasses::Count(MAX_CLASSES + 1))
        );
        let no_frame = ClassSpec {
            max_frame: 0,
            ..spec()
        };
        assert_eq!(
            Classes::new([spec(), no_frame]),
            Err(InvalidClasses::NoFrame(Class(1)))
        );
        let no_arrival = ClassSpec {
            arrivals: 0,
            ..spec()
        };
        assert_eq!(
            Classes::new([no_arrival]),
            Err(InvalidClasses::NoArrival(Class(0)))
        );
        let too_many = ClassSpec {
            arrivals: MAX_ARRIVALS + 1,
            ..spec()
        };
        assert_eq!(
            Classes::new([too_many]),
            Err(InvalidClasses::NoArrival(Class(0)))
        );
        let classes = Classes::new([spec(); MAX_CLASSES]).unwrap();
        assert_eq!(classes.len(), MAX_CLASSES);
        assert!(classes.get(Class(MAX_CLASSES as u8)).is_none());
    }

    #[test]
    fn a_frame_bound_is_at_most_a_u32() {
        let classes = Classes::new([ClassSpec {
            max_frame: usize::MAX,
            ..spec()
        }])
        .unwrap();
        assert_eq!(classes.max_frame(Class(0)), u32::MAX as usize);
    }
}
