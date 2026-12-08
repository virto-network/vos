//! The device book's wire types (`light-node.md` §3.1): each device's label
//! and settings, by its id in the device set; its bounds are
//! [`LABEL_BYTES`], [`SETTING_BYTES`] and [`VALUE_BYTES`].

use vos_chip::prelude::*;

/// The device book's handlers.
pub mod method {
    vos_chip::methods! {
        LABEL = "label";
        UNLABEL = "unlabel";
        SET = "set";
        UNSET = "unset";
        LABEL_OF = "label_of";
        LABELS = "labels";
        SETTINGS = "settings";
    }
}

/// The most bytes a device's label takes.
pub const LABEL_BYTES: usize = 64;

/// The most bytes a setting's name takes; none is empty.
pub const SETTING_BYTES: usize = 32;

/// The most bytes a setting's value takes.
pub const VALUE_BYTES: usize = 1024;

/// What the book's merge handler refuses: its operation is never recorded,
/// and a device applying a peer's quarantines it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Encode, Decode)]
pub enum BookError {
    /// A label, a setting's name or its value past its bound, or a
    /// setting's name empty.
    #[codec(index = 0)]
    Bounds,
}
