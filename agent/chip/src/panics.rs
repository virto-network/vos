//! What a chip's program built with the feature `panic-lines` says of a
//! panic before it traps: one line in the log, where it was and its
//! message, so a node that writes what chips log shows why a call trapped.
//! It is for a chip's development: every panic of the program then holds
//! its place and its message, which a program built without the feature
//! holds none of, and which its hash covers.
//!
//! The panic handler is code every kernel reaches, and a kernel may name no
//! call but a precompile's, so the handler names none: it calls what the
//! program's entry left in `HOOK`, and a kernel, which has an entry of its
//! own, leaves nothing there and traps alone. A chip with a device kernel
//! says nothing of its panics ([`crate::runtime::says_panics`]).

use core::cell::UnsafeCell;
use core::fmt::{Display, Write};
use core::panic::{Location, PanicInfo};

use crate::context::Level;

/// Whether this build of the library has a chip's program say its panics.
pub const LINES: bool = cfg!(feature = "panic-lines");

/// The most bytes of a panic's line, which lies on the stack: a heap that
/// is spent may be why the program panicked.
const MOST: usize = 1024;
const _: () = assert!(MOST <= crate::cap::LOG);

/// Says one panic.
type Say = fn(&PanicInfo<'_>);

struct Hook(UnsafeCell<Option<Say>>);

// SAFETY: a program runs on one thread.
unsafe impl Sync for Hook {}

/// How a panic is said, once a chip's entry runs. Read and written
/// volatile: the compiler would else name the one function it can hold in
/// the handler itself.
static HOOK: Hook = Hook(UnsafeCell::new(None));

/// Have the running invocation say its panics: a chip's entry, before
/// anything of the chip's runs.
pub fn heard() {
    // SAFETY: single-threaded.
    unsafe { HOOK.0.get().write_volatile(Some(say)) }
}

/// Say `panic`, if the program's entry had panics said, and once: a panic
/// in the saying itself, a message's own formatting among it, traps alone.
pub fn panicked(panic: &PanicInfo<'_>) {
    // SAFETY: single-threaded.
    let hook = unsafe {
        let hook = HOOK.0.get().read_volatile();
        HOOK.0.get().write_volatile(None);
        hook
    };
    if let Some(say) = hook {
        say(panic);
    }
}

fn say(panic: &PanicInfo<'_>) {
    let said = Line::of(panic.location(), panic.message());
    crate::host::log(Level::Error as u8, said.bytes());
}

/// A panic's line, as far as it fits.
struct Line {
    bytes: [u8; MOST],
    len: usize,
}

impl Line {
    const EMPTY: Self = Self {
        bytes: [0; MOST],
        len: 0,
    };

    /// `panicked at shop/src/lib.rs:12:5: the message`.
    fn of(place: Option<&Location<'_>>, message: impl Display) -> Self {
        let mut said = Self::EMPTY;
        // Stopped where it is full, or where a value's formatting fails:
        // what is there is said.
        let _ = match place {
            Some(place) => write!(said, "panicked at {place}: {message}"),
            None => write!(said, "panicked: {message}"),
        };
        said
    }

    fn bytes(&self) -> &[u8] {
        self.bytes.get(..self.len).unwrap_or_default()
    }
}

impl Write for Line {
    /// As much of `text` as fits, cut between two characters; an error when
    /// that is not all, which ends the formatting.
    fn write_str(&mut self, text: &str) -> core::fmt::Result {
        let mut fits = text.len().min(MOST - self.len);
        while !text.is_char_boundary(fits) {
            fits -= 1;
        }
        let room = self.bytes.iter_mut().skip(self.len);
        for (to, byte) in room.zip(text.bytes().take(fits)) {
            *to = byte;
        }
        self.len += fits;
        if fits == text.len() {
            Ok(())
        } else {
            Err(core::fmt::Error)
        }
    }
}

#[cfg(test)]
mod tests {
    use alloc::format;
    use alloc::string::String;
    use core::fmt::{Error, Formatter};

    use super::*;

    fn text(said: Line) -> String {
        String::from_utf8(said.bytes().to_vec()).unwrap()
    }

    #[test]
    fn a_panics_line_says_where_and_why() {
        let (place, left) = (Location::caller(), 3);
        let said = text(Line::of(
            Some(place),
            format_args!("{left} left: {:?}", "a\nb"),
        ));
        let (file, line, column) = (place.file(), place.line(), place.column());
        let expected = format!("panicked at {file}:{line}:{column}: 3 left: \"a\\nb\"");
        assert_eq!(said, expected);
        assert_eq!(text(Line::of(None, "sold out")), "panicked: sold out");
    }

    /// A value whose formatting fails leaves what came before it.
    #[test]
    fn a_message_that_does_not_format_is_said_as_far_as_it_does() {
        struct Unsaid;
        impl Display for Unsaid {
            fn fmt(&self, to: &mut Formatter<'_>) -> core::fmt::Result {
                to.write_str("half")?;
                Err(Error)
            }
        }
        let said = text(Line::of(None, format_args!("{Unsaid} and more")));
        assert_eq!(said, "panicked: half");
    }

    /// A line past its bytes is cut between two characters, and nothing
    /// follows the cut.
    #[test]
    fn a_panics_line_is_cut_where_it_is_full() {
        let place = "panicked: ";
        for lead in ["", "x"] {
            let message = format!("{lead}{}", "é".repeat(MOST));
            let said = text(Line::of(None, format_args!("{message}{}", "why")));
            assert_eq!(said.len(), MOST - lead.len());
            assert!(message.starts_with(said.strip_prefix(place).unwrap()));
        }
        let full = "x".repeat(MOST - place.len());
        assert_eq!(text(Line::of(None, &full)), format!("{place}{full}"));
    }
}
