//! What a model file says of itself, held to the file and to bounds before
//! candle reads it.

/// The most bytes before a file's weights: room for several hundred thousand
/// words.
const BYTES: usize = 64 << 20;
/// The most values there, each of a list one: a few lists of a word each.
const VALUES: u64 = 2 << 20;
/// How deep lists may hold lists.
const DEPTH: usize = 4;
/// The most dimensions of a tensor.
const DIMENSIONS: u64 = 4;

const STRING: u64 = 8;
const LIST: u64 = 9;

/// Whether the header that starts `file` is whole, and within the bounds.
pub fn check(file: &[u8]) -> Result<(), String> {
    let mut header = Header {
        left: &file[..file.len().min(BYTES)],
        values: VALUES,
        length: 8,
    };
    header.read().ok_or_else(|| {
        let most = BYTES >> 20;
        format!(
            "it is no GGUF file, or its header is damaged, or past {most} MiB or {VALUES} values"
        )
    })
}

struct Header<'a> {
    left: &'a [u8],
    values: u64,
    /// How many bytes a length takes.
    length: usize,
}

impl Header<'_> {
    fn read(&mut self) -> Option<()> {
        let magic = self.left.split_off(..4)?;
        let version = self.number(4)?;
        if magic != b"GGUF" || !(1..=3).contains(&version) {
            return None;
        }
        if version == 1 {
            self.length = 4;
        }
        let tensors = self.number(self.length)?;
        let keys = self.number(self.length)?;
        for _ in 0..keys {
            self.count(1)?;
            self.string()?;
            let kind = self.number(4)?;
            self.value(kind, DEPTH)?;
        }
        for _ in 0..tensors {
            self.count(1)?;
            self.string()?;
            let dimensions = self.number(4)?;
            if dimensions > DIMENSIONS {
                return None;
            }
            // Each dimension, the type, and where it is.
            self.skip(dimensions * self.length as u64 + 4 + 8)?;
        }
        Some(())
    }

    fn value(&mut self, kind: u64, depth: usize) -> Option<()> {
        if kind == STRING {
            return self.string();
        }
        if kind != LIST {
            return self.skip(size(kind)?);
        }
        let depth = depth.checked_sub(1)?;
        let kind = self.number(4)?;
        let count = self.number(self.length)?;
        self.count(count)?;
        match size(kind) {
            Some(size) => self.skip(count.checked_mul(size)?),
            None => (0..count).try_for_each(|_| self.value(kind, depth)),
        }
    }

    fn string(&mut self) -> Option<()> {
        let length = self.number(self.length)?;
        self.skip(length)
    }

    fn count(&mut self, values: u64) -> Option<()> {
        self.values = self.values.checked_sub(values)?;
        Some(())
    }

    fn skip(&mut self, bytes: u64) -> Option<()> {
        let bytes = usize::try_from(bytes).ok()?;
        self.left.split_off(..bytes).map(|_| ())
    }

    /// A number of `size` bytes, 8 at the most.
    fn number(&mut self, size: usize) -> Option<u64> {
        let mut number = [0; 8];
        number[..size].copy_from_slice(self.left.split_off(..size)?);
        Some(u64::from_le_bytes(number))
    }
}

/// How many bytes a value of `kind` takes, if all take the same.
fn size(kind: u64) -> Option<u64> {
    match kind {
        0 | 1 | 7 => Some(1),
        2 | 3 => Some(2),
        4..=6 => Some(4),
        10..=12 => Some(8),
        _ => None,
    }
}
