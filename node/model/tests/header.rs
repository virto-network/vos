//! A model file whose header says more than it has is refused, and takes no
//! memory for what it says.
#![cfg(feature = "candle")]

mod asking;

use std::alloc::{GlobalAlloc, Layout, System};
use std::fs::File;
use std::io::Write;
use std::sync::atomic::{AtomicUsize, Ordering};

use asking::{complete, prompt};
use vos_model::{Model, ModelError};

/// The system's allocator, which counts what is held.
struct Counting;

static HELD: AtomicUsize = AtomicUsize::new(0);
/// The most held at once.
static MOST: AtomicUsize = AtomicUsize::new(0);

// SAFETY: each call goes to the system's allocator as it came. `realloc` is
// the trait's own, made of the other two.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let held = HELD.fetch_add(layout.size(), Ordering::Relaxed) + layout.size();
        MOST.fetch_max(held, Ordering::Relaxed);
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, place: *mut u8, layout: Layout) {
        HELD.fetch_sub(layout.size(), Ordering::Relaxed);
        unsafe { System.dealloc(place, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

const U8: u32 = 0;
const STRING: u32 = 8;
const LIST: u32 = 9;
const U64: u32 = 10;

/// The start of a file of `tensors` tensors and `keys` keys.
fn head(tensors: u64, keys: u64) -> Vec<u8> {
    let mut file = b"GGUF\x03\0\0\0".to_vec();
    file.extend(tensors.to_le_bytes());
    file.extend(keys.to_le_bytes());
    file
}

fn name(mut file: Vec<u8>, name: &str) -> Vec<u8> {
    file.extend((name.len() as u64).to_le_bytes());
    file.extend(name.as_bytes());
    file
}

/// A file with one key, a list of `count` values of the type `kind`.
fn list(kind: u32, count: u64) -> Vec<u8> {
    let mut file = name(head(0, 1), "key");
    for number in [LIST, kind] {
        file.extend(number.to_le_bytes());
    }
    file.extend(count.to_le_bytes());
    file
}

#[test]
fn a_header_past_its_file_is_refused_for_little() {
    // Each start, and how many zeros follow it.
    let mut files = Vec::new();
    for many in [1 << 20, 1 << 40, u64::MAX / 8 + 1, u64::MAX] {
        let mut key = head(0, 1);
        key.extend(many.to_le_bytes());
        let mut text = name(head(0, 1), "key");
        text.extend(STRING.to_le_bytes());
        text.extend(many.to_le_bytes());
        files.extend([key, text, head(many, 0), head(0, many)]);
        files.extend([U8, STRING, LIST, U64].map(|kind| list(kind, many)));
    }
    let mut dimensions = name(head(1, 0), "tensor");
    dimensions.extend(u32::MAX.to_le_bytes());
    files.push(dimensions);
    let mut files: Vec<_> = files.into_iter().map(|file| (file, 400)).collect();
    // All there, and far more than any model lists.
    files.push((list(U8, 200 << 20), 200 << 20));

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("model.gguf");
    let model = Model::new(&path, dir.path().join("none"));
    // The first takes what every later one has.
    for (at, (start, zeros)) in files.iter().enumerate() {
        let mut file = File::create(&path).unwrap();
        file.write_all(start).unwrap();
        file.set_len(start.len() as u64 + zeros).unwrap();
        let before = HELD.load(Ordering::Relaxed);
        MOST.store(before, Ordering::Relaxed);
        let said = complete(&model, &prompt("a", 1));
        let took = MOST.load(Ordering::Relaxed).saturating_sub(before);
        assert_eq!(said, Err(ModelError::Model), "file {at}");
        assert!(took < 1 << 20, "file {at} took {took} bytes");
    }
}
