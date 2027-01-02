//! The weight file, mapped: the one place with `unsafe`.
//!
//! **The contract.** A mapped file's bytes are the file's: one changed while
//! it is mapped changes what is borrowed here, and one cut short ends the
//! process (`SIGBUS`) at the next read. Nothing here can prevent it, so it
//! is the app's to, as [`Candle`](super::Candle) tells it: a model file is
//! replaced by another moved into its place, never written over. Given that,
//! the bytes are constant for as long as the mapping is, and each [`Blocks`]
//! holds the mapping.
#![allow(unsafe_code)]

use std::fs::File;
use std::io;
use std::marker::PhantomData;
use std::ops::Deref;
use std::sync::Arc;

use candle_core::quantized::k_quants::{
    BlockQ2K, BlockQ3K, BlockQ4_0, BlockQ4_1, BlockQ4K, BlockQ5_0, BlockQ5_1, BlockQ5K, BlockQ6K,
    BlockQ8_0,
};
use half::f16;
use memmap2::Mmap;

/// A type any bytes are a value of.
///
/// # Safety
///
/// It is plain numbers, whose every pattern of bits is one.
pub unsafe trait Plain {}

macro_rules! plain {
    ($($block:ty)*) => {
        // SAFETY: floats, and candle's blocks (`repr(C)`), whose fields are
        // arrays of integers and half floats.
        $(unsafe impl Plain for $block {})*
    };
}

plain! {
    f32 f16 BlockQ2K BlockQ3K BlockQ4_0 BlockQ4_1 BlockQ4K BlockQ5_0 BlockQ5_1 BlockQ5K BlockQ6K
    BlockQ8_0
}

/// A file's bytes.
pub struct Map(Mmap);

impl Map {
    pub fn of(file: &File) -> io::Result<Arc<Self>> {
        // SAFETY: the file does not change while it is mapped: the contract.
        Ok(Arc::new(Self(unsafe { Mmap::map(file)? })))
    }

    pub fn bytes(&self) -> &[u8] {
        &self.0
    }

    /// The `len` bytes at `at` as blocks: none if they are not in the file,
    /// not aligned, or not a whole number of blocks.
    pub fn blocks<T: Plain>(self: &Arc<Self>, at: usize, len: usize) -> Option<Blocks<T>> {
        let bytes = self.0.get(at..at.checked_add(len)?)?;
        let fits = bytes.as_ptr().cast::<T>().is_aligned() && len.is_multiple_of(size_of::<T>());
        fits.then(|| Blocks {
            map: Arc::clone(self),
            at,
            count: len / size_of::<T>(),
            block: PhantomData,
        })
    }

    /// Give back the memory that holds the `len` bytes at `at`, which are
    /// rarely read again: a read takes them from the file.
    pub fn release(&self, at: usize, len: usize) {
        // SAFETY: the mapping is of a file and never written, so a page given
        // back is read from the file again, with the same bytes. Failing, it
        // leaves the memory as it was.
        #[cfg(unix)]
        let _ = unsafe {
            let advice = memmap2::UncheckedAdvice::DontNeed;
            self.0.unchecked_advise_range(advice, at, len)
        };
        #[cfg(not(unix))]
        let _ = (at, len);
    }
}

/// Blocks of a mapped file, which they keep mapped.
pub struct Blocks<T> {
    map: Arc<Map>,
    at: usize,
    count: usize,
    block: PhantomData<T>,
}

impl<T: Plain> Deref for Blocks<T> {
    type Target = [T];

    fn deref(&self) -> &[T] {
        let start = self.map.0[self.at..].as_ptr().cast::<T>();
        // SAFETY: `Map::blocks` made this only for `count` aligned blocks
        // inside the mapping, which lives as long as `self`; any bytes are a
        // `T`, and they do not change: the contract.
        unsafe { std::slice::from_raw_parts(start, self.count) }
    }
}
