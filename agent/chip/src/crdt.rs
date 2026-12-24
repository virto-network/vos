//! Merge fields (`core-model.md` §9.4): CRDTs a `#[msg(merge)]` handler
//! writes on a device and every device that applies its operation writes
//! alike, stored per author, and read filtered by a query.
//!
//! Each holds no rows: each operation goes to the agent, which keeps one
//! entry an element or key and author ([`vos_agent_abi::merge`]) and reads the
//! latest entry among the authors not cut off, an author that equivocated
//! or that the device set removed past its frontier. A merge handler only
//! writes them, and a query only reads them: a merge handler's effects
//! are its operation's alone, whatever the device has applied before.
//!
//! - [`GSet`]: a grow-only set; an element is in it once an admitted
//!   author added it.
//! - [`Set`]: an add/remove set; an element is in it when its latest
//!   admitted add or remove, by the operations' Lamport clocks and then
//!   their authors, is an add. Concurrent ones resolve so on every device.
//! - [`Map`]: last-writer-wins per key and author: a key's value is its
//!   latest admitted write's, by Lamport clock then author; a removal is a
//!   write of no value.
//!
//! Elements and keys are keyed as a table's ([`TableKey`]), under the
//! field's transform ([`crate::table::Hashed`] by default, or
//! [`crate::table::Ordered`]), which also orders iteration.

use core::marker::PhantomData;

use vos_agent_abi::abi::{Keep, MergeRows};
use vos_agent_abi::{Decode, Encode};

use crate::host;
use crate::table::{
    Bind, DefaultTransform, FixedKey, Iter, KeyTransform, Ordered, Prefix, Prefixed, TableKey, Tag,
    encoded,
};

/// The register of a merge field of tag `tag`, kept as `keep` says.
const fn rows<T: KeyTransform>(tag: Tag, keep: Keep) -> u64 {
    MergeRows {
        tag: tag.0,
        transform: T::TRANSFORM,
        keep,
    }
    .register()
}

macro_rules! merge_field {
    ($(#[$meta:meta])* $name:ident<$($param:ident),*> where $($bounds:tt)*) => {
        $(#[$meta])*
        pub struct $name<$($param,)* X = DefaultTransform> {
            tag: Tag,
            _rows: PhantomData<fn($($param,)* X)>,
        }

        /// An unbound handle, until the chip's state binds it to its tag.
        /// A field's initial value in `new()`.
        impl<$($param,)* X: KeyTransform> Default for $name<$($param,)* X> {
            fn default() -> Self {
                Self {
                    tag: Tag(0),
                    _rows: PhantomData,
                }
            }
        }

        impl<$($param,)* X: KeyTransform> Bind for $name<$($param,)* X>
        where
            $($bounds)*
        {
            fn bound(tag: Tag) -> Self {
                Self {
                    tag,
                    _rows: PhantomData,
                }
            }
        }
    };
}

merge_field!(
    /// A grow-only set of `T`: elements are added, never removed.
    GSet<T> where T: TableKey
);

merge_field!(
    /// An add/remove set of `T`: an element's latest admitted add or
    /// removal decides.
    Set<T> where T: TableKey
);

merge_field!(
    /// A map of `K` to `V`, last-writer-wins per key: a key's latest
    /// admitted write decides.
    Map<K, V> where K: TableKey, V: Encode + Decode
);

/// The elements of a set, in its transform's order.
pub struct Elements<T>(Iter<T, ()>);

impl<T: TableKey> Elements<T> {
    /// Those after `after`, an element or an `Option` of one, in the set or
    /// not: all of them, after `None`.
    pub fn after<'a>(self, after: impl Into<Option<&'a T>>) -> Self
    where
        T: 'a,
    {
        Self(self.0.after(after))
    }
}

impl<T: TableKey> Iterator for Elements<T> {
    type Item = T;

    fn next(&mut self) -> Option<T> {
        self.0.next().map(|(element, ())| element)
    }
}

impl<T: TableKey, X: KeyTransform> GSet<T, X> {
    fn rows(&self) -> u64 {
        rows::<X>(self.tag, Keep::Earliest)
    }

    /// Add `element`: in a merge handler.
    pub fn insert(&mut self, element: &T) {
        host::put_raw(self.rows(), &encoded(element), &[]);
    }

    /// Whether `element` is in the set: in a query.
    pub fn contains(&self, element: &T) -> bool {
        host::get_raw(self.rows(), &encoded(element)).is_some()
    }

    /// The elements: in a query.
    pub fn iter(&self) -> Elements<T> {
        Elements(Iter::new(self.rows()))
    }
}

impl<T: TableKey, X: KeyTransform> Set<T, X> {
    fn rows(&self) -> u64 {
        rows::<X>(self.tag, Keep::Latest)
    }

    /// Add `element`: in a merge handler.
    pub fn insert(&mut self, element: &T) {
        host::put_raw(self.rows(), &encoded(element), &[]);
    }

    /// Remove `element`: in a merge handler.
    pub fn remove(&mut self, element: &T) {
        host::delete_raw(self.rows(), &encoded(element));
    }

    /// Whether `element` is in the set: in a query.
    pub fn contains(&self, element: &T) -> bool {
        host::get_raw(self.rows(), &encoded(element)).is_some()
    }

    /// The elements: in a query.
    pub fn iter(&self) -> Elements<T> {
        Elements(Iter::new(self.rows()))
    }
}

impl<K: TableKey, V: Encode + Decode, X: KeyTransform> Map<K, V, X> {
    fn rows(&self) -> u64 {
        rows::<X>(self.tag, Keep::Latest)
    }

    /// Write `value` under `key`: in a merge handler.
    pub fn insert(&mut self, key: &K, value: &V) {
        host::put_raw(self.rows(), &encoded(key), &value.encode());
    }

    /// Remove `key`'s value: in a merge handler.
    pub fn remove(&mut self, key: &K) {
        host::delete_raw(self.rows(), &encoded(key));
    }

    /// `key`'s value: in a query. A value that does not decode reads as
    /// absent.
    pub fn get(&self, key: &K) -> Option<V> {
        let bytes = host::get_raw(self.rows(), &encoded(key))?;
        V::decode(&bytes).ok().map(|(value, _)| value)
    }

    /// Whether `key` has a value: in a query.
    pub fn contains(&self, key: &K) -> bool {
        host::get_raw(self.rows(), &encoded(key)).is_some()
    }

    /// The keys with values, and their values: in a query.
    pub fn iter(&self) -> Iter<K, V> {
        Iter::new(self.rows())
    }
}

impl<K: TableKey, V: Encode + Decode> Map<K, V, Ordered> {
    /// The keys with values that start with `first`, by the rest of them,
    /// and their values: in a query.
    pub fn prefix<P: FixedKey>(&self, first: &P) -> Prefix<K::Rest, V>
    where
        K: Prefixed<P>,
    {
        Prefix::new(self.rows(), first)
    }
}
