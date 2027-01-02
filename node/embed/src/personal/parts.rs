//! The file of programs an app ships for the person's space: [`MAGIC`], the
//! number of its layout, four bytes, little-endian, the BLAKE2b-256 hash of
//! what follows, then [`Shipped`] encoded.
//!
//! The hash tells a damaged file from a damaged space, and nothing more:
//! whoever can write the file can hash it.

use vos_light::release::{Package, Release, TRANSPILER};
use vos_light::space::Parts;
use vos_pvm_precompiles::blake2b_256;

use super::Why;
use crate::scale::{self, Decode, Encode};

const MAGIC: &[u8; 8] = b"VOSPARTS";

/// The layout's number: another one for any change of [`Shipped`].
const LAYOUT: u32 = 1;

#[derive(Encode, Decode)]
struct Shipped {
    agent: Vec<u8>,
    credential_book: Vec<u8>,
    device_book: Vec<u8>,
    auth: Vec<u8>,
}

/// The programs of `file`, each of a version this build runs.
pub(super) fn read(file: &[u8]) -> Result<Parts, Why> {
    let damaged = || Why::Parts("it is damaged, or cut short".into());
    let rest = file
        .strip_prefix(MAGIC)
        .ok_or_else(|| Why::Parts("it is another kind of file".into()))?;
    let (layout, rest) = rest.split_first_chunk().ok_or_else(damaged)?;
    if u32::from_le_bytes(*layout) != LAYOUT {
        return Err(Why::Update);
    }
    let (hash, rest) = rest.split_first_chunk().ok_or_else(damaged)?;
    if blake2b_256(rest) != *hash {
        return Err(damaged());
    }
    let shipped = Shipped::decode_exact(rest).ok_or_else(damaged)?;
    for book in [&shipped.credential_book, &shipped.device_book] {
        let package = Package::decode_exact(book).ok_or_else(damaged)?;
        if package.derivation.transpiler != TRANSPILER {
            return Err(Why::Update);
        }
        package.checked().ok_or_else(damaged)?;
    }
    let auth = Release::decode_exact(&shipped.auth).ok_or_else(damaged)?;
    if auth.format != vos_light::DEVICE_FORMAT {
        return Err(Why::Update);
    }
    Ok(Parts {
        agent: shipped.agent,
        credential_book: shipped.credential_book,
        device_book: shipped.device_book,
        auth: shipped.auth,
    })
}

/// The file [`Device::personal`](crate::Device::personal) takes, from the ELFs
/// `just build-programs` builds: `vos-agent`, `vos-credential-book`,
/// `vos-device-book` and `vos-credentials`. For the build of an app, on its
/// host.
#[cfg(feature = "parts")]
pub fn parts(
    agent: &[u8],
    credential_book: &[u8],
    device_book: &[u8],
    credentials: &[u8],
) -> Result<Vec<u8>, String> {
    use vos_light::release;
    /// The books' release: each later build of a book's program takes the next
    /// number, which a device that holds an earlier one installs.
    const RELEASE: u32 = 1;
    let shipped = Shipped {
        agent: release::agent(agent)?,
        credential_book: release::package(credential_book, RELEASE)?.encode(),
        device_book: release::package(device_book, RELEASE)?.encode(),
        auth: release::device(credentials, "auth")?.encode(),
    };
    let shipped = shipped.encode();
    let hash = blake2b_256(&shipped);
    Ok([&MAGIC[..], &LAYOUT.to_le_bytes(), &hash, &shipped].concat())
}
