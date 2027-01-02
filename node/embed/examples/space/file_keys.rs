//! [`Keys`] in files, **for trying a space out and no more**: the secrets lie
//! in the clear, and nothing asks the person. An app that people use keeps them
//! in the device's keystore, or on a security key.

use std::fs::{DirBuilder, File, OpenOptions};
use std::io::{ErrorKind, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use ed25519_dalek::{Signer, SigningKey};
use hmac::{Hmac, Mac};
use vos_embed::personal::{AdminKey, KeyError, Keys, Prompt, Zeroizing};

/// A file of 32 secret bytes for each key, called by its name.
///
/// A real keystore asks the person wherever it is given a `Prompt`, which says
/// what for. This one asks nothing.
pub struct FileKeys(PathBuf);

impl FileKeys {
    /// The keys in `directory`, made with the first.
    pub fn new(directory: impl AsRef<Path>) -> Self {
        Self(directory.as_ref().to_path_buf())
    }

    /// A new secret, on the disk as this returns.
    fn make(&self, name: &str) -> Result<Zeroizing<[u8; 32]>, KeyError> {
        let mut secret = Zeroizing::new([0; 32]);
        getrandom::getrandom(&mut *secret).map_err(|error| KeyError::Failed(error.to_string()))?;
        let mut directory = DirBuilder::new();
        directory
            .recursive(true)
            .mode(0o700)
            .create(&self.0)
            .map_err(failed)?;
        let mut file = OpenOptions::new();
        let mut file = file
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(self.0.join(name))
            .map_err(failed)?;
        file.write_all(&*secret).map_err(failed)?;
        file.sync_all().map_err(failed)?;
        self.keep()?;
        Ok(secret)
    }

    fn secret(&self, name: &str) -> Result<Zeroizing<[u8; 32]>, KeyError> {
        let bytes = match std::fs::read(self.0.join(name)) {
            Ok(bytes) => Zeroizing::new(bytes),
            Err(error) if error.kind() == ErrorKind::NotFound => return Err(KeyError::Lost),
            Err(error) => return Err(failed(error)),
        };
        let secret = bytes.as_slice().try_into().map_err(|_| KeyError::Lost)?;
        Ok(Zeroizing::new(secret))
    }

    /// The directory's own entries on the disk.
    fn keep(&self) -> Result<(), KeyError> {
        let directory = File::open(&self.0).map_err(failed)?;
        directory.sync_all().map_err(failed)
    }
}

fn failed(error: std::io::Error) -> KeyError {
    KeyError::Failed(error.to_string())
}

impl Keys for FileKeys {
    fn create_source(&self, name: &str, _: &Prompt) -> Result<(), KeyError> {
        self.make(name).map(drop)
    }

    fn evaluate_source(
        &self,
        name: &str,
        input: &[u8; 32],
        _: &Prompt,
    ) -> Result<Zeroizing<[u8; 32]>, KeyError> {
        let secret = self.secret(name)?;
        let mut mac = Hmac::<sha2::Sha256>::new_from_slice(&*secret).expect("any length");
        mac.update(input);
        Ok(Zeroizing::new(mac.finalize().into_bytes().into()))
    }

    fn create_admin(&self, name: &str, _: &Prompt) -> Result<AdminKey, KeyError> {
        let key = SigningKey::from_bytes(&*self.make(name)?);
        Ok(AdminKey::ed25519(key.verifying_key().to_bytes()))
    }

    fn sign_admin(&self, name: &str, message: &[u8], _: &Prompt) -> Result<Vec<u8>, KeyError> {
        let key = SigningKey::from_bytes(&*self.secret(name)?);
        Ok(key.sign(message).to_vec())
    }

    fn destroy(&self, name: &str) -> Result<(), KeyError> {
        match std::fs::remove_file(self.0.join(name)) {
            Ok(()) => self.keep(),
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
            Err(error) => Err(failed(error)),
        }
    }
}
