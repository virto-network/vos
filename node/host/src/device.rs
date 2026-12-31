//! `vos_pvm_device` as a build without the feature `proofs` has it: no
//! device format, so no program and no verifier. An install of a device
//! kernel fails with [`Absent`], and ingress, admitting no format, refuses
//! every proven call before it reads its proof.

use std::convert::Infallible;
use std::fmt;

/// A device format, by its number.
#[derive(Clone, Copy)]
pub(crate) struct Format {
    pub(crate) number: u32,
}

/// The release's device format, which an install asks a program under.
pub(crate) const FORMAT: Format = Format {
    number: vos_wire::defaults::DEVICE_FORMATS[0].0,
};

/// No proof is read.
pub(crate) const MAX_PROOF_BYTES: usize = 0;

/// The device format numbered `number`: none is verified.
pub(crate) fn format(_number: u32) -> Option<&'static Format> {
    None
}

/// No claim is proved.
pub(crate) fn claim_io(_claim: &[u8]) -> Option<[u8; 32]> {
    None
}

/// A device kernel's reference program, which is not run.
pub(crate) struct ReferenceProgram<'a>(pub(crate) &'a [u8]);

/// A device program: there is none.
pub(crate) struct Program(Infallible);

impl Program {
    pub(crate) fn from_kernel(
        _format: u32,
        _kernel: &[u8],
        reference: ReferenceProgram<'_>,
        _headroom: u8,
    ) -> Result<Self, Absent> {
        let _ = reference.0;
        Err(Absent)
    }

    pub(crate) fn verifier(&self) -> Verifier {
        match self.0 {}
    }
}

/// A device program's id.
pub(crate) struct Id(pub(crate) [u8; 32]);

/// A device program's verifier: there is none.
pub(crate) struct Verifier(Infallible);

impl Verifier {
    pub(crate) fn format(&self) -> &Format {
        match self.0 {}
    }

    pub(crate) fn id(&self) -> &Id {
        match self.0 {}
    }

    pub(crate) fn verify(&self, _io: &[u8; 32], _proof: &[u8]) -> Result<(), Absent> {
        match self.0 {}
    }
}

/// Why a device kernel has no program here.
#[derive(Debug)]
pub(crate) struct Absent;

impl Absent {
    /// Whether the kernel's bytes are why: asked again, the answer stands.
    pub(crate) fn is_of_the_kernel(&self) -> bool {
        true
    }
}

impl fmt::Display for Absent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("this build checks no device proofs (vos-node's feature `proofs` is off)")
    }
}
