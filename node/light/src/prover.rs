//! The prover of proven calls over a [`Call`]: a stock kernel's claim
//! computed from the secret, the witness and the call; the witness checked
//! before any proving; the kernel's run proved under the device format
//! against the program its release artifact names, its masks the operating
//! system's.

use scale::Encode;
use vos_agent_abi::abi::cap;
use vos_chip::context::Message;
use vos_homes::wire as homes;
use vos_wire::credentials::{AuthClaim, OwnerClaim, claim_binding};
use zeroize::Zeroize;

use crate::kernel::{DeviceProgram, DeviceProof, claim_io};
use crate::release::Release;
use crate::secret::{self, DeviceSecret};
use crate::threads::{Joined, Threads};
use crate::{AuthWitness, Call, DeviceError, ProgramError, scope};

use vos_pvm_device::MaskRng;

/// A proven call's proof: its device format, the kernel's claim (its
/// public arguments, the call's binding last) and the proof's bytes, what a
/// `Credentialed` request carries.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Proven {
    pub format: u32,
    pub claim: Vec<u8>,
    pub proof: Vec<u8>,
}

/// The prover: its thread pool, ended with it, and its masks' source.
pub struct Prover {
    pool: Joined,
    masks: MaskRng,
}

impl Prover {
    /// A prover on `threads`, its masks the operating system's.
    pub fn new(threads: Threads) -> Result<Self, DeviceError> {
        Ok(Self {
            pool: Joined::new(&threads)?,
            masks: MaskRng::Os,
        })
    }

    /// This prover with every proof's masks from `seed`, so a proof's
    /// bytes are any machine's, for a build that compares them. A test seam
    /// (`seeded-masks`), refused in every production build by `just
    /// check-no-leaks`.
    #[cfg(feature = "seeded-masks")]
    #[doc(hidden)]
    pub fn seeded(self, seed: u64) -> Self {
        Self {
            masks: MaskRng::Seeded(seed),
            ..self
        }
    }

    /// The program of the release artifact `release`, its tree committed on
    /// this prover's pool: made elsewhere, it starts the process's own
    /// pool, which stands until the process ends.
    pub fn program(&self, release: &Release) -> Result<DeviceProgram, ProgramError> {
        self.pool.install(|| DeviceProgram::from_release(release))
    }

    /// The pool's threads.
    pub fn threads(&self) -> usize {
        self.pool.current_num_threads()
    }

    /// `op` once on each of the pool's threads: where an allocator that
    /// keeps a thread's free memory with the thread is told to hand it back.
    pub fn on_each_thread(&self, op: impl Fn() + Sync) {
        self.pool.broadcast(|_| op());
    }

    /// Proves with the stock `auth` kernel `program` that `secret`'s member
    /// holds the leaf `witness` places under its root, and its nullifier in
    /// the scope of the guard named `name`, for `call`, the binding naming
    /// the program. The witness is checked first: a path that does not
    /// place the member's leaf under its root is [`DeviceError::Witness`],
    /// before any proving. The home's scope, "home", is reserved
    /// ([`DeviceError::Reserved`]): [`Prover::prove_home`] proves in it.
    pub fn prove_auth(
        &self,
        secret: &DeviceSecret,
        witness: &AuthWitness,
        name: &[u8],
        call: &Call,
        program: &DeviceProgram,
    ) -> Result<Proven, DeviceError> {
        if name == homes::SCOPE {
            return Err(DeviceError::Reserved);
        }
        self.prove_in_scope(secret, witness, name, call, program)
    }

    /// [`Prover::prove_auth`] in the scope "home", for `call` of `Homes`'
    /// `claim` alone; any other method is [`DeviceError::Reserved`].
    pub fn prove_home(
        &self,
        secret: &DeviceSecret,
        witness: &AuthWitness,
        call: &Call,
        program: &DeviceProgram,
    ) -> Result<Proven, DeviceError> {
        if call.method != vos_homes::msg::Claim::ID.0 {
            return Err(DeviceError::Reserved);
        }
        self.prove_in_scope(secret, witness, homes::SCOPE, call, program)
    }

    fn prove_in_scope(
        &self,
        secret: &DeviceSecret,
        witness: &AuthWitness,
        name: &[u8],
        call: &Call,
        program: &DeviceProgram,
    ) -> Result<Proven, DeviceError> {
        call.check()?;
        let scope =
            scope(&call.space, call.agent, call.instance, name).ok_or(DeviceError::Config)?;
        if !witness.proves(&secret::member(secret)) {
            return Err(DeviceError::Witness);
        }
        let claim = AuthClaim {
            map_root: witness.root.to_bytes(),
            scope: scope.to_bytes(),
            nullifier: secret::nullifier(secret, &scope).to_bytes(),
            binding: call.binding(&program.id().0).to_bytes(),
        }
        .encode();
        // The arguments as the kernel reads them in place: the path's 32
        // siblings and its slot's eight bytes, the secret, the claim.
        let mut arguments = Vec::with_capacity(1032 + 32 + claim.len());
        for sibling in &witness.siblings {
            arguments.extend_from_slice(&sibling.to_bytes());
        }
        arguments.extend_from_slice(&u64::from(witness.slot).to_le_bytes());
        self.prove_stock(program, secret, claim, arguments)
    }

    /// Proves with the stock `owner` kernel `program` that `secret` is
    /// behind `owner(secret)`, for `call`.
    pub fn prove_owner(
        &self,
        secret: &DeviceSecret,
        call: &Call,
        program: &DeviceProgram,
    ) -> Result<Proven, DeviceError> {
        call.check()?;
        let claim = OwnerClaim {
            owner: secret::owner(secret).to_bytes(),
            binding: call.binding(&program.id().0).to_bytes(),
        }
        .encode();
        self.prove_stock(program, secret, claim, Vec::new())
    }

    /// `program`'s kernel run on `arguments`, through its witness input,
    /// proved under the program's format in this prover's pool. A run that
    /// does not halt, or needs more rows than the program's shape, is
    /// [`DeviceError::Program`], its cause the device profile's.
    pub fn prove_kernel(
        &self,
        program: &DeviceProgram,
        arguments: &[u8],
    ) -> Result<DeviceProof, DeviceError> {
        self.pool.install(|| {
            let (proof, _) = program
                .prove(arguments, self.masks)
                .map_err(DeviceError::Program)?;
            Ok(DeviceProof {
                format: program.format().number,
                io: proof.io,
                proof: program.encode(&proof.proof).ok_or(DeviceError::Prove)?,
            })
        })
    }

    /// A stock kernel's proof: `program` run on `arguments`, then the
    /// secret, then `claim`, the arguments zeroized once proved, the run's
    /// io-hash checked to be the claim's. Their room is reserved before the
    /// secret is written, so no reallocation frees a block holding it.
    fn prove_stock(
        &self,
        program: &DeviceProgram,
        secret: &DeviceSecret,
        claim: Vec<u8>,
        mut arguments: Vec<u8>,
    ) -> Result<Proven, DeviceError> {
        arguments.reserve_exact(32 + claim.len());
        secret.append_to(&mut arguments);
        arguments.extend_from_slice(&claim);
        let proved = self.prove_kernel(program, &arguments);
        arguments.zeroize();
        let proof = proved?;
        if Some(proof.io) != claim_io(&claim) {
            return Err(DeviceError::Prove);
        }
        Ok(Proven {
            format: program.format().number,
            claim,
            proof: proof.proof,
        })
    }
}

/// Verifies `proof` against `call` under the kernel `program` as ingress
/// does: its format the program's, its claim within its cap, `call`'s
/// arguments within their
/// cap, the claim's binding `call`'s under the program's id, for a stock
/// auth claim (`name` given) its scope the one the guard named `name`
/// gives, then the proof under the program against the claim's io-hash.
pub fn verify(
    proof: &Proven,
    call: &Call,
    program: &DeviceProgram,
    name: Option<&[u8]>,
) -> Result<(), DeviceError> {
    if proof.format != program.format().number
        || proof.claim.len() > cap::CLAIM
        || call.check().is_err()
    {
        return Err(DeviceError::Verify);
    }
    let binding = claim_binding(&proof.claim).ok_or(DeviceError::Verify)?;
    if *binding != call.binding(&program.id().0).to_bytes() {
        return Err(DeviceError::Verify);
    }
    if let Some(name) = name {
        let claim =
            <AuthClaim as scale::Decode>::decode_exact(&proof.claim).ok_or(DeviceError::Verify)?;
        let scope =
            scope(&call.space, call.agent, call.instance, name).ok_or(DeviceError::Verify)?;
        if claim.scope != scope.to_bytes() {
            return Err(DeviceError::Verify);
        }
    }
    let io = claim_io(&proof.claim).ok_or(DeviceError::Verify)?;
    program
        .verify(&io, &proof.proof)
        .map_err(|_| DeviceError::Verify)
}
