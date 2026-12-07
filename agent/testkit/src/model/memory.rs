//! An actor's memory as the model reads and writes it, at its price, the
//! rows its keys name, and what is served beside the actor ABI.

use blake2::digest::consts::U32;
use blake2::{Blake2b, Digest};
use vos_agent_abi::abi::{Failure, Rows, cap, price};
use vos_agent_abi::ids::InstanceId;
use vos_agent_abi::keys;
use vos_agent_abi::records::unversioned;
use vos_agent_abi::result::KernelReturn;
use vos_agent_abi::{Decode, Encode};
use vos_pvm::ExitReason;
use vos_pvm::precompile::{WITNESS_INPUT, WitnessFault, WitnessInput};
use vos_pvm::refine::Machine;

/// The value applied state holds under `key`: in a committed map's value
/// row, without the version that wrote it.
pub(crate) fn held(key: &[u8], value: &[u8]) -> Result<Vec<u8>, Failure> {
    if keys::is_committed(key) {
        Ok(unversioned(value).ok_or(Failure::Trapped)?.1.to_vec())
    } else {
        Ok(value.to_vec())
    }
}

/// The agent-relative key of the row an operation names, by the register
/// `rows` and the actor's key at `address`/`len`. The testkit models no
/// merge lane: a merge field's rows trap, before the key is read, as a
/// command's or a workflow's do in the agent.
pub(crate) fn row(
    machine: &mut Machine,
    instance: InstanceId,
    rows: u64,
    address: u64,
    len: u64,
) -> Result<Vec<u8>, Failure> {
    if vos_agent_abi::abi::MergeRows::is(rows) {
        return Err(Failure::Trapped);
    }
    let key = read_key(machine, address, len)?;
    let rows = Rows::from_register(rows).ok_or(Failure::Trapped)?;
    keys::row(instance, rows, &key)
}

/// A row operation's key at `address`: its bytes, with the price of its
/// transform charged after their copy.
pub(crate) fn read_key(machine: &mut Machine, address: u64, len: u64) -> Result<Vec<u8>, Failure> {
    let key = read(machine, address, len, cap::KEY)?;
    if machine.charge(key.len() as u64 * price::KEY_BYTE) {
        Ok(key)
    } else {
        Err(Failure::OutOfGas)
    }
}

/// Serve a precompile as the agent serves its machines': the node's price,
/// then its work on the actor's memory.
pub(crate) fn precompile(machine: &mut Machine, id: u64) -> Result<(), Failure> {
    if !machine.charge(vos_pvm::precompile::price(id).unwrap_or(0)) {
        return Err(Failure::OutOfGas);
    }
    let registers = *machine.registers();
    vos_pvm::precompile::execute(id, &registers, machine.memory_mut())
        .map(|_| ())
        .ok_or(Failure::Trapped)
}

/// A kernel's run: its output, the io-hash it left in φ9..φ12, the bytes it
/// read through its witness input, and the gas it used.
pub(crate) struct KernelRun {
    pub output: Vec<u8>,
    pub io_hash: [u8; 32],
    pub witness_input: Vec<u8>,
    pub gas_used: u64,
    /// The precompile calls it made.
    pub compressions: u64,
}

/// Run an attestable method's kernel: laid out with no arguments, which it
/// reads through its witness input from `input`, output by the halt
/// convention, and no host calls but the BLAKE2b and Poseidon2 precompiles
/// and its witness input. An input past a work result's cap is refused. A
/// failed run's error comes with the gas it used.
pub(crate) fn kernel(
    program: &[u8],
    input: &[u8],
    gas: u64,
    output: usize,
) -> Result<KernelRun, (Failure, u64)> {
    run_kernel_serving(
        program,
        input,
        gas,
        output,
        vos_pvm::precompile::is_kernel_call,
    )
}

/// [`kernel`] for a kernel that makes the calls `calls` admits: a node's
/// kernel's, or a device kernel's (the Poseidon2 precompile, never BLAKE2b's).
pub(crate) fn run_kernel_serving(
    program: &[u8],
    input: &[u8],
    gas: u64,
    output: usize,
    calls: fn(u64) -> bool,
) -> Result<KernelRun, (Failure, u64)> {
    let mut witness = WitnessInput::new(input).ok_or((Failure::Cap, 0))?;
    let mut machine = Machine::load(program, &[], gas).map_err(|_| (Failure::Trapped, 0))?;
    let failed = |machine: &Machine, code| Err((code, gas - machine.gas_remaining()));
    let mut compressions = 0;
    loop {
        let exit = match machine.try_resume() {
            Ok(exit) => exit,
            Err(_) => return failed(&machine, Failure::Trapped),
        };
        match exit {
            ExitReason::HostCall(WITNESS_INPUT) => {
                let mut registers = *machine.registers();
                let mut left = machine.gas_remaining();
                let served = witness.serve(&mut registers, machine.memory_mut(), &mut left);
                let spent = machine.gas_remaining() - left;
                machine.charge(spent);
                match served {
                    Ok(_) => *machine.registers_mut() = registers,
                    Err(WitnessFault::OutOfGas) => return failed(&machine, Failure::OutOfGas),
                    Err(WitnessFault::Unwritable) => return failed(&machine, Failure::Trapped),
                }
            }
            ExitReason::HostCall(id) if calls(id) => {
                compressions += 1;
                if let Err(code) = precompile(&mut machine, id) {
                    return failed(&machine, code);
                }
            }
            ExitReason::Halt => {
                let mut io_hash = [0u8; 32];
                for (word, register) in io_hash.chunks_exact_mut(8).zip(&machine.registers()[9..13])
                {
                    word.copy_from_slice(&register.to_le_bytes());
                }
                let invocation = machine.finish(ExitReason::Halt);
                let Some(output) = invocation.output_bounded(output) else {
                    return Err((Failure::Cap, invocation.gas_used));
                };
                return Ok(KernelRun {
                    output,
                    io_hash,
                    witness_input: witness.read().to_vec(),
                    gas_used: invocation.gas_used,
                    compressions,
                });
            }
            ExitReason::OutOfGas => return failed(&machine, Failure::OutOfGas),
            _ => return failed(&machine, Failure::Trapped),
        }
    }
}

/// The io-hash of a statement's parts: BLAKE2b-256 of the domain and each
/// part's SCALE encoding, a byte vector's and the roots' count a compact.
pub(crate) fn io_hash(parts: &KernelReturn) -> [u8; 32] {
    let mut hasher = Blake2b::<U32>::new().chain_update(b"vos/io/v1");
    for bytes in [&parts.public_args, &parts.output] {
        hasher.update(compact(bytes.len()));
        hasher.update(bytes);
    }
    hasher.update(compact(parts.roots.len()));
    for root in &parts.roots {
        hasher.update(root.encode());
    }
    hasher.finalize().into()
}

/// A length's SCALE compact encoding.
fn compact(len: usize) -> Vec<u8> {
    let len = len as u64;
    match len {
        0..=0x3f => vec![(len as u8) << 2],
        0x40..=0x3fff => (((len as u16) << 2) | 1).to_le_bytes().to_vec(),
        0x4000..=0x3fff_ffff => (((len as u32) << 2) | 2).to_le_bytes().to_vec(),
        _ => {
            let bytes = len.to_le_bytes();
            let width = 8 - len.leading_zeros() as usize / 8;
            let mut out = vec![(((width - 4) as u8) << 2) | 3];
            out.extend_from_slice(&bytes[..width]);
            out
        }
    }
}

/// A kernel's return decoded whole as its statement's parts, their io-hash
/// the one it left; `None` otherwise.
pub(crate) fn parts(returned: &[u8], left: &[u8; 32]) -> Option<KernelReturn> {
    let (parts, used) = KernelReturn::decode(returned).ok()?;
    (used == returned.len() && io_hash(&parts) == *left).then_some(parts)
}

/// The 32 bytes of [`Op::Random`]: BLAKE2b-256 of the batch seed, the step's
/// index and how many the step drew before.
pub(crate) fn random(seed: &[u8; 32], step: u32, draw: u64) -> [u8; 32] {
    Blake2b::<U32>::new()
        .chain_update(b"vos/random")
        .chain_update(seed)
        .chain_update(step.to_le_bytes())
        .chain_update(draw.to_le_bytes())
        .finalize()
        .into()
}

/// The actor's bytes at `address`, at most `limit` of them; an unreadable
/// buffer traps and a longer one exceeds a cap.
pub(crate) fn read(
    machine: &mut Machine,
    address: u64,
    len: u64,
    limit: usize,
) -> Result<Vec<u8>, Failure> {
    let len = usize::try_from(len).map_err(|_| Failure::Cap)?;
    if len > limit {
        return Err(Failure::Cap);
    }
    price_bytes(machine, len)?;
    let mut bytes = vec![0; len];
    if len > 0 {
        let address = u32::try_from(address).map_err(|_| Failure::Trapped)?;
        if !machine.memory().is_readable(address, len)
            || !machine.memory().read_bytes_checked(address, &mut bytes)
        {
            return Err(Failure::Trapped);
        }
    }
    Ok(bytes)
}

pub(crate) fn write(machine: &mut Machine, address: u64, bytes: &[u8]) -> Result<(), Failure> {
    price_bytes(machine, bytes.len())?;
    if bytes.is_empty() {
        return Ok(());
    }
    let address = u32::try_from(address).map_err(|_| Failure::Trapped)?;
    if machine.memory_mut().write_bytes_checked(address, bytes) {
        Ok(())
    } else {
        Err(Failure::Trapped)
    }
}

/// Copy `bytes[offset..]`, at most `capacity` of them, to `address`.
pub(crate) fn copy_out(
    machine: &mut Machine,
    bytes: &[u8],
    address: u64,
    offset: u64,
    capacity: u64,
) -> Result<(), Failure> {
    let offset = usize::try_from(offset)
        .unwrap_or(usize::MAX)
        .min(bytes.len());
    let len = usize::try_from(capacity)
        .unwrap_or(usize::MAX)
        .min(bytes.len() - offset);
    write(machine, address, &bytes[offset..offset + len])
}

pub(crate) fn price_bytes(machine: &mut Machine, len: usize) -> Result<(), Failure> {
    if machine.charge(len as u64 * price::PER_BYTE) {
        Ok(())
    } else {
        Err(Failure::OutOfGas)
    }
}
