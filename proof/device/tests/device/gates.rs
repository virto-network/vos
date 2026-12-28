//! The device shape's acceptance and forgery gates
//! (`docs/design/proving.md` §8): every run below is the kernel's
//! own but for the one property its gate forges, so the refusal is that
//! property's. A constraint a forged trace breaks is refused by the honest
//! prover and, its proof forced past the prover's check, by the verifier
//! (`OodsNotMatching`); a relation it unbalances, by the verifier's logup
//! total.

use std::panic::{AssertUnwindSafe, catch_unwind};

use num_traits::{One, Zero};
use stwo::core::channel::MerkleChannel;
use stwo::core::fields::m31::BaseField;
use stwo::core::fields::qm31::SecureField;
use stwo::core::utils::{bit_reverse_index, coset_index_to_circle_domain_index};
use stwo::core::vcs_lifted::blake2_merkle::Blake2sM31MerkleChannel;
use stwo::core::verifier::VerificationError;
use stwo::prover::backend::BackendForChannel;
use stwo::prover::backend::simd::SimdBackend;
use vos_pvm_compiler::assembler::{Assembler, Reg};
use vos_pvm_device::masked::{
    DeviceProgram, DeviceProver, device_format, device_shape, install, prove_device,
    prove_device_forced, verify_device,
};
use vos_pvm_prover::AirColumn;
use vos_pvm_prover::core::ecall::ECALL_WITNESS_INPUT;
use vos_pvm_prover::device::{device_unit, device_units_of_mask};
use vos_pvm_prover::format::{ChannelKind, Format};
use vos_pvm_prover::framework_access::Relations;
use vos_pvm_prover::kernel::{PERM_RW, trace_forged_kernel, trace_kernel_to_exit};
use vos_pvm_prover::masked::{DeviceComponents, device_bound_sums, device_public_values};
use vos_pvm_prover::poseidon2::P2MerkleChannel;
use vos_pvm_prover::run::Run;
use vos_pvm_prover::segment::SegmentCursor;
use vos_pvm_prover::units::poseidon2;
use vos_pvm_recursion::masked::{Checks, MaskRng};
use vos_pvm_recursion_air::masking::MaskedComponents;
use vos_pvm_wrap_verifier::Error;
use vos_pvm_wrap_verifier::masking::{Claim, verify_masked};

use crate::support::{
    HEAP, IO, Proof, RO_BASE, STACK_TOP, blob, format, io_and_halt, io_bytes, program, prove, run,
    small_format, the_program, verify, witness,
};

type P2 = P2MerkleChannel;

/// `run` proved under `program` with the prover's check of the
/// constraints off, `blind` changing the blinding fractions: a forged proof.
fn forced(
    program: &DeviceProgram<<P2 as MerkleChannel>::H>,
    run: &mut Run,
    blind: impl Fn(&Relations, &mut [vos_pvm_recursion::trace::FirstRowFraction]),
    checks: Checks,
) -> Proof<P2> {
    prove_device_forced::<P2>(
        &format(),
        program,
        run,
        MaskRng::Seeded(7),
        |_| {},
        blind,
        checks,
    )
    .expect("a forced proof")
    .0
}

/// The prover's own check off.
const UNCHECKED: Checks = Checks {
    constraints: false,
    public_unblinded: true,
};

/// A forged run whose trace breaks a constraint: the honest prover refuses
/// it, and its forced proof is refused by the verifier.
fn refused_as_a_broken_constraint(
    program: &DeviceProgram<<P2 as MerkleChannel>::H>,
    run: impl Fn() -> Run,
) {
    let error = prove_device::<P2>(&format(), program, &mut run(), MaskRng::Seeded(7))
        .expect_err("the prover refuses");
    assert!(
        matches!(error, vos_pvm_device::Error::Unsatisfied),
        "{error:?}"
    );
    let proof = forced(program, &mut run(), |_, _| {}, UNCHECKED);
    assert!(
        matches!(
            verify_device::<P2>(&format(), program, &proof),
            Err(Error::Stark(VerificationError::OodsNotMatching))
        ),
        "{:?}",
        verify_device::<P2>(&format(), program, &proof)
    );
}

/// A forged run whose trace holds every constraint but unbalances a
/// relation: its proof is refused by the verifier's logup total.
fn refused_as_unbalanced(program: &DeviceProgram<<P2 as MerkleChannel>::H>, mut run: Run) {
    let (proof, _) = prove_device::<P2>(&format(), program, &mut run, MaskRng::Seeded(7))
        .expect("the constraints hold");
    assert!(
        matches!(
            verify_device::<P2>(&format(), program, &proof),
            Err(Error::Logup)
        ),
        "{:?}",
        verify_device::<P2>(&format(), program, &proof)
    );
}

/// [`blob`]'s run on witness 1 with its machine's memory changed first.
fn forged_run(blob: &[u8], forge: impl FnOnce(&mut vos_pvm_prover::kernel::Memory)) -> Run {
    trace_forged_kernel(blob, &witness(1), 10_000, forge)
        .expect("halts")
        .run
        .expand()
}

/// A run of the device kernel, its Poseidon2 call among its steps, proves
/// under its program and verifies on both channels, stating the kernel's
/// io-hash; another witness proves under the same program.
#[test]
fn a_device_run_proves_and_verifies() {
    fn accepted<MC: MerkleChannel>(format: &Format)
    where
        SimdBackend: BackendForChannel<MC>,
    {
        let program = program::<MC>(format, &blob());
        assert_ne!(program.active & 1 << device_unit::POSEIDON2, 0);
        for seed in [1, 2] {
            let (proof, stats) = prove::<MC>(
                format,
                &program,
                &blob(),
                &witness(seed),
                MaskRng::Seeded(seed),
            )
            .expect("proves");
            assert_eq!(stats.attempts, 1);
            assert_eq!(proof.io, io_bytes());
            verify_device::<MC>(format, &program, &proof).expect("verifies");
        }
    }
    accepted::<P2>(&format());
    accepted::<Blake2sM31MerkleChannel>(&small_format(ChannelKind::Blake2sM31, 6, 4));
}

/// A prover installed once proves as the per-proof path does, byte for
/// byte under one seed, its preprocessed tree committed at install and
/// borrowed by every proof; two proofs in a row from it both verify.
#[test]
fn an_installed_prover_proves_as_the_per_proof_path() {
    let format = format();
    let mut reference = run(&blob(), &witness(0));
    let (active, log_sizes) = device_shape(&format, &blob(), &mut reference).expect("a shape");
    let prover =
        DeviceProver::<P2>::install(&format, &blob(), active, &log_sizes).expect("installs");
    assert_eq!(prover.program().circuit, the_program().circuit);
    for seed in [3, 4] {
        let (installed, _) = prover
            .prove(&mut run(&blob(), &witness(seed)), MaskRng::Seeded(seed))
            .expect("proves");
        let (per_proof, _) = prove::<P2>(
            &format,
            the_program(),
            &blob(),
            &witness(seed),
            MaskRng::Seeded(seed),
        )
        .expect("proves");
        assert_eq!(format!("{installed:?}"), format!("{per_proof:?}"));
        verify_device::<P2>(&format, prover.program(), &installed).expect("verifies");
    }
}

/// One replayed seed and one run under two programs, which differ in a
/// byte of data the run does not touch: the main columns are the same and
/// the two proofs share no mask, their main trees other trees. The same
/// program, run and seed give the same tree.
#[test]
fn a_replayed_seed_draws_other_masks_under_another_program() {
    let format = format();
    let first = the_program();
    let other = {
        let mut blob = blob();
        let program = vos_pvm_program::parse_standard_program(&blob).expect("standard");
        let at = blob
            .windows(program.ro_data.len())
            .position(|window| window == program.ro_data.as_slice())
            .expect("the read-only data in the blob");
        blob[at + 12] ^= 1;
        blob
    };
    let second = install::<P2>(&format, &other, first.active, &first.log_sizes).expect("installs");
    let seeded = MaskRng::Seeded(7);
    let prove = |program, blob: &[u8]| {
        let (proof, _) = prove::<P2>(&format, program, blob, &witness(1), seeded).expect("proves");
        verify::<P2>(&format, program, &proof).expect("verifies");
        proof.proof.stark_proof.commitments.to_vec()
    };
    let (a, b) = (prove(first, &blob()), prove(&second, &other));
    assert_ne!(a[0], b[0], "another program");
    assert_ne!(a[1], b[1], "other masks");
    assert_eq!(a[1], prove(first, &blob())[1], "the same again");
}

/// The program is the kernel's, never a run's: its units are those its code
/// reaches whatever the witness, two witnesses give one shape, and a unit
/// set that is not the code's or a log size under its floor is refused at
/// install.
#[test]
fn the_program_is_the_kernels() {
    let format = format();
    let [a, b] = [1, 2].map(|seed| {
        device_shape(&format, &blob(), &mut run(&blob(), &witness(seed))).expect("a shape")
    });
    assert_eq!(a, b);
    let (active, log_sizes) = a;
    let extra = active | 1 << device_unit::MUL;
    let mut sizes = log_sizes.clone();
    sizes.insert(0, 8);
    assert!(install::<P2>(&format, &blob(), extra, &sizes).is_err());
    let mut under = log_sizes.clone();
    under[0] -= 1;
    assert!(install::<P2>(&format, &blob(), active, &under).is_err());
}

/// A program past the device format's reference (a unit above
/// `DEVICE_MAX_LOG_SIZE`) or under a floor, however it was made, is refused
/// at install, by the prover and by the verifier, which refuses an honest
/// proof checked against it.
#[test]
fn a_program_outside_the_formats_count_is_refused() {
    use vos_pvm_prover::device::DEVICE_MAX_LOG_SIZE;
    let format = format();
    let honest = the_program();
    let (proof, _) =
        prove::<P2>(&format, honest, &blob(), &witness(1), MaskRng::Seeded(5)).expect("proves");
    verify::<P2>(&format, honest, &proof).expect("verifies");
    let mut tall = honest.clone();
    tall.log_sizes[0] = DEVICE_MAX_LOG_SIZE + 1;
    let mut short = honest.clone();
    short.log_sizes[0] =
        vos_pvm_device::masked::device_floors(&format, honest.shape()).expect("floors")[0] - 1;
    assert_eq!(
        install::<P2>(&format, &blob(), tall.active, &tall.log_sizes).map(|_| ()),
        Err(vos_pvm_device::Error::Ceiling {
            unit: 0,
            needs: DEVICE_MAX_LOG_SIZE + 1
        })
    );
    assert_eq!(
        install::<P2>(&format, &blob(), short.active, &short.log_sizes).map(|_| ()),
        Err(vos_pvm_device::Error::Floor { unit: 0 })
    );
    // A unit is named by its index, not by its place among the program's.
    let unit = device_unit::DEVICE_BOUNDARY;
    let position = device_units_of_mask(honest.active)
        .position(|held| held == unit)
        .expect("every device program holds it");
    assert_ne!(position, unit);
    let floors = vos_pvm_device::masked::device_floors(&format, honest.shape()).expect("floors");
    let refused = |log_size: u32| {
        let mut log_sizes = honest.log_sizes.clone();
        log_sizes[position] = log_size;
        install::<P2>(&format, &blob(), honest.active, &log_sizes).map(|_| ())
    };
    assert_eq!(
        refused(DEVICE_MAX_LOG_SIZE + 1),
        Err(vos_pvm_device::Error::Ceiling {
            unit,
            needs: DEVICE_MAX_LOG_SIZE + 1
        })
    );
    assert_eq!(
        refused(floors[position] - 1),
        Err(vos_pvm_device::Error::Floor { unit })
    );
    for program in [&tall, &short] {
        assert!(matches!(
            verify::<P2>(&format, program, &proof),
            Err(Error::Format)
        ));
        assert!(matches!(
            prove::<P2>(&format, program, &blob(), &witness(1), MaskRng::Seeded(5)),
            Err(vos_pvm_device::Error::Sizes)
        ));
    }
}

/// A table larger than its unit's log size holds is refused at install, not
/// pinned cut: a kernel of 4 KiB of read-only data, 512 words, installs at
/// its shape and is refused with its data table one log size below it.
#[test]
fn a_table_past_its_units_log_size_is_refused_at_install() {
    let format = format();
    let mut asm = Assembler::new();
    asm.set_ro_data(vec![0x5a; 4096]).set_stack_pages(1);
    asm.load_u8(Reg::T0, RO_BASE + 7);
    io_and_halt(&mut asm);
    let kernel = asm.build();
    let (active, log_sizes) =
        device_shape(&format, &kernel, &mut run(&kernel, &[])).expect("a shape");
    let program = install::<P2>(&format, &kernel, active, &log_sizes).expect("installs");
    let data = device_units_of_mask(active)
        .position(|unit| unit == device_unit::DATA_TABLE)
        .expect("a data table");
    let floors = vos_pvm_device::masked::device_floors(&format, program.shape()).expect("floors");
    assert_eq!(log_sizes[data], 9);
    assert!(floors[data] < 9, "{floors:?}");
    let mut short = log_sizes.clone();
    short[data] -= 1;
    assert_eq!(
        install::<P2>(&format, &kernel, active, &short).map(|_| ()),
        Err(vos_pvm_device::Error::Sizes)
    );
}

/// A kernel whose code alone is past the device format's ceiling is
/// refused as its shape is chosen, before its reference run is traced: with
/// a run no trace takes, a kernel within the ceiling is refused for the
/// run and one past it for its code.
#[test]
fn a_kernel_of_code_past_the_ceiling_is_refused_untraced() {
    use vos_pvm_prover::device::DEVICE_MAX_LOG_SIZE;
    let format = format();
    let kernel = |code: usize| {
        let mut asm = Assembler::new();
        asm.set_stack_pages(1);
        io_and_halt(&mut asm);
        let from = asm.current_offset();
        while ((asm.current_offset() - from) as usize) < code {
            for _ in 0..1024 {
                asm.move_reg(Reg::T0, Reg::T1);
            }
            asm.fallthrough();
        }
        asm.build()
    };
    // A run that stops at its first step, where no proof ends one.
    let untraceable = |kernel: &[u8]| {
        let mut run = run(kernel, &[]);
        run.steps.truncate(1);
        run.steps[0].exit = true;
        run
    };
    let small = kernel(0);
    assert_eq!(
        device_shape(&format, &small, &mut untraceable(&small)),
        Err(vos_pvm_device::Error::Trace)
    );
    let large = kernel(1 << DEVICE_MAX_LOG_SIZE);
    let refused = device_shape(&format, &large, &mut untraceable(&large));
    assert!(
        matches!(
            refused,
            Err(vos_pvm_device::Error::Ceiling { needs, .. }) if needs == DEVICE_MAX_LOG_SIZE + 1
        ),
        "{refused:?}"
    );
}

/// A fixed table at fewer rows than its entries is refused at install, as a
/// release artifact naming it would be, before any column is generated: a
/// table under its entries would neither commit nor prove.
#[test]
fn a_fixed_table_short_of_its_entries_is_refused_at_install() {
    // Masks of 2^5 rows: floors under the 2^8 tables.
    let format = small_format(ChannelKind::Poseidon2M31, 5, 4);
    let kernel = blob();
    let (active, log_sizes) =
        device_shape(&format, &kernel, &mut run(&kernel, &witness(1))).expect("a shape");
    let program = install::<P2>(&format, &kernel, active, &log_sizes).expect("installs");
    let floors = vos_pvm_device::masked::device_floors(&format, program.shape()).expect("floors");
    let mut short = 0;
    for (position, unit) in device_units_of_mask(active).enumerate() {
        let Some(&(_, least)) = vos_pvm_prover::shape::FIXED_TABLES
            .iter()
            .find(|(table, _)| *table == unit)
        else {
            continue;
        };
        if floors[position] < u32::from(least) {
            short += 1;
            let mut sizes = log_sizes.clone();
            sizes[position] = u32::from(least) - 1;
            assert_eq!(
                install::<P2>(&format, &kernel, active, &sizes).map(|_| ()),
                Err(vos_pvm_device::Error::Sizes),
                "unit {unit}"
            );
        }
    }
    assert!(short > 0, "a fixed table above its floor: {floors:?}");
}

/// A unit the code reaches and the run never uses proves at its program's
/// log size, every row padding: a kernel whose multiplication follows its
/// halt.
#[test]
fn an_unused_unit_proves_at_its_pinned_size() {
    let mut asm = Assembler::new();
    asm.set_stack_pages(1);
    io_and_halt(&mut asm);
    // mul_64 φ2 = φ3·φ4 after the halt, then a trap: in the code, never
    // run.
    for (byte, start) in [(202u8, true), (3 | 4 << 4, false), (2, false)] {
        asm.emit_raw(byte, start);
    }
    asm.trap();
    let kernel = asm.build();
    let program = program_of(&kernel);
    assert_ne!(program.active & 1 << device_unit::MUL, 0);
    let mut run = vos_pvm_prover::kernel::trace_kernel(&kernel, &[], 10_000)
        .expect("halts")
        .run
        .expand();
    assert!(run.steps.iter().all(|step| step.opcode as u8 != 202));
    let (proof, _) =
        prove_device::<P2>(&format(), &program, &mut run, MaskRng::Seeded(9)).expect("proves");
    verify_device::<P2>(&format(), &program, &proof).expect("verifies");
}

/// A run that needs more rows of a unit than its program's log size is
/// refused by the prover, never proved at a larger shape: a kernel reading
/// up to 1,024 witness bytes, its program sized by a 16-byte run.
#[test]
fn a_run_past_the_programs_shape_is_refused() {
    let mut asm = Assembler::new();
    asm.set_stack_pages(1)
        .add_imm_64(Reg::S0, Reg::SP, -1024)
        .move_reg(Reg::A0, Reg::S0)
        .load_imm(Reg::A1, 1024)
        .ecalli(ECALL_WITNESS_INPUT);
    io_and_halt(&mut asm);
    let kernel = asm.build();
    let format = format();
    let short = |len: usize| {
        vos_pvm_prover::kernel::trace_kernel(&kernel, &vec![7; len], 1_000_000)
            .expect("halts")
            .run
            .expand()
    };
    let (active, log_sizes) = device_shape(&format, &kernel, &mut short(16)).expect("a shape");
    let program = install::<P2>(&format, &kernel, active, &log_sizes).expect("installs");
    let (proof, _) =
        prove_device::<P2>(&format, &program, &mut short(16), MaskRng::Seeded(3)).expect("proves");
    verify_device::<P2>(&format, &program, &proof).expect("verifies");
    let error = prove_device::<P2>(&format, &program, &mut short(1000), MaskRng::Seeded(3))
        .expect_err("past the shape");
    assert!(matches!(&error, vos_pvm_device::Error::Fit), "{error:?}");
}

/// A first touch of a data byte other than the data table's is refused: the
/// read-only byte the kernel reads, changed in its machine before the run.
#[test]
fn a_data_byte_other_than_the_tables_is_refused() {
    let run = forged_run(&blob(), |memory| memory.init_copy(RO_BASE + 3, &[0x99]));
    refused_as_unbalanced(the_program(), run);
}

/// A nonzero first touch of the stack or the heap is refused: a stack byte
/// the witness input overwrites, and the heap word the kernel writes.
#[test]
fn a_nonzero_first_touch_of_the_stack_or_heap_is_refused() {
    let stack = || {
        forged_run(&blob(), |memory| {
            memory.init_copy(STACK_TOP - 128 + 5, &[1]);
        })
    };
    assert_eq!(
        stack().steps[0].regs_before[1],
        u64::from(STACK_TOP),
        "the stack's top, below which the kernel's buffer is"
    );
    refused_as_a_broken_constraint(the_program(), stack);
    let heap = || forged_run(&blob(), |memory| memory.init_copy(HEAP + 9, &[1]));
    refused_as_a_broken_constraint(the_program(), heap);
}

/// A touch outside the regions is refused: a kernel reading a page between
/// the read-only and the read-write data, which its machine maps.
#[test]
fn a_touch_outside_the_regions_is_refused() {
    let mut asm = Assembler::new();
    asm.set_stack_pages(1).load_u8(Reg::T0, 0x2_0010);
    io_and_halt(&mut asm);
    let kernel = asm.build();
    let program = program_of(&kernel);
    let run = || {
        trace_forged_kernel(&kernel, &[], 10_000, |memory| {
            assert!(memory.set_page_range(0x20, 1, PERM_RW));
        })
        .expect("halts")
        .run
        .expand()
    };
    refused_as_a_broken_constraint(&program, run);
}

/// A write to a read-only page is refused: a kernel storing into its
/// read-only data, its machine's page made writable.
#[test]
fn a_write_to_a_read_only_page_is_refused() {
    let mut asm = Assembler::new();
    asm.set_ro_data(vec![1; 16])
        .set_stack_pages(1)
        .load_imm(Reg::T0, 5)
        .store_u8(Reg::T0, RO_BASE + 2);
    io_and_halt(&mut asm);
    let kernel = asm.build();
    let program = program_of(&kernel);
    let run = || {
        trace_forged_kernel(&kernel, &[], 10_000, |memory| {
            assert!(memory.set_page_range((RO_BASE / 0x1000) as usize, 1, PERM_RW));
        })
        .expect("halts")
        .run
        .expand()
    };
    refused_as_a_broken_constraint(&program, run);
}

/// A kernel's program from a run on no input: the forgery gates' small
/// kernels, which read none.
fn program_of(kernel: &[u8]) -> DeviceProgram<<P2 as MerkleChannel>::H> {
    let format = format();
    let mut reference = vos_pvm_prover::kernel::trace_kernel(kernel, &[], 10_000)
        .unwrap_or_else(|_| {
            // A kernel whose honest run faults is shaped by its forged one.
            trace_forged_kernel(kernel, &[], 10_000, |memory| {
                assert!(memory.set_page_range(0x20, 1, PERM_RW));
                assert!(memory.set_page_range((RO_BASE / 0x1000) as usize, 1, PERM_RW));
            })
            .expect("halts")
        })
        .run
        .expand();
    let (active, log_sizes) = device_shape(&format, kernel, &mut reference).expect("a shape");
    install::<P2>(&format, kernel, active, &log_sizes).expect("installs")
}

/// A second segment is refused: the kernel's run from its sixth step, its
/// registers, pc and timestamp there, its memory as the first five left
/// it. Its entry is not the program's, and its prover's trace does not
/// balance.
#[test]
fn a_second_segment_is_refused() {
    let full = run(&blob(), &witness(1));
    let steps = full.steps.len();
    let call = full
        .steps
        .iter()
        .position(|step| step.timestamp == full.poseidon2_ops[0].ts)
        .expect("the call's step");
    let second = || SegmentCursor::new(&full).window(call + 1, steps);
    let result = prove_device::<P2>(&format(), the_program(), &mut second(), MaskRng::Seeded(7));
    if let Ok((proof, _)) = result {
        assert!(matches!(
            verify_device::<P2>(&format(), the_program(), &proof),
            Err(Error::Logup)
        ));
    }
    let proof = forced(the_program(), &mut second(), |_, _| {}, UNCHECKED);
    let outcome = verify_device::<P2>(&format(), the_program(), &proof);
    assert!(matches!(outcome, Err(Error::Logup)), "{outcome:?}");
}

/// A run that traps instead of halting is refused: a kernel that sets its
/// io-hash and traps, under its own program. Its last step produces no
/// `(ts, HALT_PC)` for DeviceBoundaryUnit's halt to consume.
#[test]
fn a_trapping_run_is_refused() {
    let mut asm = Assembler::new();
    asm.set_stack_pages(1);
    for (register, word) in [Reg::A2, Reg::A3, Reg::A4, Reg::A5].into_iter().zip(IO) {
        asm.load_imm(register, word as i32);
    }
    asm.trap();
    let kernel = asm.build();
    let trapped = || {
        let (run, exit) = trace_kernel_to_exit(&kernel, &[], 10_000).expect("runs");
        assert_eq!(exit, vos_pvm::ExitReason::Panic);
        run
    };
    let format = format();
    let (active, log_sizes) = device_shape(&format, &kernel, &mut trapped()).expect("a shape");
    let program = install::<P2>(&format, &kernel, active, &log_sizes).expect("installs");
    refused_as_unbalanced(&program, trapped());
}

/// A Poseidon2 output that is not the permutation's is refused: the call's
/// first output byte changed in the run, the ledger's write with it.
#[test]
fn a_poseidon2_output_not_the_permutations_is_refused() {
    refused_as_a_broken_constraint(the_program(), || {
        let mut run = run(&blob(), &witness(1));
        run.poseidon2_ops[0].output[0] ^= 1;
        run
    });
}

/// A Poseidon2 output word written non-canonically is refused: an input
/// whose permutation's first word is 0, that word written as p's bytes,
/// which the field reads as 0 too, so only the word's encoding is wrong.
/// The honest run on that input proves.
#[test]
fn a_non_canonical_poseidon2_output_word_is_refused() {
    use vos_pvm_poseidon2::P;
    let input = input_whose_first_output_word_is_zero();
    let (proof, _) = prove::<P2>(
        &format(),
        the_program(),
        &blob(),
        &input,
        MaskRng::Seeded(8),
    )
    .expect("proves");
    verify_device::<P2>(&format(), the_program(), &proof).expect("verifies");
    refused_as_a_broken_constraint(the_program(), || {
        let mut run = run(&blob(), &input);
        let output = &mut run.poseidon2_ops[0].output;
        assert_eq!(output[..4], [0; 4]);
        output[..4].copy_from_slice(&P.to_le_bytes());
        run
    });
}

/// 64 witness bytes, sixteen words below p, whose permutation's first word
/// is 0: the permutation inverted from the state `0, 1, .., 15`.
fn input_whose_first_output_word_is_zero() -> Vec<u8> {
    use vos_pvm_poseidon2::{
        EXTERNAL_ROUND_CONSTS, INTERNAL_ROUND_CONSTS, M31, N_HALF_FULL_ROUNDS, N_STATE, P,
        apply_external_round_matrix, apply_internal_round_matrix, permute,
    };
    fn pow(base: M31, exponent: u64) -> M31 {
        (0..64).rev().fold(M31::ONE, |acc, bit| {
            let acc = acc * acc;
            if exponent >> bit & 1 == 1 {
                acc * base
            } else {
                acc
            }
        })
    }
    // `5 · ROOT ≡ 1 (mod p − 1)`: `x ↦ x^ROOT` inverts the S-box.
    const ROOT: u64 = 1_717_986_917;
    // `x` with `linear(x) = y`, by elimination over the map's matrix.
    fn solve(linear: fn(&mut [M31; N_STATE]), y: [M31; N_STATE]) -> [M31; N_STATE] {
        let mut rows = [[M31::ZERO; N_STATE + 1]; N_STATE];
        for k in 0..N_STATE {
            let mut unit = [M31::ZERO; N_STATE];
            unit[k] = M31::ONE;
            linear(&mut unit);
            for (row, value) in rows.iter_mut().zip(unit) {
                row[k] = value;
            }
        }
        for (row, value) in rows.iter_mut().zip(y) {
            row[N_STATE] = value;
        }
        for col in 0..N_STATE {
            let pivot = (col..N_STATE)
                .find(|&row| rows[row][col] != M31::ZERO)
                .expect("an invertible map");
            rows.swap(col, pivot);
            let inverse = pow(rows[col][col], u64::from(P) - 2);
            rows[col] = rows[col].map(|value| value * inverse);
            let pivot_row = rows[col];
            for (row, values) in rows.iter_mut().enumerate() {
                let factor = values[col];
                if row != col && factor != M31::ZERO {
                    for (value, &pivot) in values.iter_mut().zip(&pivot_row) {
                        *value = *value - factor * pivot;
                    }
                }
            }
        }
        rows.map(|row| row[N_STATE])
    }
    let external = |state: &mut [M31; N_STATE]| apply_external_round_matrix(state);
    let internal = |state: &mut [M31; N_STATE]| apply_internal_round_matrix::<M31, M31>(state);
    let undo_full = |state: &mut [M31; N_STATE], constants: &[M31; N_STATE]| {
        *state = solve(external, *state);
        for (word, &constant) in state.iter_mut().zip(constants) {
            *word = pow(*word, ROOT) - constant;
        }
    };
    let target: [M31; N_STATE] = core::array::from_fn(|j| M31::new(j as u32));
    let mut state = target;
    for constants in EXTERNAL_ROUND_CONSTS[N_HALF_FULL_ROUNDS..].iter().rev() {
        undo_full(&mut state, constants);
    }
    for &constant in INTERNAL_ROUND_CONSTS.iter().rev() {
        state = solve(internal, state);
        state[0] = pow(state[0], ROOT) - constant;
    }
    for constants in EXTERNAL_ROUND_CONSTS[..N_HALF_FULL_ROUNDS].iter().rev() {
        undo_full(&mut state, constants);
    }
    state = solve(external, state);
    let input = state;
    permute(&mut state);
    assert_eq!(state, target);
    input
        .iter()
        .flat_map(|word| word.value().to_le_bytes())
        .collect()
}

/// A wrong address carry is refused: the call's row with the carry out of
/// its first input address's low byte set where the address does not
/// overflow it. The limbs still sum to the address, but its ledger halves
/// are not the address's and one is negative, so the read joins no group:
/// every constraint holds and the memory ledger does not balance.
#[test]
fn a_wrong_address_carry_is_refused() {
    let program = the_program();
    let run = || run(&blob(), &witness(1));
    assert!(run().poseidon2_ops[0].in_ptr & 0xff < 0x100 - 64);
    let position = device_units_of_mask(program.active)
        .position(|unit| unit == device_unit::POSEIDON2)
        .expect("the Poseidon2 unit");
    let tamper = |trace: &mut vos_pvm_prover::masked::MaskedDeviceTrace| {
        let log_size = trace.log_sizes[position];
        let columns = trace.main_columns_mut().nth(position).expect("the unit");
        let row = bit_reverse_index(coset_index_to_circle_domain_index(0, log_size), log_size);
        columns[poseidon2::Column::InCarry.offset()].as_mut_slice()[row] = BaseField::from(1);
    };
    let (proof, _) = prove_device_forced::<P2>(
        &format(),
        program,
        &mut run(),
        MaskRng::Seeded(7),
        tamper,
        |_, _| {},
        Checks::ALL,
    )
    .expect("every constraint holds");
    let outcome = verify_device::<P2>(&format(), program, &proof);
    assert!(matches!(outcome, Err(Error::Logup)), "{outcome:?}");
}

/// The run with its Poseidon2 call's first input word `word`: the witness
/// input's bytes, the call's and its output the permutation's of the word
/// as the field reads it, so only the word's range is wrong.
fn with_input_word(word: u32) -> Run {
    use vos_pvm_poseidon2::{M31, N_STATE, P};
    let mut run = run(&blob(), &witness(1));
    let bytes = word.to_le_bytes();
    let step = run
        .steps
        .iter_mut()
        .find(|step| step.witness.is_some())
        .expect("the witness input's step");
    step.witness.as_mut().expect("its bytes").bytes[..4].copy_from_slice(&bytes);
    let op = &mut run.poseidon2_ops[0];
    op.input[..4].copy_from_slice(&bytes);
    let mut state: [M31; N_STATE] = core::array::from_fn(|j| {
        M31::new(u32::from_le_bytes(op.input[4 * j..4 * j + 4].try_into().unwrap()) % P)
    });
    vos_pvm_poseidon2::permute(&mut state);
    for (bytes, word) in op.output.chunks_exact_mut(4).zip(&state) {
        bytes.copy_from_slice(&word.value().to_le_bytes());
    }
    run
}

/// An input word at or above p is refused, p itself included: p, whose
/// bytes' sum has no inverse, and 2^31 + 5, whose top byte is past 127.
#[test]
fn an_input_word_at_or_above_p_is_refused() {
    refused_as_a_broken_constraint(the_program(), || with_input_word(vos_pvm_poseidon2::P));
    refused_as_unbalanced(the_program(), with_input_word((1 << 31) + 5));
}

/// A call without its row is refused: the run's Poseidon2 call served and
/// acknowledged by the CPU, the unit's row (and its memory accesses) gone.
#[test]
fn a_call_without_its_row_is_refused() {
    let mut run = run(&blob(), &witness(1));
    run.poseidon2_ops.clear();
    refused_as_unbalanced(the_program(), run);
}

/// The public sums: an io-hash other than the run's is refused, and so is a
/// forced proof that blinds DeviceIoUnit's claimed sum (the blinding still
/// summing to zero, every constraint held).
#[test]
fn the_io_hash_is_bound() {
    let format = format();
    let program = the_program();
    let (honest, _) =
        prove::<P2>(&format, program, &blob(), &witness(1), MaskRng::Seeded(4)).expect("proves");
    let mut other = honest.clone();
    other.io[0] ^= 1;
    assert!(matches!(
        verify_device::<P2>(&format, program, &other),
        Err(Error::InteractionPow | Error::Logup)
    ));
    let blinded = forced(
        program,
        &mut run(&blob(), &witness(1)),
        |_, _| {},
        Checks {
            constraints: true,
            public_unblinded: false,
        },
    );
    assert!(matches!(
        verify_device::<P2>(&format, program, &blinded),
        Err(Error::Logup)
    ));
}

/// A tamper of DeviceBoundaryUnit's registers' rows: `edit` given each
/// register, its final value and its final timestamp.
fn at_the_halt(
    program: &DeviceProgram<<P2 as MerkleChannel>::H>,
    edit: impl Fn(usize, &mut u64, &mut u64),
) -> impl FnOnce(&mut vos_pvm_prover::masked::MaskedDeviceTrace) {
    use vos_pvm_prover::units::device_boundary::Column;
    let position = device_units_of_mask(program.active)
        .position(|unit| unit == device_unit::DEVICE_BOUNDARY)
        .expect("the boundary unit");
    move |trace| {
        let log_size = trace.log_sizes[position];
        let columns = trace.main_columns_mut().nth(position).expect("the unit");
        let at =
            |row| bit_reverse_index(coset_index_to_circle_domain_index(row, log_size), log_size);
        for row in 0..13 {
            let mut words = [Column::FinalValue, Column::FinalTs].map(|column| {
                (0..8).fold(0u64, |word, limb| {
                    let value = columns[column.offset() + limb].as_slice()[at(row)].0;
                    word | u64::from(value) << (8 * limb)
                })
            });
            let [value, ts] = &mut words;
            edit(row, value, ts);
            for (column, word) in [Column::FinalValue, Column::FinalTs].into_iter().zip(words) {
                for limb in 0..8 {
                    let byte = (word >> (8 * limb)) as u8;
                    columns[column.offset() + limb].as_mut_slice()[at(row)] =
                        BaseField::from(u32::from(byte));
                }
            }
        }
    }
}

/// The run's proof forced with `tamper`, the prover held to `checks`.
fn tampered(
    program: &DeviceProgram<<P2 as MerkleChannel>::H>,
    tamper: impl FnOnce(&mut vos_pvm_prover::masked::MaskedDeviceTrace),
    checks: Checks,
) -> Result<Proof<P2>, vos_pvm_device::Error> {
    prove_device_forced::<P2>(
        &format(),
        program,
        &mut run(&blob(), &witness(1)),
        MaskRng::Seeded(7),
        tamper,
        |_, _| {},
        checks,
    )
    .map(|(proof, _)| proof)
}

/// φ9..12 read at a timestamp before the halt, with the values they held
/// then (the run's last writes of them come earlier): their rows' final
/// timestamp is not the other registers', which `IsChained` refuses at the
/// prover's check; the forced proof is refused by its logup total first,
/// the register ledger's closing reads being at the halt.
#[test]
fn the_io_registers_read_before_the_halt_are_refused() {
    use vos_pvm_prover::units::device_boundary::IO_REGISTERS;
    let program = the_program();
    let earlier = || {
        at_the_halt(program, |register, _, ts| {
            if IO_REGISTERS.contains(&register) {
                *ts -= 1;
            }
        })
    };
    assert!(matches!(
        tampered(program, earlier(), Checks::ALL),
        Err(vos_pvm_device::Error::Unsatisfied)
    ));
    let proof = tampered(program, earlier(), UNCHECKED).expect("a forced proof");
    let outcome = verify_device::<P2>(&format(), program, &proof);
    assert!(matches!(outcome, Err(Error::Logup)), "{outcome:?}");
}

/// A register's final value other than its last write: every constraint
/// holds, and the register ledger, whose closing read takes the last
/// write's value, does not balance.
#[test]
fn a_final_value_other_than_the_last_write_is_refused() {
    let program = the_program();
    let other = at_the_halt(program, |register, value, _| {
        if register == 7 {
            *value ^= 1;
        }
    });
    let proof = tampered(program, other, Checks::ALL).expect("every constraint holds");
    let outcome = verify_device::<P2>(&format(), program, &proof);
    assert!(matches!(outcome, Err(Error::Logup)), "{outcome:?}");
}

/// Every register's final timestamp one below the halt's: `IsChained`
/// holds, and the halt the execution relation produces is not the one
/// consumed, nor are the registers' closing reads the ledger's.
#[test]
fn a_halt_one_below_the_runs_is_refused() {
    let program = the_program();
    let early = at_the_halt(program, |_, _, ts| *ts -= 1);
    let proof = tampered(program, early, Checks::ALL).expect("every constraint holds");
    let outcome = verify_device::<P2>(&format(), program, &proof);
    assert!(matches!(outcome, Err(Error::Logup)), "{outcome:?}");
}

/// The program is the transcript's: a proof verified against another
/// program's units mixed after the header, or another program's root, is
/// refused; the claimed sums and the io-hash read under the honest header
/// verify.
#[test]
fn the_program_is_mixed_into_the_transcript() {
    let format = format();
    let program = the_program();
    let (proof, _) =
        prove::<P2>(&format, program, &blob(), &witness(1), MaskRng::Seeded(5)).expect("proves");
    let verify_under = |header: &[u64]| {
        let (masked, layout) = device_format(&format, program, header).expect("the format");
        let public = device_public_values(&proof.io);
        let zero = |_: &Relations| SecureField::zero();
        let bound = |relations: &Relations, sums: &[SecureField]| {
            device_bound_sums(program.active, &proof.io, relations, sums)
        };
        let claim = Claim {
            log_sizes: &program.log_sizes,
            circuit: program.circuit,
            public: &public,
            public_sum: &zero,
            bound_sums: &bound,
            interaction_pow: proof.proof.interaction_pow,
            claimed_sums: &proof.proof.claimed_sums,
        };
        catch_unwind(AssertUnwindSafe(|| {
            verify_masked::<P2, DeviceComponents>(
                &masked,
                &claim,
                &layout,
                proof.proof.stark_proof.clone(),
            )
        }))
        .unwrap_or(Err(Error::Format))
    };
    verify_under(&program.header()).expect("the honest header");
    let header = program.header();
    let [tag, active, ref cpu @ ..] = header[..] else {
        panic!("a header is its tag, its units and its CPU's columns")
    };
    let mut other_units = header.clone();
    other_units[1] = active ^ 1 << device_unit::MUL;
    assert!(verify_under(&other_units).is_err());
    assert!(verify_under(&[tag]).is_err());
    if !cpu.is_empty() {
        let mut other_cpu = header.clone();
        other_cpu[2] ^= 1;
        assert!(verify_under(&other_cpu).is_err());
        assert!(verify_under(&[tag, active]).is_err());
    }
    let mut other = program.clone();
    other.circuit = install::<P2>(
        &format,
        &blob_with_other_data(),
        program.active,
        &program.log_sizes,
    )
    .expect("installs")
    .circuit;
    assert!(matches!(
        verify_device::<P2>(&format, &other, &proof),
        Err(Error::Circuit)
    ));
}

/// The kernel with other read-only data: another program of the same units
/// and sizes.
fn blob_with_other_data() -> Vec<u8> {
    let mut blob = blob();
    let program = vos_pvm_program::parse_standard_program(&blob).expect("standard");
    let at = blob
        .windows(program.ro_data.len())
        .position(|window| window == program.ro_data.as_slice())
        .expect("the read-only data in the blob");
    blob[at] ^= 1;
    blob
}

/// A tampered or malformed proof is refused, never a panic: a claimed sum,
/// a sample of each tree (a main, an interaction, a composition column, an
/// `R` column), a queried value of each, a salt's queried value, the
/// interaction PoW, the io-hash; and a part of its structure more or fewer.
#[test]
fn a_tampered_proof_is_refused() {
    let format = format();
    let program = the_program();
    let (honest, _) =
        prove::<P2>(&format, program, &blob(), &witness(1), MaskRng::Seeded(6)).expect("proves");
    let one = SecureField::one();
    let salts = format.masking.expect("masked").salt_columns;
    type Mutation<'a> = Box<dyn Fn(&mut Proof<P2>) + 'a>;
    let mutations: Vec<Mutation> = vec![
        Box::new(|p| p.proof.claimed_sums[0] += one),
        Box::new(|p| p.proof.interaction_pow ^= 1),
        Box::new(|p| p.proof.stark_proof.0.sampled_values[1][0][0] += one),
        Box::new(|p| p.proof.stark_proof.0.sampled_values[2][3][0] += one),
        Box::new(|p| p.proof.stark_proof.0.sampled_values[3][0][0] += one),
        Box::new(|p| p.proof.stark_proof.0.sampled_values[3][5][0] += one),
        Box::new(|p| p.proof.stark_proof.0.queried_values[1][2][0] += BaseField::one()),
        Box::new(|p| p.proof.stark_proof.0.queried_values[2][1][0] += BaseField::one()),
        Box::new(|p| p.proof.stark_proof.0.queried_values[3][0][0] += BaseField::one()),
        Box::new(move |p| {
            let tree = &mut p.proof.stark_proof.0.queried_values[1];
            let last = tree.len() - salts;
            tree[last][0] += BaseField::one();
        }),
        Box::new(|p| p.io[31] ^= 0x80),
        Box::new(|p| {
            p.proof.claimed_sums.pop();
        }),
        Box::new(|p| p.proof.claimed_sums.push(SecureField::zero())),
        Box::new(|p| {
            p.proof.stark_proof.0.commitments.pop();
        }),
        Box::new(|p| {
            p.proof.stark_proof.0.sampled_values[1].pop();
        }),
        Box::new(|p| p.proof.stark_proof.0.sampled_values[2][4].push(SecureField::zero())),
        Box::new(|p| {
            p.proof.stark_proof.0.queried_values[2].pop();
        }),
        Box::new(|p| {
            p.proof.stark_proof.0.queried_values[1][0].pop();
        }),
        Box::new(|p| {
            p.proof.stark_proof.0.decommitments[1].hash_witness.pop();
        }),
        Box::new(|p| {
            p.proof.stark_proof.0.fri_proof.inner_layers.pop();
        }),
        Box::new(|p| p.proof.stark_proof.0.config.fri_config.n_queries += 1),
    ];
    for (k, mutate) in mutations.iter().enumerate() {
        let mut proof = honest.clone();
        mutate(&mut proof);
        let outcome = catch_unwind(AssertUnwindSafe(|| verify::<P2>(&format, program, &proof)));
        assert!(matches!(outcome, Ok(Err(_))), "mutation {k}: {outcome:?}");
    }
}

/// The masked device set's public sum is DeviceIoUnit's alone.
#[test]
fn the_io_hash_is_the_one_public_sum() {
    let program = the_program();
    let layout = DeviceComponents::layout(program.shape(), &program.log_sizes).expect("laid out");
    let position = vos_pvm_prover::device::device_units_of_mask(program.active)
        .position(|unit| unit == device_unit::DEVICE_IO);
    assert_eq!(
        layout.public_sums(),
        position.into_iter().collect::<Vec<_>>()
    );
}

/// Masked acceptance at the device format's parameters, blowup 4 with 47
/// queries (`h = 256`, every unit at `2^10` rows at least), on Blake2s-M31; R1
/// in one attempt, within the `4·2 + 3q` rows a column reveals, two
/// witnesses under one program.
#[cfg(feature = "heavy-gates")]
#[test]
fn heavy_device_proofs_verify_at_the_device_parameters() {
    let (log_blowup, queries, log_mask_rows, floor) = (2, 47, 8, 10);
    let format = Format {
        params: vos_pvm_prover::format::FormatParams {
            log_blowup,
            ..small_format(ChannelKind::Blake2sM31, log_mask_rows, queries).params
        },
        ..small_format(ChannelKind::Blake2sM31, log_mask_rows, queries)
    };
    let program = program::<Blake2sM31MerkleChannel>(&format, &blob());
    assert!(program.log_sizes.iter().all(|&log_size| log_size >= floor));
    for seed in [1, 2] {
        let (proof, stats) = prove::<Blake2sM31MerkleChannel>(
            &format,
            &program,
            &blob(),
            &witness(seed),
            MaskRng::Seeded(seed),
        )
        .expect("proves");
        verify_device::<Blake2sM31MerkleChannel>(&format, &program, &proof).expect("verifies");
        assert_eq!(stats.attempts, 1);
        assert!(stats.revealed_rows <= 8 + 3 * queries, "{stats:?}");
        assert!(stats.revealed_rows <= 1 << log_mask_rows, "{stats:?}");
    }
}

/// A kernel shifting a word right by 3 and by 0 (`ShloRImm64`), the
/// results its io-hash's first two words: through MUL, so its device shape
/// holds MUL and no DIVREM.
fn shift_kernel() -> Vec<u8> {
    let mut asm = Assembler::new();
    asm.set_stack_pages(1);
    asm.load_imm_64(Reg::T0, 0x8123_4567_89ab_cdef);
    for (register, amount) in [(Reg::A2, 3u8), (Reg::A3, 0)] {
        // ShloRImm64: `register = T0 >> amount`, the destination in the
        // register byte's low nibble, the source in its high one.
        asm.emit_raw(152, true);
        asm.emit_raw(register as u8 | (Reg::T0 as u8) << 4, false);
        asm.emit_raw(amount, false);
    }
    for (register, word) in [Reg::A4, Reg::A5].into_iter().zip(IO) {
        asm.load_imm(register, word as i32);
    }
    asm.load_imm(Reg::T0, 0).jump_ind(Reg::RA, 0);
    asm.build()
}

/// A logical right shift's result other than its multiplication's high
/// word (its low word when the amount is 0) is refused on the device
/// shape: the shift by 3's result, and the shift by 0's, each changed in
/// the run and every later step's register file with it. The honest run's
/// shape holds MUL and no DIVREM.
#[test]
fn a_logical_right_shifts_forged_result_is_refused() {
    use vos_pvm_prover::device::device_unit::{DIVREM, MUL};
    let kernel = shift_kernel();
    let program = program_of(&kernel);
    assert_ne!(program.active & 1 << MUL, 0);
    assert_eq!(program.active & 1 << DIVREM, 0);
    let honest = || {
        vos_pvm_prover::kernel::trace_kernel(&kernel, &[], 10_000)
            .expect("halts")
            .run
            .expand()
    };
    prove_device::<P2>(&format(), &program, &mut honest(), MaskRng::Seeded(7))
        .expect("the honest run proves");
    for register in [Reg::A2 as usize, Reg::A3 as usize] {
        refused_as_a_broken_constraint(&program, || {
            let mut run = honest();
            let at = run
                .steps
                .iter()
                .position(|step| step.reg_write == Some(register))
                .expect("the shift's step");
            let forged = run.steps[at].regs_after[register] ^ 1 << 40;
            run.steps[at].regs_after[register] = forged;
            for step in &mut run.steps[at + 1..] {
                step.regs_before[register] = forged;
                step.regs_after[register] = forged;
            }
            run
        });
    }
}
