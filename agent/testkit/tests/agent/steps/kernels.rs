//! Kernels: an attestable method's, bound at install, derived from a
//! chip's ELF, and run on the arguments their witness input reads.

use super::*;
use vos_agent_abi::abi::cap::Target;
use vos_agent_abi::records::Kernel;
use vos_testkit::model::InstallError;
use vos_testkit::programs::derived;

/// A kernel runs alone: its machine maps no arguments, which reach it
/// through its witness input, and serves no host call. A store at the
/// standard argument window, which φ7 names, traps, and so does a host
/// call, in the agent as in the model.
#[test]
fn a_kernel_traps_at_its_argument_window_and_at_a_host_call() {
    use vos_pvm_program::{CodeBlob, StandardProgram, build_standard_program};
    let kernel = |code: Vec<u8>| {
        build_standard_program(&StandardProgram {
            ro_data: vec![],
            rw_data: vec![],
            heap_pages: 0,
            stack_size: 4096,
            code: CodeBlob {
                jump_table: vec![],
                code,
                bitmask: vec![1, 0, 1, 0],
            },
        })
        .unwrap()
    };
    let chips = Chips::load();
    let checksum = method(&chips.ledger, "checksum");
    let audit = chips.method(LEDGER, "audit");
    for (what, bad) in [
        // store_ind_u8 [φ7] = φ0, then return to the halt address.
        (
            "a store at the argument window",
            kernel(vec![120, 0x70, 50, 0]),
        ),
        // ecalli 9 (`machine`), then return to the halt address.
        ("a host call", kernel(vec![10, 9, 50, 0])),
    ] {
        let mut node = Node::new();
        let ledger = chips.ledger();
        node.installing(&ledger);
        let kernels = vec![Kernel {
            program: node.add(&bad),
            ..ledger.derivation().kernels[0].clone()
        }];
        ran_done(&node.install(0, ledger.kernels(kernels)));
        let mut kit = Model::new(AGENT);
        kit.install(
            LEDGER,
            &chips.ledger,
            &[(checksum, &bad)],
            &[("minter", MINTER)],
        )
        .unwrap();
        let mut sessions = Sessions::new();
        let result = node.batch(1, vec![sessions.request(ALICE, LEDGER, audit, vec![1u64])]);
        let trapped = Outcome::failed(Failure::Trapped);
        assert_eq!(ran(&result.steps[0]).outcome, trapped, "{what}");
        kit.batch(1, [0; 32]);
        let expected = kit.command(ALICE, LEDGER, audit, &vec![1u64].encode());
        assert_eq!(ran(&result.steps[0]).outcome, expected.outcome, "{what}");
    }
}

/// An install binds each kernel to an attestable method: exactly one for
/// each, and none that names another method; a workflow needs none, as it
/// runs in the chip's program. A role a method names needs its byte. In
/// the agent as in the model, which names each refusal. Its record keeps
/// the derivation, which the install answers.
#[test]
fn an_install_binds_each_kernel_to_an_attestable_method_and_maps_its_roles() {
    let chips = Chips::load();
    let mut node = Node::new();
    let mut kit = Model::new(AGENT);
    let ledger = chips.ledger();
    node.installing(&ledger);
    let derivation = ledger.derivation().clone();
    let checksum = derivation.kernels[0].clone();
    let (mint, tally) = (chips.method(LEDGER, "mint"), chips.method(LEDGER, "tally"));
    let bound = |method| Kernel {
        method,
        ..checksum.clone()
    };
    let minter: &[(&str, u8)] = &[("minter", MINTER)];
    let cases = [
        (vec![], minter, Err(InstallError::Unbound(checksum.method))),
        (
            vec![checksum.clone(), bound(mint)],
            minter,
            Err(InstallError::Unmatched(mint)),
        ),
        (
            vec![checksum.clone(), bound(tally)],
            minter,
            Err(InstallError::Unmatched(tally)),
        ),
        (
            vec![checksum.clone(), checksum.clone()],
            minter,
            Err(InstallError::Duplicate(checksum.method)),
        ),
        (
            vec![checksum.clone()],
            &[],
            Err(InstallError::UnmappedRole(b"minter".to_vec())),
        ),
        (vec![checksum.clone()], minter, Ok(())),
    ];
    let inputs = cases
        .iter()
        .map(|(kernels, roles, _)| ledger.clone().kernels(kernels.clone()).roles(roles).input())
        .collect();
    let result = node.batch(0, inputs);
    for (index, ((kernels, roles, refusal), step)) in cases.iter().zip(&result.steps).enumerate() {
        let kernels: Vec<(MethodId, &[u8])> = kernels
            .iter()
            .map(|kernel| (kernel.method, chips.checksum.as_slice()))
            .collect();
        assert_eq!(
            kit.install(LEDGER, &chips.ledger, &kernels, roles),
            *refusal,
            "install {index}"
        );
        match refusal {
            Ok(()) => assert_eq!(ran(step).outcome, Outcome::Done(derivation.encode())),
            Err(_) => assert_eq!(failed(step), Failure::Unknown, "install {index}"),
        }
    }
    let installed: vos_agent_abi::records::Installed =
        node.value(&keys::installed(LEDGER)).expect("installed");
    assert_eq!(installed.derivation, derivation);
}

/// Kernels derived from a chip's ELF run in the agent as in the model,
/// on every host and for every target: a precompile and its fallback's
/// constants, a switch table and calls through a vtable, each its own
/// kernel, within its method's gas limit for JAM.
#[test]
fn derived_kernels_run_in_the_agent() {
    let derived = derived("kernels");
    let instance = InstanceId(9);
    let kernels: Vec<(MethodId, &[u8])> = derived
        .kernels
        .iter()
        .map(|(method, kernel)| (MethodId(*method), kernel.as_slice()))
        .collect();
    let check = method(&derived.chip, "check");
    let hosts = || [Node::new(), Node::jam(true)];
    for (target, mut node) in hosts()
        .map(|node| (Target::Vos, node))
        .into_iter()
        .chain(hosts().map(|node| (Target::Jam, node)))
    {
        ran_done(&node.install(0, Install::derived(instance, &derived).target(target)));
        let mut kit = Model::new(AGENT);
        kit.install_for(target, instance, &derived.chip, &kernels, &[])
            .unwrap();
        let mut sessions = Sessions::new();
        let values = vec![1u64, 2, 3, 40];
        let result = node.batch(
            1,
            vec![sessions.request(ALICE, instance, check, values.clone())],
        );
        kit.batch(1, [0; 32]);
        let expected = kit.command(ALICE, instance, check, &values.encode());
        let run = ran(&result.steps[0]);
        assert!(matches!(run.outcome, Outcome::Done(_)), "{:?}", run.outcome);
        assert_eq!(run.outcome, expected.outcome);
        assert_eq!(run.attests, expected.attests);
        assert_eq!(run.gas_used, expected.gas_used);
    }
}

/// The witness input of a kernel a node runs is its arguments' encoding and
/// no more: one with a byte left over traps, whether the method states its
/// output alone or public arguments too.
#[test]
fn a_nodes_kernel_traps_on_input_left_over() {
    use vos_testkit::model::run_kernel;
    use vos_testkit::programs::kernel;
    const LIMIT: u64 = 1 << 32;
    let cases = [
        ("ledger", "checksum", vec![1u64, 2].encode()),
        ("reader", "ordered", (1u8, 2u16, 3u32).encode()),
    ];
    for (chip, method, mut input) in cases {
        let kernel = kernel(chip, method);
        assert!(run_kernel(&kernel, &input, LIMIT).is_ok(), "{method}");
        input.push(0);
        let over = run_kernel(&kernel, &input, LIMIT).err();
        assert_eq!(over, Some(Failure::Trapped), "{method}");
    }
}

/// No node attests a device kernel's method: the agent refuses the attest
/// before the kernel runs, as the model does, though the install binds the
/// kernel. The device chip's `login` guard needs the credential chip,
/// installed first.
#[test]
fn a_device_kernels_method_is_never_attested() {
    let derived = derived("device");
    let instance = InstanceId(9);
    let kernels: Vec<(MethodId, &[u8])> = derived
        .kernels
        .iter()
        .map(|(method, kernel)| (MethodId(*method), kernel.as_slice()))
        .collect();
    let auth = method(&derived.chip, "auth");
    let attest_raw = method(&derived.chip, "attest_raw");
    let mut node = Node::new();
    let credentials = vos_testkit::programs::program_derived("vos-credentials");
    let installs = vec![
        node.installing(&Install::derived(InstanceId(8), &credentials).roles(&[("registrar", 1)])),
        node.installing(&Install::derived(instance, &derived)),
    ];
    for step in &node.batch(0, installs).steps {
        ran_done(step);
    }
    let mut kit = Model::new(AGENT);
    kit.install_for(Target::Vos, instance, &derived.chip, &kernels, &[])
        .unwrap();
    let (input, _) = vos_testkit::model::device_auth_input();
    let arguments = (auth.0, input);
    let mut sessions = Sessions::new();
    let result = node.batch(
        1,
        vec![sessions.request(ALICE, instance, attest_raw, arguments.clone())],
    );
    assert_eq!(failed(&result.steps[0]), Failure::Unknown);
    kit.batch(1, [0; 32]);
    let expected = kit.command(ALICE, instance, attest_raw, &arguments.encode());
    assert_eq!(ran(&result.steps[0]).outcome, expected.outcome);
}
