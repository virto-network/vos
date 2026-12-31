//! The node this crate links, in the build it links it in: what a node
//! without proofs refuses, and a node with them does not. `vos-node`'s own
//! tests build it with them alone.

use std::net::{Ipv4Addr, SocketAddr};
use std::path::Path;

use vos_agent_abi::WindowClock;
use vos_agent_abi::ids::{InstanceId, MethodId};
use vos_node::client::{Target, credentialed};
use vos_node::{CallError, Config, DEVICE_FORMATS, Error, Node, Space, SpaceNode, wall_clock};
use vos_testkit::programs;
use vos_wire::defaults;
use vos_wire::ingress::{CredentialRefusal, Credentialed, Rejection, Response};

/// Whether this build's node checks proofs.
fn proofs() -> bool {
    !DEVICE_FORMATS.is_empty()
}

/// `just check-embed` tests the default build, and says so with
/// `VOS_EMBED_DEFAULT`.
#[test]
fn the_default_build_has_no_proofs() {
    if std::env::var_os("VOS_EMBED_DEFAULT").is_some() {
        assert!(!proofs());
    }
}

fn config() -> Config {
    let kernel = programs::program_package("vos-agent");
    Config::new(vos_pvm_compiler::link_elf_spi(&kernel).unwrap())
}

/// The space of the node at `dir` alone, founded.
fn founded(dir: &Path) -> Space {
    let node = Node::open(dir, config()).unwrap();
    let key = node.id().0;
    node.shutdown();
    let peer = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
    let contact = "quic://localhost".into();
    let space = Space::new(vec![SpaceNode {
        number: 1,
        key,
        peer,
        contact,
    }])
    .unwrap();
    let genesis = space
        .found(WindowClock::DEFAULT, wall_clock(), [7; 16])
        .unwrap();
    space.with_genesis(genesis).unwrap()
}

#[test]
fn a_device_format_the_node_does_not_check_is_refused_at_open() {
    let dir = tempfile::tempdir().unwrap();
    let mut config = config();
    config.device_formats = defaults::DEVICE_FORMATS.to_vec();
    match Node::open(dir.path(), config) {
        Ok(_) => assert!(proofs()),
        Err(error) => assert!(!proofs() && matches!(error, Error::Formats), "{error:?}"),
    }
}

/// The node's own refusal, which [`vos_embed`] makes before it.
#[test]
fn a_chip_with_a_device_kernel_is_refused_by_the_node() {
    let dir = tempfile::tempdir().unwrap();
    let node = Node::open(dir.path(), config()).unwrap();
    let agent = node.create_agent().unwrap();
    let device = programs::package("device");
    let installed = smol::block_on(node.install(agent, InstanceId(1), &device, Vec::new()));
    match installed {
        Ok(_) => assert!(proofs()),
        Err(CallError::Failed(why)) => {
            assert!(
                !proofs() && why.contains("checks no device proofs"),
                "{why}"
            );
        }
        Err(error) => panic!("{error:?}"),
    }
}

/// A proven call to an agent of a space: a node without proofs admits no
/// format, whatever else the call holds; one with them reads on, to the
/// method, which takes no proof.
#[test]
fn a_proven_call_is_refused_by_its_format() {
    let dir = tempfile::tempdir().unwrap();
    let mut config = config();
    config.space = Some(founded(dir.path()));
    let node = Node::open(dir.path(), config).unwrap();
    let agent = node.create_agent().unwrap();
    let counter = InstanceId(1);
    let installed = node.install(agent, counter, &programs::package("counter"), Vec::new());
    smol::block_on(installed).unwrap();
    let call = Credentialed {
        instance: counter,
        method: MethodId(1),
        arguments: Vec::new(),
        nonce: [1; 16],
        expires_ms: wall_clock() + 60_000,
        format: defaults::DEVICE_FORMATS[0].0,
        claim: vec![0; 32],
        proof: vec![0; 64],
    };
    let refusal = match proofs() {
        true => CredentialRefusal::Method,
        false => CredentialRefusal::Format,
    };
    assert_eq!(
        credentialed(&Target::local(&node), agent, &call).unwrap(),
        Response::Rejected(Rejection::Credential(refusal))
    );
}
