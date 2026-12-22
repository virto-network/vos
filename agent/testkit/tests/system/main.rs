//! The system chips (`agent/system-chips`, built by `just build-programs`)
//! in an agent on the agent kernel, held to their own rules: the
//! credential chip's tree, slots, ring, feed and open claims, and its
//! persons' devices; the ledger, `Payments`, paid from by its owners'
//! proofs; `Personal`, the personal agent's chip, call by call; and
//! `Homes`, the home's chip, with its pool's personal agents. The tests
//! fail, not skip, when the programs are missing.

mod credentials;
mod homes;
mod payments;
mod personal;
mod persons;

use vos_agent_abi::abi::Failure;
use vos_agent_abi::credentials::Digest;
use vos_agent_abi::ids::{AgentId, InstanceId, Principal};
use vos_agent_abi::result::{Outcome, Run};
use vos_agent_abi::{Decode, Encode, SpaceId};
use vos_testkit::World;
use vos_testkit::owner;
use vos_testkit::programs::{derived, program_derived};
use vos_wire::batch::Input;

const ALICE: Principal = Principal::Client([1; 32]);
const BOB: Principal = Principal::Client([2; 32]);

/// The agent of a [`home`].
const HOME: AgentId = AgentId(7);
const CREDENTIALS: InstanceId = InstanceId(9);
const PAYMENTS: InstanceId = InstanceId(2);
const POLL: InstanceId = InstanceId(3);
/// One role byte for both names: a principal holds one role, and `ALICE`
/// is the registrar and the operator.
const REGISTRAR: u8 = 1;
const OPERATOR: u8 = 1;
const SPACE: SpaceId = SpaceId([0x5a; 32]);

/// A world whose agent [`HOME`] holds, in [`SPACE`], the credential chip,
/// founded, its first member the owner digest `owner(99)`; the ledger;
/// and the poll: `ALICE` the registrar and the operator.
fn home() -> World {
    let mut world = World::new();
    let operator = [("operator", OPERATOR)];
    let mut home = world.agent(HOME);
    home.install_in(
        SPACE,
        CREDENTIALS,
        &program_derived("vos-credentials"),
        &[("registrar", REGISTRAR)],
    )
    .install_in(SPACE, POLL, &derived("poll"), &operator)
    .install_in(SPACE, PAYMENTS, &program_derived("vos-payments"), &operator)
    .grant(ALICE, REGISTRAR);
    ok(&home.call(ALICE, CREDENTIALS, "found", [0x42u8; 32]));
    ok(&home.call(ALICE, CREDENTIALS, "enroll", owner(99)));
    world
}

/// The proven call of `instance`'s `name` at [`HOME`] by the owner of
/// `digest`, its proof of the credential chip's `owner` kernel, alone in a
/// batch: its run.
fn owned(
    world: &mut World,
    digest: Digest,
    instance: InstanceId,
    name: &str,
    arguments: impl Encode,
) -> Run {
    let mut home = world.agent(HOME);
    let input = home.owned(CREDENTIALS, digest, instance, name, arguments);
    home.step(Input::Credentialed(Box::new(input)))
}

/// A run that ran to `Done`.
fn ok(run: &Run) {
    assert!(matches!(run.outcome, Outcome::Done(_)), "{:?}", run.outcome);
}

/// The chip's error a run failed with.
fn error<E: Decode>(run: &Run) -> E {
    match &run.outcome {
        Outcome::Failed {
            code: Failure::Handler,
            detail,
        } => E::decode_exact(detail).expect("the chip's error"),
        other => panic!("not a handler's failure: {other:?}"),
    }
}

/// A run that failed with `code`.
fn failed(run: &Run) -> Failure {
    match &run.outcome {
        Outcome::Failed { code, .. } => *code,
        other => panic!("not failed: {other:?}"),
    }
}
