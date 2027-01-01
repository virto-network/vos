//! Refine: a batch's inputs as steps, each a chip invocation served
//! against overlays of this refine's writes, or a workflow's step; or a
//! query on applied state; or a merge, a device's call with no log
//! ([`merge`]). On JAM, a batch comes as a package with the witness of the
//! state it touches ([`jam`]).

mod admin;
mod base;
mod batch;
mod closes;
mod credentialed;
mod inputs;
mod installed;
mod invocation;
mod jam;
mod merge;
mod sessions;
mod snapshots;
mod workflows;

use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::mem::ManuallyDrop;

use vos_agent_abi::abi::Kind;
use vos_agent_abi::ids::{AgentId, InstanceId, MethodId, Principal};
use vos_agent_abi::jam::RefineArgs;
use vos_agent_abi::result::Outcome;
use vos_agent_abi::{Decode, Encode};
use vos_wire::batch::{Query, Work};

use base::{Base, Source};
use batch::run_batch;
use invocation::Invocation;

type Overlay = BTreeMap<Vec<u8>, Option<Vec<u8>>>;

/// A call of an instance's method: a request's, a message's, a query's, a
/// nested call's, or a workflow's, of its method by its owner. Its
/// arguments are what [`vos_agent_abi::abi::Op::Input`] copies out: for a
/// workflow's step, the step's input.
#[derive(Clone, Copy)]
struct Call<'a> {
    caller: &'a Principal,
    instance: InstanceId,
    method: MethodId,
    arguments: &'a [u8],
}

/// The output of a refine of `arguments`. What it read and kept is not freed
/// at the end: the program ends with it, and its heap with the program.
pub fn run(arguments: &[u8]) -> Vec<u8> {
    let arguments = RefineArgs::decode(arguments).expect("refine arguments");
    let (work, _) = Work::decode(&arguments.payload).expect("a work item");
    let agent = AgentId(arguments.service as u32);
    match work {
        Work::Batch(batch) => {
            let base = Base::new(agent, Source::Node, batch.time, batch.seed, batch.budget);
            let mut base = ManuallyDrop::new(base);
            let result = run_batch(&mut base, batch);
            result.finish(base.section.take())
        }
        Work::Query(query) => run_query(agent, query).encode(),
        Work::Package(package) => jam::run(agent, package),
        Work::Merge(call) => merge::run(agent, call),
    }
}

fn run_query(agent: AgentId, query: Query) -> Outcome {
    // One invocation, within its handler's limit: nothing to dispatch.
    let base = Base::new(agent, Source::Node, query.time, query.seed, u64::MAX);
    let base = ManuallyDrop::new(base);
    let mut invocation = ManuallyDrop::new(Invocation::new(&base, 0, Kind::Query));
    invocation.top(Call {
        caller: &query.caller,
        instance: query.instance,
        method: query.method,
        arguments: &query.arguments,
    })
}
