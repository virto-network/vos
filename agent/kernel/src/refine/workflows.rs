//! Workflows: their table and their steps.
//!
//! A workflow's record (`keys::workflow`) holds its program, its
//! instance's chip program, which routes its method, its owner, state and
//! snapshot ([`super::snapshots`]). A workflow that has not ended pins its
//! program and counts toward the agent's live workflows; every
//! workflow has exactly one row in the due index, at its next step's time,
//! or once ended at its collection's.
//!
//! The rows are the agent's own: one that does not decode, or a page that
//! does not match its hash, is data the agent lost, and the refine stops
//! ([`lost`]) rather than charge the workflow or its owner with it.

use alloc::vec::Vec;

use vos_agent_abi::abi::{AttestError, Failure, Kind, cap};
use vos_agent_abi::ids::{AgentId, InstanceId, MethodId, Principal, RequestId, WorkflowId};
use vos_agent_abi::keys::{self, Due};
use vos_agent_abi::message::{Answer, Await};
use vos_agent_abi::records::{Snapshot, Workflow, WorkflowState};
use vos_agent_abi::result::{Attested, InputRef, Outcome, Outgoing, Page, Run};
use vos_agent_abi::{Decode, Encode};
use vos_pvm_program::REGISTER_COUNT;
use vos_wire::{defaults, reserves};

use super::base::Base;
use super::batch::{Batched, Stepped};
use super::inputs::{consumed, split_writes};
use super::invocation::{Ended, Invocation, Pause, Share};
use super::snapshots::{Captured, capture, restore};
use super::{Call, Overlay};
use crate::host::lost;
use crate::machines;

/// A workflow's record as this refine sees it.
fn record(base: &Base, id: WorkflowId) -> Option<Workflow> {
    let Ok(bytes) = base.read(&keys::workflow(id)) else {
        lost("a workflow's record");
    };
    let bytes = bytes?;
    match Workflow::decode(&bytes) {
        Ok((workflow, _)) if workflow.format == Workflow::FORMAT => Some(workflow),
        _ => lost("a workflow's record"),
    }
}

/// [`record`], paid first by its stored length, its format byte included,
/// as an installed record is: with the bytes paid, which a step's keep
/// counts ([`kept`]); out of gas when the meter cannot pay it.
fn paid(base: &Base, id: WorkflowId) -> Result<Option<(Workflow, u64)>, Failure> {
    let key = keys::workflow(id);
    let len = match base.earlier.get(&key) {
        Some(value) => value.as_ref().map_or(0, |value| value.len() + 1),
        None => base.stored_len(&key).unwrap_or(0),
    } as u64;
    if !base.meter.take(reserves::RECORD_BYTE * len) {
        return Err(Failure::OutOfGas);
    }
    Ok(record(base, id).map(|workflow| (workflow, len)))
}

/// The workflow a reply from `from` resumes, with its record's stored
/// length: the one awaiting it, at the await it names, before its
/// deadline. A reply for an await that is gone or past, or from another
/// agent, resumes none, and is consumed and dropped: the deadline's step
/// answers the await.
pub(crate) fn resumed(
    base: &Base,
    from: AgentId,
    awaiting: &Await,
) -> Result<Option<(Workflow, u64)>, Failure> {
    Ok(paid(base, awaiting.workflow)?.filter(|(workflow, _)| {
        matches!(workflow.state, WorkflowState::Awaiting { agent, counter, deadline }
            if agent == from && counter == awaiting.counter && base.time < deadline)
    }))
}

/// The workflow a read at window `window`'s cut, `request`, resumes, with
/// its record's stored length: the one awaiting that read, before its
/// deadline. A read it no longer awaits resumes none, and is consumed and
/// dropped.
pub(crate) fn attesting(
    base: &Base,
    window: u64,
    request: &RequestId,
) -> Result<Option<(Workflow, u64)>, Failure> {
    Ok(paid(base, request.workflow)?.filter(|(workflow, _)| {
        matches!(workflow.state, WorkflowState::Attesting { counter, window: at, deadline, .. }
            if counter == request.awaits && at == window && base.time < deadline)
    }))
}

/// What a workflow's step resumes with.
pub(crate) enum Resume {
    /// The input its machine resumes with: its arguments, an answer, or
    /// nothing.
    Input(Vec<u8>),
    /// Its read at a window's cut served, its rows' encoding, or `None`
    /// unserved: the kernel runs on them first, and the machine resumes
    /// with its answer ([`Attested`]).
    Served(Option<Vec<u8>>),
}

/// What the agent keeps of the meter for a step of `workflow`, and takes
/// for it, beside its gas limit: its own work, arming every page the
/// program may write, and restoring every page it holds. Each page the step
/// writes is taken before it opens ([`reserves::WRITTEN_PAGE`]). `None`
/// when the step could never run in a batch of this budget: behind a
/// sweep, its record of `bytes` read, with room for a page past what a
/// sweep's due steps leave the batch's inputs ([`Floor`]).
pub(crate) fn kept(base: &Base, workflow: &Workflow, bytes: u64) -> Option<(u64, u64)> {
    let held = workflow
        .snapshot
        .as_ref()
        .map_or(0, |snapshot| snapshot.pages.len());
    let reserve = reserves::WORKFLOW_RESERVE
        + u64::from(workflow.writable) * reserves::ARM_PAGE
        + held as u64 * reserves::RESTORED_PAGE;
    let whole = reserve
        + workflow.gas
        + reserves::FINISH_RESERVE
        + reserves::SWEEP_RESERVE
        + reserves::RECORD_BYTE * bytes
        + 2 * reserves::WRITTEN_PAGE;
    (whole <= base.budget).then_some((reserve, workflow.gas))
}

/// What a sweep's due steps leave the batch's inputs, from the batch alone.
/// With no input beside the sweep, nothing. Beside inputs, the first row's
/// step, the head, runs whenever the batch can hold it, so the due index
/// always moves; from it on, the meter keeps half of what the batch had
/// past the head's own keep for the inputs, below the head's pages and
/// every later due step. A due step that cannot run above it waits, and
/// the sweep's rows after it with it, for the next sweep.
pub(crate) enum Floor {
    None,
    Head,
    At(u64),
}

impl Floor {
    pub(crate) fn new(with_inputs: bool) -> Self {
        if with_inputs {
            Floor::Head
        } else {
            Floor::None
        }
    }

    /// The floor now: none before the head's step.
    fn now(&self) -> u64 {
        match self {
            Floor::At(floor) => *floor,
            Floor::None | Floor::Head => 0,
        }
    }

    /// The floor for a step keeping `keep`, with `left` of the meter: the
    /// head's fixes it.
    fn of(&mut self, left: u64, keep: u64) -> u64 {
        if let Floor::Head = self {
            // A head that does not fit leaves `At(0)`: it waits, and the
            // sweep's later rows with it, so no step reads that floor.
            *self = Floor::At(left.saturating_sub(keep) / 2);
        }
        self.now()
    }
}

/// Whether `method` of `instance` is a workflow, which a request or a
/// call starts instead of running.
pub(crate) fn is_start(base: &Base, instance: InstanceId, method: MethodId) -> bool {
    matches!(
        base.installed(instance),
        Ok(Some(installed)) if installed
            .schema
            .method(method)
            .is_some_and(|schema| schema.kind == Kind::Workflow)
    )
}

/// A count the agent keeps under `key`, 0 when absent.
fn count(base: &Base, key: &[u8]) -> u64 {
    match base.read(key) {
        Ok(None) => 0,
        Ok(Some(bytes)) => u64::decode_exact(&bytes).unwrap_or_else(|| lost("a workflows' count")),
        Err(_) => lost("a workflows' count"),
    }
}

/// Set a count, its row gone at 0.
fn set_count(rows: &mut Overlay, key: Vec<u8>, count: u64) {
    rows.insert(key, (count > 0).then(|| count.encode()));
}

/// File workflow `id`'s row in the due index at `at`.
fn file_due(rows: &mut Overlay, id: WorkflowId, at: u64) {
    rows.insert(keys::due(at, Due::Workflow(id)), Some(Vec::new()));
}

/// Take workflow `id`'s row at `at` out of the due index.
fn unfile_due(rows: &mut Overlay, id: WorkflowId, at: u64) {
    rows.insert(keys::due(at, Due::Workflow(id)), None);
}

/// Move `workflow`'s row in the due index to `at`.
fn move_due(rows: &mut Overlay, id: WorkflowId, workflow: &mut Workflow, at: u64) {
    if workflow.due != at {
        unfile_due(rows, id, workflow.due);
        file_due(rows, id, at);
        workflow.due = at;
    }
}

/// A request's or a call's start of a workflow, `call`'s method by its
/// caller, its owner: the workflow recorded, due at once, its program
/// pinned, and the step answered `Started` with its id; or failed, as a
/// handler's step that could not run fails.
pub(crate) fn start(base: &Base, input: InputRef, call: Call) -> (Run, Option<WorkflowId>) {
    match started(base, call) {
        Ok((id, rows)) => {
            let mut run = consumed(input, Outcome::Started(id));
            run.writes = split_writes(rows).0;
            (run, Some(id))
        }
        Err(code) => (consumed(input, Outcome::failed(code)), None),
    }
}

fn started(base: &Base, call: Call) -> Result<(WorkflowId, Overlay), Failure> {
    let Call {
        caller,
        instance,
        method,
        arguments,
    } = call;
    if arguments.len() > cap::REQUEST {
        return Err(Failure::Cap);
    }
    let installed = base.installed(instance)?.ok_or(Failure::Unknown)?;
    let schema = installed.schema.method(method).ok_or(Failure::Unknown)?;
    if let Some(role) = &schema.role {
        let required = installed.role(role).expect("checked at install");
        if base.role(caller)? != Some(required) {
            return Err(Failure::Forbidden);
        }
    }
    if schema.kind != Kind::Workflow {
        return Err(Failure::Unknown);
    }
    let program = installed.program();
    let header = machines::pinned_header(&program.0).ok_or(Failure::Unloadable)?;
    let writable = machines::writable_pages(&header).ok_or(Failure::Unloadable)?
        + u64::from(installed.derivation.heap);
    if writable > installed.target.limits().workflow_pages as u64 {
        return Err(Failure::Cap);
    }
    let live = count(base, &keys::live_workflows());
    if live >= defaults::MAX_WORKFLOWS {
        return Err(Failure::Cap);
    }
    let id = WorkflowId(count(base, &keys::next_workflow()));
    let pins = count(base, &keys::workflow_pins(&program));
    let workflow = Workflow {
        format: Workflow::FORMAT,
        program,
        instance,
        method,
        owner: *caller,
        gas: schema.gas_limit(),
        writable: writable as u32,
        awaits: 0,
        due: base.time,
        waiter: None,
        state: WorkflowState::Ready(arguments.to_vec()),
        snapshot: None,
        target: installed.target,
        stored: base.time,
    };
    let mut rows = Overlay::new();
    set_count(&mut rows, keys::next_workflow(), id.0 + 1);
    set_count(&mut rows, keys::live_workflows(), live + 1);
    set_count(&mut rows, keys::workflow_pins(&program), pins + 1);
    file_due(&mut rows, id, workflow.due);
    rows.insert(keys::workflow(id), Some(workflow.encode()));
    Ok((id, rows))
}

/// The step of workflow `id` due in this batch by its row at `at`, run if
/// the meter keeps what it needs above the inputs' `floor`: its first, a
/// deadline's or a timer's, a preempted step's continuation, or its
/// collection. False when it waits, its row due still, for a later batch,
/// as the sweep's rows after it do. A row whose workflow is gone, or whose
/// record lies elsewhere, is deleted.
pub(crate) fn due(
    base: &mut Base,
    batched: &mut Batched,
    at: u64,
    id: WorkflowId,
    floor: &mut Floor,
) -> bool {
    let quick = reserves::INPUT_RESERVE + reserves::FINISH_RESERVE;
    if !base.meter.try_keep(quick + floor.now()) {
        return false;
    }
    let Ok(read) = paid(base, id) else {
        base.meter.clear_overrun();
        return false;
    };
    // Keep `keep` above the floor, or wait.
    let keeps = |base: &Base, floor: &mut Floor, keep: u64| {
        let floor = floor.of(base.meter.left(), keep);
        base.meter.try_keep(keep + floor).then_some(floor)
    };
    let input = InputRef::Due { workflow: id };
    let (stepped, reserve, handler) = match read {
        Some((workflow, bytes)) if workflow.due == at => match &workflow.state {
            WorkflowState::Ended(_) => {
                if keeps(base, floor, quick).is_none() {
                    return false;
                }
                let run = collect(input, id, &workflow);
                (Stepped::ran(run), reserves::INPUT_RESERVE, false)
            }
            state => {
                let resume = match state {
                    WorkflowState::Ready(input) | WorkflowState::Preempted(input) => input.clone(),
                    WorkflowState::Awaiting { .. } => Answer::failed(Failure::TimedOut).encode(),
                    WorkflowState::Attesting { .. } => {
                        Attested::Failed(AttestError::NotClosed).encode()
                    }
                    _ => Vec::new(),
                };
                let resume = Resume::Input(resume);
                let kept = kept(base, &workflow, bytes);
                let (keep, reserve, handler) = match kept {
                    Some((reserve, limit)) => {
                        (reserve + limit + reserves::FINISH_RESERVE, reserve, true)
                    }
                    None => (quick, reserves::INPUT_RESERVE, false),
                };
                let Some(floor) = keeps(base, floor, keep) else {
                    return false;
                };
                let index = batched.result.count();
                let stepped = resume_step(base, index, input, id, workflow, resume, kept, floor);
                (stepped, reserve, handler)
            }
        },
        // An orphan, or a row the record has moved from.
        _ => {
            if keeps(base, floor, quick).is_none() {
                return false;
            }
            let mut run = consumed(input, Outcome::Done(Vec::new()));
            let mut rows = Overlay::new();
            unfile_due(&mut rows, id, at);
            run.writes = split_writes(rows).0;
            (Stepped::ran(run), reserves::INPUT_RESERVE, false)
        }
    };
    batched.take(base, stepped, reserve, handler).is_some()
}

/// An ended workflow's collection, once its result has been kept long
/// enough: its record and its row in the due index go.
fn collect(input: InputRef, id: WorkflowId, workflow: &Workflow) -> Run {
    let mut run = consumed(input, Outcome::Done(Vec::new()));
    let mut rows = Overlay::new();
    unfile_due(&mut rows, id, workflow.due);
    rows.insert(keys::workflow(id), None);
    run.writes = split_writes(rows).0;
    run
}

/// A wait from agent `from` for the result of workflow `id`, at its await
/// `awaiting`: answered with the result once the workflow ends, at once if
/// it has; only its owner may wait, any other is answered `Unknown`.
pub(crate) fn wait(
    base: &Base,
    input: InputRef,
    from: AgentId,
    id: WorkflowId,
    awaiting: Await,
) -> Run {
    let mut run = consumed(input, Outcome::Done(Vec::new()));
    let answer = match paid(base, id) {
        Ok(Some((mut workflow, _))) if workflow.owner == Principal::Agent(from) => {
            match &workflow.state {
                WorkflowState::Ended(outcome) => Some(outcome.clone().into()),
                _ => {
                    workflow.waiter = Some(awaiting);
                    run.writes.push(vos_agent_abi::result::Write {
                        key: keys::workflow(id),
                        value: Some(workflow.encode()),
                    });
                    None
                }
            }
        }
        Ok(_) => Some(Answer::failed(Failure::Unknown)),
        // The meter could not pay the record: as an overrun, the wait
        // waits behind a step that ran a handler, or fails alone.
        Err(code) => {
            run.outcome = Outcome::failed(code);
            Some(Answer::failed(code))
        }
    };
    if let Some(answer) = answer {
        run.messages.push(Outgoing::reply(from, awaiting, answer));
    }
    run
}

/// How a workflow's step left it.
enum Left {
    /// Paused, its machine captured.
    Paused {
        pause: Pause,
        captured: Captured,
        counter: u32,
        registers: [u64; REGISTER_COUNT],
    },
    /// Ended with its result, or its own error.
    Ended(Outcome),
    /// Failed: it trapped, ran out of gas or passed a cap.
    Failed(Failure),
}

/// A step of workflow `id` resumed by `input`, with `resume`, on what the
/// meter `kept` for it ([`kept`]), and `floor` below it for the batch's
/// inputs: run, or, when it could never run in a batch of this budget,
/// failed at once with [`Failure::Cap`].
#[allow(clippy::too_many_arguments)]
pub(crate) fn resume_step(
    base: &Base,
    index: u32,
    input: InputRef,
    id: WorkflowId,
    workflow: Workflow,
    resume: Resume,
    kept: Option<(u64, u64)>,
    floor: u64,
) -> Stepped {
    match kept {
        Some((reserve, limit)) => {
            let share = Share::new(reserve + floor, limit);
            step(base, index, input, id, workflow, resume, share)
        }
        None => unfit(base, input, id, workflow),
    }
}

/// Fail a workflow whose step could never run in a batch of this budget.
fn unfit(base: &Base, input: InputRef, id: WorkflowId, mut workflow: Workflow) -> Stepped {
    let outcome = Outcome::failed(Failure::Cap);
    let mut run = consumed(input, outcome.clone());
    let mut rows = Overlay::new();
    drop_request(id, &workflow, &mut rows);
    run.pages = end(base, id, &mut workflow, outcome, &mut rows, &mut run);
    run.writes = split_writes(rows).0;
    Stepped::ran(run)
}

/// The request of workflow `id`'s read at a cut, if it awaits one, gone:
/// whatever its step does next, the read is answered.
fn drop_request(id: WorkflowId, workflow: &Workflow, rows: &mut Overlay) {
    if let WorkflowState::Attesting {
        counter, window, ..
    } = workflow.state
    {
        let request = RequestId {
            workflow: id,
            awaits: counter,
        };
        rows.insert(keys::request(window, request), None);
    }
}

/// Restore workflow `id`'s machine, run it through its step with `resume`
/// as its input, `spent` of its share already spent on its read at a cut,
/// and capture it if it paused. Its first step enters the
/// chip program at its start, as a handler does: the method in φ7, the
/// workflow's kind in φ8 and its arguments' length in φ9. A machine resumed
/// from a pause has the input's length in φ7; one preempted resumes as it
/// was, its unserved call first.
fn run(
    base: &Base,
    invocation: &mut Invocation,
    id: WorkflowId,
    workflow: &Workflow,
    resume: &[u8],
    share: &mut Share,
    spent: u64,
) -> Left {
    // Past what its target keeps of its pages, it ends without them.
    if workflow
        .pages_expire()
        .is_some_and(|expire| base.time >= expire)
    {
        return Left::Failed(Failure::Expired);
    }
    let (mut machine, header) = match restore(base, id, workflow) {
        Ok(restored) => restored,
        Err(code) => return Left::Failed(code),
    };
    match (&workflow.snapshot, &workflow.state) {
        (None, _) => {
            machine.set_register(7, u64::from(workflow.method.0));
            machine.set_register(8, u64::from(Kind::Workflow.index()));
            machine.set_register(9, resume.len() as u64);
        }
        (Some(_), WorkflowState::Preempted(_)) => {}
        (Some(_), _) => {
            machine.set_register(7, resume.len() as u64);
            machine.set_register(8, 0);
        }
    }
    let snapshot = workflow.snapshot.as_ref();
    let pending = snapshot.and_then(|snapshot| snapshot.pending);
    // Where the machine resumed, against which an idle preemption is
    // judged.
    let resumed = machine.registers();
    let resumed_at = snapshot.map_or(0, |snapshot| snapshot.counter);
    let call = Call {
        caller: &workflow.owner,
        instance: workflow.instance,
        method: workflow.method,
        arguments: resume,
    };
    let ended = invocation.workflow(&mut machine, call, share, pending, spent);
    match ended {
        Ok(Ended::Paused(pause)) => {
            let held = snapshot.map_or(&[][..], |snapshot| &snapshot.pages);
            let limits = workflow.target.limits();
            match capture(base, &machine, limits, &workflow.program, &header, id, held) {
                Ok(captured) => {
                    let registers = machine.registers();
                    let counter = machine.expunge() as u32;
                    // Out of gas with nothing served or written, and its
                    // registers and counter where they were: it could not
                    // move.
                    if let Pause::Preempted { idle: true, .. } = pause
                        && registers == resumed
                        && counter == resumed_at
                    {
                        base.section.borrow_mut().drop_running();
                        return Left::Failed(Failure::OutOfGas);
                    }
                    Left::Paused {
                        pause,
                        captured,
                        registers,
                        counter,
                    }
                }
                Err(code) => Left::Failed(code),
            }
        }
        Ok(Ended::Replied(result)) => Left::Ended(Outcome::Done(result)),
        Ok(Ended::Failed(detail)) => Left::Ended(Outcome::Failed {
            code: Failure::Handler,
            detail,
        }),
        Ok(Ended::Forbidden) => unreachable!("a workflow is never refused"),
        Err(code) => Left::Failed(code),
    }
}

/// A step of workflow `id`, resumed by `input` with `resume`: its read at a
/// cut's kernel run first, when served, then its machine restored, run on
/// its `share` until it pauses, is preempted, ends or fails, and captured.
/// The request of a read it awaited goes.
///
/// Its calls' effects, its messages and its snapshot commit together; a
/// preempted step's are its earlier units', as its last unit made none. A
/// step that traps, runs out of gas or exceeds a cap fails the workflow:
/// its effects are discarded, its input is still consumed, and the
/// workflow ends as failed, its pin and pages gone and its owner told. A
/// workflow that returns its error ends so too, as a handler's error
/// discards its step's effects.
fn step(
    base: &Base,
    index: u32,
    input: InputRef,
    id: WorkflowId,
    mut workflow: Workflow,
    resume: Resume,
    mut share: Share,
) -> Stepped {
    let mut invocation = Invocation::new(base, index, Kind::Workflow);
    invocation.limits = workflow.target.limits();
    invocation.awaits = Some(Await {
        workflow: id,
        counter: workflow.awaits,
    });
    let (resume, spent) = match (resume, &workflow.state) {
        (
            Resume::Served(served),
            WorkflowState::Attesting {
                counter,
                window,
                method,
                arguments,
                ..
            },
        ) => {
            let request = RequestId {
                workflow: id,
                awaits: *counter,
            };
            let call = (*window, *method, arguments.as_slice());
            let limit = share.limit();
            let (answer, spent) =
                invocation.at_cut(workflow.instance, request, call, served, limit);
            (answer.encode(), spent)
        }
        (Resume::Served(_), _) => unreachable!("served a workflow that reads at no cut"),
        (Resume::Input(input), _) => (input, 0),
    };
    let left = run(
        base,
        &mut invocation,
        id,
        &workflow,
        &resume,
        &mut share,
        spent,
    );
    let mut run = consumed(input, Outcome::Done(Vec::new()));
    run.instances = core::mem::take(&mut invocation.instances);
    run.gas_used = invocation.gas_used;
    let mut rows = Overlay::new();
    drop_request(id, &workflow, &mut rows);
    let mut stored = Vec::new();
    // The step's effects, kept when it paused or ended with its result.
    let keep_effects = |invocation: Invocation, rows: &mut Overlay, run: &mut Run| {
        let Invocation {
            mut frames,
            messages,
            attests,
            ..
        } = invocation;
        rows.extend(frames.pop().expect("the step overlay"));
        run.messages = messages;
        run.attests = attests;
    };
    match left {
        Left::Paused {
            pause,
            captured,
            counter,
            registers,
        } => {
            keep_effects(invocation, &mut rows, &mut run);
            if let Pause::Await { .. } | Pause::Attesting(_) = pause {
                workflow.awaits += 1;
            }
            move_due(&mut rows, id, &mut workflow, pause.due(base.time));
            let pending = pause.pending();
            workflow.state = pause.state(&resume);
            if stored_whole(&captured) {
                workflow.stored = base.time;
            }
            workflow.snapshot = Some(Snapshot {
                counter,
                registers: registers.to_vec(),
                pages: captured.held,
                pending,
            });
            rows.insert(keys::workflow(id), Some(workflow.encode()));
            run.pages = captured.pages;
            stored = captured.stored;
        }
        Left::Ended(outcome) => {
            if let Outcome::Done(_) = outcome {
                keep_effects(invocation, &mut rows, &mut run);
            } else {
                run.outcome = outcome.clone();
            }
            run.pages = end(base, id, &mut workflow, outcome, &mut rows, &mut run);
        }
        Left::Failed(code) => {
            let outcome = Outcome::failed(code);
            run.outcome = outcome.clone();
            run.pages = end(base, id, &mut workflow, outcome, &mut rows, &mut run);
        }
    }
    let (writes, committed) = split_writes(rows);
    run.writes = writes;
    run.committed = committed;
    let mut stepped = Stepped::ran(run);
    stepped.pages = stored;
    stepped
}

/// Whether a paused step stored every page its workflow holds after it, so
/// none dates from an earlier step.
fn stored_whole(captured: &Captured) -> bool {
    let mut stored: Vec<u32> = captured
        .pages
        .iter()
        .filter(|page| page.hash.is_some())
        .map(|page| page.index)
        .collect();
    stored.sort_unstable();
    captured
        .held
        .iter()
        .all(|(index, _)| stored.binary_search(index).is_ok())
}

/// End `workflow` with `outcome`: its pages dropped, its pin and its place
/// among the live workflows released, its row in the due index moved to
/// its collection, and its owner told when it waits. Returns the dropped
/// pages' entries.
fn end(
    base: &Base,
    id: WorkflowId,
    workflow: &mut Workflow,
    outcome: Outcome,
    rows: &mut Overlay,
    run: &mut Run,
) -> Vec<Page> {
    let pages = workflow
        .snapshot
        .take()
        .map(|snapshot| snapshot.pages)
        .unwrap_or_default()
        .into_iter()
        .map(|(index, _)| Page {
            workflow: id,
            index,
            hash: None,
        })
        .collect();
    let pins = keys::workflow_pins(&workflow.program);
    let pinned = count(base, &pins);
    set_count(rows, pins, pinned.saturating_sub(1));
    let live = count(base, &keys::live_workflows());
    set_count(rows, keys::live_workflows(), live.saturating_sub(1));
    let collected = base.time.saturating_add(defaults::WORKFLOW_KEPT_MS);
    move_due(rows, id, workflow, collected);
    if let (Some(awaiting), Principal::Agent(owner)) = (workflow.waiter.take(), workflow.owner) {
        run.messages
            .push(Outgoing::reply(owner, awaiting, outcome.clone().into()));
    }
    workflow.state = WorkflowState::Ended(outcome);
    rows.insert(keys::workflow(id), Some(workflow.encode()));
    pages
}
