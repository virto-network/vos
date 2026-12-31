//! Agents' files on their way between this node and its operator, in parts
//! a request each: an export is read from a file of the node's own, written
//! whole at its first part, and an import is gathered in one before it
//! runs. One of each at a time. One whose operator stopped asking for it is
//! dropped after [`IDLE`].

use std::fs::File;
use std::io;
use std::os::unix::fs::FileExt;
use std::sync::Arc;
use std::time::{Duration, Instant};

use vos_agent_abi::ids::AgentId;
use vos_wire::ingress::{Download, Response, Unmoved, Upload};

use crate::node::{CallError, Inner, Spool, UnitError};

/// How long a file waits for its next part to be asked for or sent.
const IDLE: Duration = Duration::from_secs(60);
/// The most an answer carries of a file.
const PART: u64 = 1 << 20;

/// A file under way, as `copy`, which its operator chose, names it.
struct Transfer {
    copy: [u8; 16],
    /// The agent it is of, for an export.
    agent: Option<AgentId>,
    file: Arc<File>,
    len: u64,
    moved: Instant,
    /// Its last byte was read.
    ended: bool,
}

impl Transfer {
    fn live(&self) -> bool {
        !self.ended && self.moved.elapsed() < IDLE
    }
}

type Slot = Arc<smol::lock::Mutex<Option<Transfer>>>;

#[derive(Default)]
pub(super) struct Transfers {
    exports: Slot,
    imports: Slot,
}

/// Drop `slot`'s `copy` once nobody asked for it for [`IDLE`].
fn watch(inner: &Inner, slot: &Slot, copy: [u8; 16]) {
    let slot = Arc::clone(slot);
    let watching = async move {
        loop {
            smol::Timer::after(IDLE).await;
            let mut held = slot.lock().await;
            match &*held {
                Some(held) if held.copy == copy && held.moved.elapsed() < IDLE => {}
                Some(idle) if idle.copy == copy => {
                    *held = None;
                    return;
                }
                _ => return,
            }
        }
    };
    inner.runtime.spawn(watching).detach();
}

/// What `work` gives on an executor, off the thread every leader shares.
async fn offloaded<T: Send + 'static>(
    inner: &Inner,
    work: impl FnOnce() -> Result<T, UnitError> + Send + 'static,
) -> Result<T, UnitError> {
    inner.offload(work).await.ok_or(CallError::Stopped)?
}

fn answer(done: Result<Response, UnitError>) -> Response {
    done.unwrap_or_else(|error| match error {
        UnitError::Call(error) => error.into(),
        UnitError::Unmoved(why) => Response::Unmoved(why),
        UnitError::File(error) => {
            tracing::error!("an agent's file: {error}");
            Response::Unavailable
        }
    })
}

/// Delete `agent`: to its end, though whoever asked hangs up.
pub(super) async fn delete(inner: &Arc<Inner>, agent: AgentId) -> Response {
    let (done, deleted) = smol::channel::bounded(1);
    let deleting = Arc::clone(inner);
    let work = async move { done.send(deleting.delete_agent(agent).await).await };
    inner.runtime.spawn(work).detach();
    let deleted = deleted.recv().await;
    let deleted = deleted.unwrap_or(Err(CallError::Stopped.into()));
    answer(deleted.map(|()| Response::Deleted))
}

impl Transfers {
    /// A part of `agent`'s file: its first makes the file, of the agent as
    /// it then is.
    pub(super) async fn export(
        &self,
        inner: &Arc<Inner>,
        agent: AgentId,
        part: Download,
    ) -> Response {
        answer(self.exported(inner, agent, part).await)
    }

    async fn exported(
        &self,
        inner: &Arc<Inner>,
        agent: AgentId,
        Download { copy, offset }: Download,
    ) -> Result<Response, UnitError> {
        let mut slot = self.exports.lock().await;
        let asked = |held: &Transfer| held.copy == copy && held.agent == Some(agent);
        if !slot.as_ref().is_some_and(asked) {
            if offset != 0 {
                return Err(Unmoved::NoTransfer.into());
            }
            if slot.as_ref().is_some_and(Transfer::live) {
                return Ok(Response::Busy);
            }
            *slot = None;
            let exported = inner.export_agent(agent).await?;
            let data = inner.data.clone();
            let written = move || {
                let mut file = Spool::create(&data)?;
                exported.write(&mut file)?;
                let len = file.metadata()?.len();
                Ok((Arc::new(file), len))
            };
            let (file, len) = offloaded(inner, written).await?;
            *slot = Some(Transfer {
                copy,
                agent: Some(agent),
                file,
                len,
                moved: Instant::now(),
                ended: false,
            });
            watch(inner, &self.exports, copy);
        }
        let held = slot.as_mut().expect("held, or just made");
        let total = held.len;
        let length = total.saturating_sub(offset).min(PART);
        let file = Arc::clone(&held.file);
        let bytes = offloaded(inner, move || {
            let mut bytes = vec![0; length as usize];
            file.read_exact_at(&mut bytes, offset)?;
            Ok(bytes)
        });
        let bytes = bytes.await?;
        held.moved = Instant::now();
        held.ended = offset.saturating_add(length) >= total;
        Ok(Response::Part { total, bytes })
    }

    /// Take a part of a file to import: its first begins it, and one sent
    /// again is written again.
    pub(super) async fn upload(&self, inner: &Arc<Inner>, part: Upload) -> Response {
        answer(self.uploaded(inner, part).await)
    }

    async fn uploaded(
        &self,
        inner: &Arc<Inner>,
        Upload {
            copy,
            offset,
            bytes,
        }: Upload,
    ) -> Result<Response, UnitError> {
        let mut slot = self.imports.lock().await;
        if slot.as_ref().is_none_or(|held| held.copy != copy) {
            if offset != 0 {
                return Err(Unmoved::NoTransfer.into());
            }
            if slot.as_ref().is_some_and(Transfer::live) {
                return Ok(Response::Busy);
            }
            *slot = Some(Transfer {
                copy,
                agent: None,
                file: Arc::new(Spool::create(&inner.data)?),
                len: 0,
                moved: Instant::now(),
                ended: false,
            });
            watch(inner, &self.imports, copy);
        }
        let held = slot.as_mut().expect("held, or just made");
        if offset > held.len {
            return Err(Unmoved::NoTransfer.into());
        }
        let end = offset + bytes.len() as u64;
        let file = Arc::clone(&held.file);
        let written = offloaded(inner, move || Ok(file.write_all_at(&bytes, offset)?));
        written.await?;
        held.len = held.len.max(end);
        held.moved = Instant::now();
        Ok(Response::Received)
    }

    /// Import the agent whose file came as `copy`, every role in it as it
    /// is. The file goes, whatever comes of it.
    pub(super) async fn import(&self, inner: &Arc<Inner>, copy: [u8; 16]) -> Response {
        let held = {
            let mut slot = self.imports.lock().await;
            slot.take_if(|held| held.copy == copy)
        };
        let Some(held) = held else {
            return Response::Unmoved(Unmoved::NoTransfer);
        };
        // Taken here: one waiting for it on an executor could keep the last
        // executor from whoever holds it.
        let units = inner.units().await;
        let importing = Arc::clone(inner);
        let imported = offloaded(inner, move || {
            let file: io::Result<File> = held.file.try_clone();
            importing.import_agent(units, file?, None)
        });
        answer(imported.await.map(Response::Created))
    }
}
