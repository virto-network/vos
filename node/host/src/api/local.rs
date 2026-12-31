//! The node API for a client in the node's own process: a request and its
//! answer handed over a channel, with no socket, file or listener. The
//! same checks and the same handler as the socket's.
//!
//! A client holds the channel's end and nothing of the node, so one kept
//! past the node's stop holds neither its store nor its threads: its
//! requests fail, those under way among them.

use std::convert::Infallible;
use std::sync::Arc;
use std::time::Duration;

use smol::channel::{Receiver, Sender, bounded};
use vos_agent_abi::Encode;
use vos_api::{FRAME_ERROR, FrameError, Kind, Mark};

use super::{Api, LargePlace};
use crate::timeout;

/// An answer frame's kind and body.
type Answer = (u16, Vec<u8>);

/// A request, and where its answer goes.
pub(crate) struct Request {
    kind: Kind,
    body: Vec<u8>,
    answer: Sender<Answer>,
}

/// A client's end.
#[derive(Clone)]
pub(crate) struct Local {
    pub(crate) requests: Sender<Request>,
    /// Closed once the node hung up.
    pub(crate) hung_up: Receiver<Infallible>,
}

impl Local {
    /// Ask the node, and wait for its answer `within` at most, or until the
    /// node hangs up. Once it did, nothing is sent.
    pub(crate) async fn ask(
        &self,
        kind: Kind,
        body: &[u8],
        within: Duration,
    ) -> Result<Answer, String> {
        let stopped = || "the node stopped, or hung up".to_string();
        if self.hung_up.is_closed() {
            return Err(stopped());
        }
        let (answer, answered) = bounded(1);
        let request = Request {
            kind,
            body: body.to_vec(),
            answer,
        };
        self.requests.try_send(request).map_err(|_| stopped())?;
        let hung_up = async { self.hung_up.recv().await.map(|never| match never {}) };
        match timeout(within, smol::future::or(answered.recv(), hung_up)).await {
            Some(answer) => answer.map_err(|_| stopped()),
            None => Err("no answer in time".to_string()),
        }
    }
}

/// Serve `requests`, each in a task of its own, until every client's end
/// is gone and its requests answered, or `stop` resolves: the requests
/// under way then end unanswered, as a socket's do.
pub(crate) async fn serve(api: Arc<Api>, requests: Receiver<Request>, stop: Receiver<()>) {
    let mut tasks: Vec<smol::Task<()>> = Vec::new();
    let serving = async {
        while let Ok(request) = requests.recv().await {
            tasks.retain(|task| !task.is_finished());
            let runtime = Arc::clone(&api.inner.runtime);
            tasks.push(runtime.spawn(respond(Arc::clone(&api), request)));
        }
        while let Some(task) = tasks.last_mut() {
            task.await;
            tasks.pop();
        }
    };
    smol::future::or(serving, async {
        let _ = stop.recv().await;
    })
    .await;
    // Closed, a request not yet taken is dropped, and its client told.
    requests.close();
    while requests.try_recv().is_ok() {}
    for task in tasks {
        task.cancel().await;
    }
}

/// One request's answer: refused past its kind's limit, and holding a
/// place while its body is large, as a frame off the socket.
async fn respond(api: Arc<Api>, request: Request) {
    let Request { kind, body, answer } = request;
    let limit = kind.limit();
    let answered = if body.len() > limit as usize {
        (FRAME_ERROR, FrameError::Oversize { limit }.encode())
    } else {
        let large = match api.places(kind, body.len() as u32) {
            Some(places) => Some(Box::new(places.take().await) as LargePlace),
            None => None,
        };
        let answered = api.handle(kind, Mark::Unmarked, body, large).await;
        (kind as u16, answered)
    };
    // The client may have stopped waiting.
    let _ = answer.try_send(answered);
}
