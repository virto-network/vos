//! How a client reaches a node: the node API in its own process, over its
//! socket or QUIC, or a gateway's HTTP, behind one interface of the node
//! API's requests, a kind and its body, answered as HTTP gives an answer.
//!
//! A request to a node of this process waits as a task does, holding no
//! thread; one over a socket or HTTP blocks the thread that polls it.

use std::time::Duration;

use vos_api::{Kind, Operated};

use super::api::Api;
use super::http::{ANSWER, Http};
use super::target::Api as Way;
use super::{ClientError, Target};

pub(super) enum Transport {
    Http(Http),
    Api(Api),
}

/// What a request of a kind carries: a frame's body, or an operator's
/// envelope over its inner body.
#[derive(Clone, Copy)]
pub(super) enum Body<'a> {
    Plain(&'a [u8]),
    Operated(&'a Operated),
}

impl Transport {
    /// One that waits for an answer as long as one may come. A node of this
    /// process has no connection to lose: it answers, or its client is told
    /// that it will not.
    pub(super) fn new(target: &Target) -> Self {
        let answer = match target.api {
            Some(Way::Local(_)) => Duration::MAX,
            _ => ANSWER,
        };
        Self::within(target, answer)
    }

    /// One whose requests are answered within `answer`, connecting within
    /// it too.
    pub(super) fn within(target: &Target, answer: Duration) -> Self {
        match target.api {
            Some(_) => Transport::Api(Api::new(target, answer)),
            None => Transport::Http(Http::within(target, answer)),
        }
    }

    pub(super) fn target(&self) -> &Target {
        match self {
            Transport::Http(http) => &http.target,
            Transport::Api(api) => &api.target,
        }
    }

    /// A request of `kind` carrying `body`: its answer's status and body,
    /// as HTTP gives them. Sent once more on a fresh connection when a kept
    /// one failed before any answer if `repeatable`: the node takes it
    /// twice as once (a read, a signed call or query, a signed command).
    pub(super) async fn send(
        &self,
        kind: Kind,
        body: Body<'_>,
        repeatable: bool,
    ) -> Result<(u16, Vec<u8>), ClientError> {
        match self {
            Transport::Api(api) => api.send(kind, body, repeatable).await,
            Transport::Http(http) => {
                let (inner, authorization) = match body {
                    Body::Plain(body) => (body, None),
                    Body::Operated(operated) => (
                        &operated.body[..],
                        Some(vos_http::routes::operated_header(operated)),
                    ),
                };
                let (method, path, body) =
                    vos_http::routes::path(kind, inner).ok_or_else(|| {
                        ClientError::Http(format!("{kind:?}: a body its route cannot name"))
                    })?;
                http.request(method, &path, authorization.as_deref(), body, repeatable)
            }
        }
    }

    /// A read, or a signed request the node takes twice as once.
    pub(super) async fn repeatable(
        &self,
        kind: Kind,
        body: &[u8],
    ) -> Result<(u16, Vec<u8>), ClientError> {
        self.send(kind, Body::Plain(body), true).await
    }

    /// A request the node may not take twice as once: never sent again.
    pub(super) async fn once(
        &self,
        kind: Kind,
        body: &[u8],
    ) -> Result<(u16, Vec<u8>), ClientError> {
        self.send(kind, Body::Plain(body), false).await
    }
}
