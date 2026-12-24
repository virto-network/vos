// SPDX-FileCopyrightText: 2026 Virto
// SPDX-License-Identifier: AGPL-3.0-or-later

//! `enroll`: this device enrolled in a space for one origin, its digests
//! shown.

use vos_light::Digest;

use super::space::pinned;
use super::{Learned, Session, declined, describe, source_error, store_error};
use crate::chrome::{Answer, Chrome, Form, short};
use crate::enrollment::{Agent, Enrollment, Method};
use crate::source::Kind;
use crate::{Code, Enroll, Enrolled, Refusal, refused};

impl Session {
    /// `enroll`: this device enrolled in the request's space, the digests
    /// shown in the chrome and answered.
    pub async fn enroll(&self, request: Enroll, chrome: &dyn Chrome) -> Result<Enrolled, Refusal> {
        self.apart(Learned::Named)?;
        let store = &self.inner.store;
        let existing = store.get(&self.origin).map_err(store_error)?;
        if existing
            .as_ref()
            .is_some_and(|existing| !existing.pins(&request))
        {
            return Err(refused(
                Code::NotPinned,
                "this device is enrolled here for another space, agents or methods",
            ));
        }
        // Another server asking for a space this device is enrolled in
        // elsewhere could relay its proofs: refused.
        let elsewhere = store.others(&self.origin).map_err(store_error)?;
        if elsewhere
            .iter()
            .any(|other| other.handle == request.handle || other.space == request.space)
        {
            return Err(refused(
                Code::NotPinned,
                "this space is enrolled on this device through another server",
            ));
        }
        // A server naming this device's home could take the personal
        // agent's traffic, were their routes one: they are apart, and an
        // enrollment naming the home is refused unless it names the home's
        // own onion set (a home in a space the user belongs to).
        if let Some((handle, space, home_onions)) = self.inner.personal().and_then(|p| p.home()) {
            let named = crate::enrollment::onions(&request.onions);
            let same = |a: &[vos_credentials::wire::Onion], b: &[vos_credentials::wire::Onion]| {
                a.iter().all(|onion| b.contains(onion)) && b.iter().all(|onion| a.contains(onion))
            };
            if (request.handle == handle || request.space == space) && !same(&named, &home_onions) {
                return Err(refused(
                    Code::NotPinned,
                    "this server names this device's home, through onions other than the home's",
                ));
            }
        }
        let kinds = self.inner.source.kinds();
        // A handle a pairing gave this device here is enrolled already, by
        // the device that paired it: this device enrolls with the source
        // it derived that handle from, not a new key.
        let paired = match &existing {
            Some(_) => None,
            None => self.inner.owed_source(request.handle).await?,
        };
        let mut rows = vec![
            ("Space handle".to_owned(), short(&request.handle)),
            ("Space".to_owned(), short(&request.space)),
        ];
        rows.extend(
            request
                .agents
                .iter()
                .map(|agent| (format!("Agent {}", agent.agent), short(&agent.identity))),
        );
        rows.extend(
            request
                .methods
                .iter()
                .map(Method::from)
                .map(|method| describe(&method)),
        );
        rows.push((
            "Onions".to_owned(),
            format!(
                "{}{}",
                request.onions.len(),
                if request.onion_only {
                    ", onion-only"
                } else {
                    ""
                }
            ),
        ));
        let form = Form {
            title: if existing.is_some() {
                "Show this device's digests".into()
            } else {
                "Enroll this device".into()
            },
            detail: format!(
                "{} to enroll this device in a space, for these methods only. \
                 Check the space with its operator before you confirm.",
                self.origin_line()
            ),
            rows,
            fields: Vec::new(),
            notice: None,
            choices: match (&existing, &paired) {
                (Some(_), _) => vec!["Show".into()],
                (None, Some(paired)) => vec![choice(paired.kind()).into()],
                (None, None) => kinds.iter().map(|kind| choice(*kind).into()).collect(),
            },
            code: None,
        };
        let Answer::Confirmed { choice, .. } = chrome.confirm(form).await else {
            return Err(declined());
        };
        let reference = match (&existing, paired) {
            (Some(existing), _) => existing.source.clone(),
            (None, Some(paired)) => paired,
            (None, None) => {
                let kind = *kinds.get(choice).ok_or_else(declined)?;
                self.inner.source.create(kind).await.map_err(source_error)?
            }
        };
        let output = self
            .inner
            .source
            .evaluate(&reference, vos_light::source_input(&request.handle))
            .await
            .map_err(source_error)?;
        let (member, owner) = digests(&output, &request.handle);
        drop(output);
        let enrollment = Enrollment {
            handle: request.handle,
            space: request.space,
            agents: request.agents.iter().map(Agent::from).collect(),
            methods: request.methods.iter().map(Method::from).collect(),
            credentials: request.credentials.into(),
            source: reference,
            member: member.to_bytes(),
            owner: owner.to_bytes(),
            host: self.gateway.host.clone(),
            port: self.gateway.port,
            fingerprint: self.origin.host.clone(),
            application: self.origin.application.clone(),
            host_key: self.gateway.host_key,
            onions: crate::enrollment::onions(&request.onions),
            onion_only: request.onion_only,
        };
        if existing
            .as_ref()
            .is_some_and(|existing| existing.member != enrollment.member)
        {
            return Err(refused(
                Code::Source,
                "the source no longer gives this device's secret: revoke and enroll again",
            ));
        }
        store.put(&self.origin, &enrollment).map_err(store_error)?;
        self.inner.net.pin(enrollment.routes(), pinned(&enrollment));
        self.keep(enrollment);
        self.inner.enrolled();
        // Its sign-in is near: its kernels' programs made meanwhile.
        drop(self.warm());
        // The digests the operator invites, shown here: a server's document
        // could show its own in their place.
        let (member, owner) = (member.to_bytes(), owner.to_bytes());
        chrome
            .confirm(Form {
                title: "This device's digests".into(),
                detail: "Let the space's operator scan this code from this screen, never \
                         from the server's, so no one else's are invited in their place; \
                         then compare the check: the operator's tool shows the same six \
                         digits."
                    .into(),
                rows: vec![
                    ("Check".into(), vos_api::enrollment_check(&member, &owner)),
                    ("Member".into(), hex::encode(member)),
                    ("Owner".into(), hex::encode(owner)),
                ],
                fields: Vec::new(),
                notice: None,
                choices: vec!["Done".into()],
                code: Some(vos_api::enrollment_code(&member, &owner)),
            })
            .await;
        Ok(Enrolled { member, owner })
    }
}

/// The member and owner digests of the secret `output` gives for `handle`.
/// The secret is derived and dropped here, on this call's stack: held in an
/// async function, it would sit in its future's state, which `drop` copies
/// out of and zeroizes only the copy of.
fn digests(output: &[u8; 32], handle: &[u8; 32]) -> (Digest, Digest) {
    let secret = vos_light::derive_secret(output, handle);
    (vos_light::member(&secret), vos_light::owner(&secret))
}

/// The button that enrolls with `kind`.
fn choice(kind: Kind) -> &'static str {
    match kind {
        Kind::Keystore | Kind::Admin => "Use this phone's lock",
        Kind::SecurityKey | Kind::Kit => "Use a security key",
    }
}
