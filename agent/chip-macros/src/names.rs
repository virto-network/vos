//! Names: ids derived from them, and the cases generated items take.

use std::collections::BTreeMap;

use proc_macro2::Span;
use syn::Error;
use vos_agent_abi::ids::derive_id;

/// Track derived ids: 0 is reserved and two names must not share one.
pub(crate) struct Ids {
    what: &'static str,
    seen: BTreeMap<u32, String>,
}

impl Ids {
    pub(crate) fn new(what: &'static str) -> Self {
        Self {
            what,
            seen: BTreeMap::new(),
        }
    }

    pub(crate) fn take(&mut self, domain: &str, name: &str, span: Span) -> syn::Result<u32> {
        let id = derive_id(domain, name);
        if id == 0 {
            return Err(Error::new(
                span,
                format!(
                    "{} `{name}` derives the reserved id 0: name it `name = \"...\"`",
                    self.what
                ),
            ));
        }
        if let Some(other) = self.seen.insert(id, name.to_owned()) {
            if other == name {
                return Err(Error::new(
                    span,
                    format!("two {}s of the name `{name}`", self.what),
                ));
            }
            return Err(Error::new(
                span,
                format!(
                    "{} `{name}` derives the same id as `{other}`: name one `name = \"...\"`",
                    self.what
                ),
            ));
        }
        Ok(id)
    }
}

pub(crate) fn upper_camel(name: &str) -> String {
    name.split('_')
        .filter(|part| !part.is_empty())
        .map(|part| {
            let mut chars = part.chars();
            let first = chars.next().expect("non-empty").to_ascii_uppercase();
            core::iter::once(first).chain(chars).collect::<String>()
        })
        .collect()
}
