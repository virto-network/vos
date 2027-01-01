//! An instance's installed record as a refine reads it. A step asks one
//! method or two of a chip that may have a thousand, so the record's
//! methods are checked where they lie and each is decoded when it is asked.

use alloc::rc::Rc;
use alloc::vec::Vec;
use core::cell::RefCell;

use vos_agent_abi::Decode;
use vos_agent_abi::abi::Kind;
use vos_agent_abi::abi::cap::Target;
use vos_agent_abi::ids::{MethodId, ProgramHash};
use vos_agent_abi::records::{self, Derivation, DeviceRelease, Previous};
use vos_agent_abi::schema::{Admission, CredentialGuard, MethodSchema, Schema};

/// A [`records::Installed`], its schema's methods as stored.
pub(crate) struct Installed {
    /// The record but its methods, of which its schema here holds none.
    record: records::Installed,
    /// The bytes that hold the methods, and where in them each lies.
    bytes: Vec<u8>,
    methods: Vec<(MethodId, u32)>,
    /// The methods asked so far.
    asked: RefCell<Vec<Rc<MethodSchema>>>,
}

impl Installed {
    /// The record whose encoding is `bytes` from `from`; `None` for the
    /// bytes [`records::Installed`] does not decode exactly.
    pub(crate) fn decode(bytes: Vec<u8>, from: usize) -> Option<Self> {
        let mut at = from;
        let derivation = next::<Derivation>(&bytes, &mut at)?;
        let roles = next(&bytes, &mut at)?;
        let count = next::<u32>(&bytes, &mut at)? as usize;
        // No method takes fewer bytes than its id.
        let mut methods = Vec::with_capacity(count.min(bytes.len() / size_of::<MethodId>()));
        for _ in 0..count {
            let start = at as u32;
            methods.push((method(&bytes, &mut at)?, start));
        }
        let record = records::Installed {
            derivation,
            roles,
            schema: Schema {
                methods: Vec::new(),
                credentials: next(&bytes, &mut at)?,
                admission: next::<Admission>(&bytes, &mut at)?,
            },
            target: next::<Target>(&bytes, &mut at)?,
            previous: next::<Vec<Previous>>(&bytes, &mut at)?,
        };
        (at == bytes.len()).then_some(Self {
            record,
            bytes,
            methods,
            asked: RefCell::new(Vec::new()),
        })
    }

    /// The schema of its method `id`, if it has one.
    pub(crate) fn method(&self, id: MethodId) -> Option<Rc<MethodSchema>> {
        let mut asked = self.asked.borrow_mut();
        if let Some(method) = asked.iter().find(|method| method.id == id) {
            return Some(Rc::clone(method));
        }
        let (_, at) = self.methods.iter().find(|(method, _)| *method == id)?;
        let (method, _) = MethodSchema::decode(&self.bytes[*at as usize..]).expect("checked whole");
        let method = Rc::new(method);
        asked.push(Rc::clone(&method));
        Some(method)
    }

    /// The id of its first method named `name`.
    pub(crate) fn method_id(&self, name: &str) -> Option<MethodId> {
        self.methods
            .iter()
            .find(|(_, at)| {
                let mut at = *at as usize + size_of::<MethodId>();
                sequence(&self.bytes, &mut at) == Some(name.as_bytes())
            })
            .map(|(method, _)| *method)
    }

    /// See [`records::Installed::role`].
    pub(crate) fn role(&self, name: &[u8]) -> Option<u8> {
        self.record.role(name)
    }

    /// See [`records::Installed::program`].
    pub(crate) fn program(&self) -> ProgramHash {
        self.record.program()
    }

    /// See [`records::Installed::kernel`].
    pub(crate) fn kernel(&self, method: MethodId) -> Option<ProgramHash> {
        self.record.kernel(method)
    }

    /// See [`records::Installed::window`].
    pub(crate) fn window(&self, method: MethodId, now: u64) -> Vec<DeviceRelease> {
        self.record.window(method, now)
    }

    /// The pages of its heap past its program's read-write data.
    pub(crate) fn heap(&self) -> u32 {
        self.record.derivation.heap
    }

    /// The target its steps run within the limits of.
    pub(crate) fn target(&self) -> Target {
        self.record.target
    }
}

/// The `T` at `at`, which then lies past it.
fn next<T: Decode>(bytes: &[u8], at: &mut usize) -> Option<T> {
    let (value, used) = T::decode(bytes.get(*at..)?).ok()?;
    *at += used;
    Some(value)
}

/// The bytes of the `Vec<u8>` at `at`, which then lies past it.
fn sequence<'a>(bytes: &'a [u8], at: &mut usize) -> Option<&'a [u8]> {
    let len = next::<u32>(bytes, at)? as usize;
    let value = bytes.get(*at..)?.get(..len)?;
    *at += len;
    Some(value)
}

/// The id of the [`MethodSchema`] at `at`, which then lies past it: `None`
/// for the bytes that do not decode as one.
fn method(bytes: &[u8], at: &mut usize) -> Option<MethodId> {
    let id = next(bytes, at)?;
    sequence(bytes, at)?;
    next::<Kind>(bytes, at)?;
    // The role's presence, as an `Option` holds it.
    if next::<bool>(bytes, at)? {
        sequence(bytes, at)?;
    }
    next::<Option<u64>>(bytes, at)?;
    next::<bool>(bytes, at)?;
    next::<Option<CredentialGuard>>(bytes, at)?;
    Some(id)
}

#[cfg(test)]
mod tests {
    use alloc::boxed::Box;
    use alloc::vec;

    use vos_agent_abi::Encode;
    use vos_agent_abi::records::{Kernel, Reference, Shape};

    use super::*;

    fn record() -> records::Installed {
        let program = |byte| ProgramHash([byte; 32]);
        let method = |id, name: &str, kind| MethodSchema {
            id: MethodId(id),
            name: name.as_bytes().to_vec(),
            kind,
            role: None,
            gas: None,
            linearizable: false,
            credential: None,
        };
        let release = DeviceRelease {
            kernel: program(4),
            reference: program(5),
            headroom: 1,
        };
        records::Installed {
            derivation: Derivation {
                program: program(1),
                kernels: vec![Kernel {
                    method: MethodId(6),
                    program: program(2),
                    image_root: [3; 32],
                    shape: Shape {
                        policy: Shape::POLICY,
                        units: 7,
                        classes: Vec::new(),
                    },
                }],
                elf: [9; 32],
                transpiler: 1,
                heap: 12,
                references: vec![Reference {
                    method: MethodId(6),
                    program: program(5),
                    headroom: 2,
                }],
            },
            roles: vec![(b"admin".to_vec(), 1), (b"member".to_vec(), 2)],
            schema: Schema {
                methods: vec![
                    method(1, "add", Kind::Command),
                    MethodSchema {
                        role: Some(b"admin".to_vec()),
                        gas: Some(7),
                        ..method(2, "set", Kind::Command)
                    },
                    MethodSchema {
                        linearizable: true,
                        ..method(3, "value", Kind::Query)
                    },
                    MethodSchema {
                        credential: Some(Box::new(CredentialGuard::Auth {
                            name: b"vote".to_vec(),
                            once: true,
                        })),
                        ..method(4, "vote", Kind::Command)
                    },
                    MethodSchema {
                        credential: Some(Box::new(CredentialGuard::Kernel {
                            name: b"spend".to_vec(),
                        })),
                        ..method(5, "pay", Kind::Command)
                    },
                    method(6, "spend", Kind::Device),
                    method(7, "", Kind::Workflow),
                ],
                credentials: true,
                admission: Admission {
                    known_keys: true,
                    onion_only: false,
                },
            },
            target: Target::Jam,
            previous: vec![Previous {
                method: MethodId(6),
                release,
                retires_ms: 10,
            }],
        }
    }

    /// `bytes` read as a refine reads them and as the record they encode:
    /// neither is one, or both answer alike.
    fn agree(bytes: &[u8]) {
        let whole = records::Installed::decode_exact(bytes);
        let stored = [&[0xFF], bytes].concat();
        let installed = Installed::decode(stored, 1);
        assert_eq!(installed.is_some(), whole.is_some(), "{bytes:?}");
        let (Some(installed), Some(whole)) = (installed, whole) else {
            return;
        };
        assert_eq!(installed.record.derivation, whole.derivation);
        assert_eq!(installed.record.roles, whole.roles);
        assert_eq!(installed.record.previous, whole.previous);
        assert_eq!(installed.target(), whole.target);
        assert_eq!(installed.heap(), whole.derivation.heap);
        assert_eq!(
            installed.record.schema.credentials,
            whole.schema.credentials
        );
        assert_eq!(installed.record.schema.admission, whole.schema.admission);
        let ids = whole.schema.methods.iter().map(|method| method.id);
        for id in ids.chain([MethodId(0)]) {
            for _ in 0..2 {
                assert_eq!(installed.method(id).as_deref(), whole.schema.method(id));
            }
        }
        for method in &whole.schema.methods {
            if let Ok(name) = core::str::from_utf8(&method.name) {
                assert_eq!(installed.method_id(name), whole.schema.method_id(name));
            }
        }
        assert_eq!(installed.method_id("none"), None);
    }

    /// Every record is read as it decodes whole, and every other string of
    /// bytes is refused as it is: a record cut short or run on, and one with
    /// any byte changed.
    #[test]
    fn a_record_is_read_as_it_decodes() {
        let mut bytes = record().encode();
        agree(&bytes);
        for len in 0..bytes.len() {
            agree(&bytes[..len]);
        }
        for at in 0..bytes.len() {
            let byte = bytes[at];
            for other in 0..=u8::MAX {
                bytes[at] = other;
                agree(&bytes);
            }
            bytes[at] = byte;
        }
        bytes.push(0);
        agree(&bytes);
    }
}
