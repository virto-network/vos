//! The chip ABI: kinds, operations, codes and schemas.

use vos_agent_abi::abi::{self, Failure, Keep, Kind, MergeRows, Op, Refusal, Rows};
use vos_agent_abi::ids::{MethodId, WorkflowId};
use vos_agent_abi::keys::Transform;
use vos_agent_abi::result::{InputRef, Outcome, Step};
use vos_agent_abi::{Decode, Encode};

use crate::hex;

#[test]
fn kinds_reach_only_their_operations() {
    let handlers = [
        Op::Input,
        Op::Reply,
        Op::Fail,
        Op::Log,
        Op::Caller,
        Op::Now,
        Op::Random,
        Op::Get,
        Op::Put,
        Op::Delete,
        Op::Scan,
        Op::Call,
        Op::Send,
        Op::Attest,
        Op::SelfId,
    ];
    let pauses = [Op::Request, Op::Result, Op::Sleep, Op::AttestAt];
    let sections = [Op::Open, Op::Close];
    let writes = [Op::Put, Op::Delete, Op::Send, Op::Attest];
    // A workflow attests nothing, and does not ask who called.
    let stateful = [Op::Caller, Op::Attest];
    // Its instance's rows it reaches only inside a section.
    let rows = [Op::Get, Op::Put, Op::Delete, Op::Scan];
    // A merge handler's: its writes (the agent narrows which), no read, no
    // caller, nothing that reaches past its instance.
    let merging = [
        Op::Input,
        Op::Reply,
        Op::Fail,
        Op::Log,
        Op::Now,
        Op::Random,
        Op::Put,
        Op::Delete,
        Op::SelfId,
    ];
    for &op in Op::ALL {
        assert_eq!(
            abi::allowed(Kind::Merge, op),
            merging.contains(&op),
            "{op:?}"
        );
    }
    for op in handlers {
        assert!(abi::allowed(Kind::Command, op));
        assert_eq!(abi::allowed(Kind::Query, op), !writes.contains(&op));
        for kind in [Kind::Attestable, Kind::Stating, Kind::Reading, Kind::Device] {
            assert!(!abi::allowed(kind, op));
        }
        assert_eq!(abi::allowed(Kind::Workflow, op), !stateful.contains(&op));
        assert_eq!(
            abi::in_section(op),
            rows.contains(&op) || [Op::Now, Op::Log].contains(&op),
            "{op:?}"
        );
    }
    for op in pauses.into_iter().chain(sections) {
        assert!(abi::allowed(Kind::Workflow, op));
        assert!(!abi::allowed(Kind::Command, op));
        assert!(!abi::allowed(Kind::Query, op));
        assert!(!abi::allowed(Kind::Attestable, op));
        assert_eq!(abi::in_section(op), op == Op::Close, "{op:?}");
    }
    let every: Vec<Op> = handlers.into_iter().chain(pauses).chain(sections).collect();
    assert_eq!(every, Op::ALL, "every operation is classed, in id order");
    for unknown in [0, 5, 0x480, 0x4ff, 0x507, 0x524, 0x52f, 0x534, 0x542, 0x5ff] {
        assert_eq!(Op::from_id(unknown), None, "{unknown:#x}");
    }
    // A workflow's rows and a close only inside a section; inside one, its
    // rows, the time, logs and the close alone.
    for &op in Op::ALL {
        let rows_or_close = rows.contains(&op) || op == Op::Close;
        assert_eq!(
            abi::workflow_may_use(false, op),
            abi::allowed(Kind::Workflow, op) && !rows_or_close,
            "{op:?}"
        );
        assert_eq!(
            abi::workflow_may_use(true, op),
            abi::in_section(op),
            "{op:?}"
        );
    }
}

/// An operation's id names it, and no other id names one: the chip ABI's
/// block holds them all.
#[test]
fn operations_are_their_ids() {
    for &op in Op::ALL {
        assert_eq!(Op::from_id(op.id()), Some(op));
        assert!(abi::surface::CHIP_ABI.contains(&op.id()), "{op:?}");
    }
    let ids: Vec<u64> = (0..0x1000u64)
        .filter(|&id| Op::from_id(id).is_some())
        .collect();
    assert_eq!(
        ids,
        [
            0x500, 0x501, 0x502, 0x503, 0x504, 0x505, 0x506, 0x510, 0x511, 0x512, 0x513, 0x520,
            0x521, 0x522, 0x523, 0x530, 0x531, 0x532, 0x533, 0x540, 0x541
        ]
    );
}

/// A kind's index is its encoding's byte, which the agent passes in φ8.
#[test]
fn kinds_index_as_they_encode() {
    let kinds = [
        Kind::Command,
        Kind::Query,
        Kind::Attestable,
        Kind::Workflow,
        Kind::Stating,
        Kind::Reading,
        Kind::Device,
        Kind::Merge,
    ];
    for (index, kind) in kinds.into_iter().enumerate() {
        assert_eq!(kind.encode(), [kind.index()]);
        assert_eq!(usize::from(kind.index()), index);
        assert_eq!(
            kind.is_handler(),
            matches!(kind, Kind::Command | Kind::Query)
        );
        assert_eq!(kind.is_merge(), kind == Kind::Merge);
        assert_eq!(
            kind.is_attestable(),
            matches!(
                kind,
                Kind::Attestable | Kind::Stating | Kind::Reading | Kind::Device
            )
        );
    }
}

/// Every operation a workflow may use is classed: an effect, which a unit
/// makes only with the step's whole limit, or one that reads, sets
/// registers or pauses, before which a unit may be preempted. A new
/// operation must be classed here.
#[test]
fn a_workflows_operations_are_effects_or_not() {
    let effects = [
        Op::Call,
        Op::Send,
        Op::Request,
        Op::Result,
        Op::AttestAt,
        Op::Reply,
        Op::Fail,
        Op::Open,
    ];
    // The row operations and a section's close come only after its open.
    let others = [
        Op::Input,
        Op::Log,
        Op::Now,
        Op::Random,
        Op::SelfId,
        Op::Sleep,
        Op::Get,
        Op::Put,
        Op::Delete,
        Op::Scan,
        Op::Close,
    ];
    for &op in Op::ALL {
        if !abi::allowed(Kind::Workflow, op) {
            continue;
        }
        match (effects.contains(&op), others.contains(&op)) {
            (true, false) => assert!(abi::is_effect(op), "{op:?}"),
            (false, true) => assert!(!abi::is_effect(op), "{op:?}"),
            _ => panic!("operation {op:?} is not classed"),
        }
    }
}

#[test]
fn result_codes_are_the_hosts() {
    use vos_pvm::refine_host::result;
    assert_eq!(abi::code::NONE, result::NONE);
    assert_eq!(abi::code::WHAT, result::WHAT);
    assert_eq!(abi::code::OOB, result::OOB);
    assert_eq!(abi::code::WHO, result::WHO);
    assert_eq!(abi::code::FULL, result::FULL);
    assert_eq!(abi::code::HUH, result::HUH);
    assert_eq!(abi::code::OK, result::OK);
}

#[test]
fn schemas_read_back_from_their_section_and_validate() {
    use vos_agent_abi::schema::{MAGIC, MethodSchema, Schema, SchemaError};
    let method = |id: u32, kind| MethodSchema {
        id: MethodId(id),
        name: b"transfer".to_vec(),
        kind,
        role: Some(b"minter".to_vec()),
        gas: Some(1_000_000),
        linearizable: false,
        credential: None,
    };
    let linearizable = MethodSchema {
        linearizable: true,
        ..method(9, Kind::Query)
    };
    let schema = Schema {
        methods: vec![method(7, Kind::Command), linearizable],
        credentials: false,
        admission: Default::default(),
    };
    let mut ro_data = schema.section();
    ro_data.extend_from_slice(b"the rest of the read-only data");
    assert_eq!(Schema::read(&ro_data), Ok(schema.clone()));
    assert_eq!(&ro_data[..4], &MAGIC);
    assert_eq!(schema.method_id("transfer"), Some(MethodId(7)));
    assert_eq!(schema.method_id("mint"), None);

    assert_eq!(Schema::read(b"no schema here"), Err(SchemaError::Missing));
    let section = schema.section();
    assert_eq!(
        Schema::read(&section[..section.len() - 1]),
        Err(SchemaError::Size)
    );
    let duplicate = Schema {
        methods: vec![method(7, Kind::Command), method(7, Kind::Query)],
        credentials: false,
        admission: Default::default(),
    };
    assert_eq!(
        Schema::read(&duplicate.section()),
        Err(SchemaError::Duplicate(MethodId(7)))
    );
    let reserved = Schema {
        methods: vec![method(0, Kind::Command)],
        credentials: false,
        admission: Default::default(),
    };
    assert_eq!(
        Schema::read(&reserved.section()),
        Err(SchemaError::ReservedId)
    );
    let command = Schema {
        methods: vec![MethodSchema {
            linearizable: true,
            ..method(7, Kind::Command)
        }],
        credentials: false,
        admission: Default::default(),
    };
    assert_eq!(
        Schema::read(&command.section()),
        Err(SchemaError::Linearizable(MethodId(7)))
    );
}

/// Merge handlers alone write a chip's state when it has one, and neither a
/// command nor a workflow: queries and attestable methods write none.
#[test]
fn a_chip_only_merges_without_a_command_or_a_workflow() {
    use vos_agent_abi::schema::{Admission, MethodSchema, Schema};
    let only_merges = |kinds: &[Kind]| {
        let method = |(at, kind): (usize, &Kind)| MethodSchema {
            id: MethodId(at as u32 + 1),
            name: vec![b'a' + at as u8],
            kind: *kind,
            role: None,
            gas: None,
            linearizable: false,
            credential: None,
        };
        let schema = Schema {
            methods: kinds.iter().enumerate().map(method).collect(),
            credentials: false,
            admission: Admission::default(),
        };
        schema.only_merges()
    };
    assert!(only_merges(&[Kind::Merge]));
    assert!(only_merges(&[Kind::Query, Kind::Merge, Kind::Attestable]));
    for kinds in [
        &[][..],
        &[Kind::Query],
        &[Kind::Attestable],
        &[Kind::Command],
        &[Kind::Merge, Kind::Command],
        &[Kind::Workflow, Kind::Query, Kind::Merge],
    ] {
        assert!(!only_merges(kinds), "{kinds:?}");
    }
}

/// An admission follows the credentials' part, which a chip that asks
/// one but is no credential chip and guards nothing carries empty: a
/// section without one keeps its bytes. An admission that asks nothing, an
/// empty mark with none after it, or bytes past it do not read.
#[test]
fn an_admission_follows_the_credentials_part() {
    use vos_agent_abi::schema::{Admission, MethodSchema, Schema, SchemaError};
    let schema = |credentials, admission| Schema {
        methods: vec![MethodSchema {
            id: MethodId(5),
            name: b"push".to_vec(),
            kind: Kind::Command,
            role: None,
            gas: None,
            linearizable: false,
            credential: None,
        }],
        credentials,
        admission,
    };
    let plain = schema(false, Admission::default()).section();
    let asks = [
        (
            Admission {
                known_keys: true,
                onion_only: false,
            },
            [1, 0],
        ),
        (
            Admission {
                known_keys: false,
                onion_only: true,
            },
            [0, 1],
        ),
        (
            Admission {
                known_keys: true,
                onion_only: true,
            },
            [1, 1],
        ),
    ];
    for (admission, bytes) in asks {
        for credentials in [false, true] {
            let asked = schema(credentials, admission);
            let section = asked.section();
            let mark = [u8::from(credentials), 0, 0, 0, 0];
            assert_eq!(&section[plain.len()..], [&mark[..], &bytes].concat());
            assert_eq!(Schema::read(&section), Ok(asked));
        }
    }
    let with = |tail: &[u8]| {
        let mut section = plain.clone();
        section.extend_from_slice(tail);
        let len = (section.len() - 8) as u32;
        section[4..8].copy_from_slice(&len.to_le_bytes());
        Schema::read(&section)
    };
    assert_eq!(
        with(&[0, 0, 0, 0, 0, 1, 1]).map(|s| s.admission.asks()),
        Ok(true)
    );
    for tail in [
        &[0, 0, 0, 0, 0, 0, 0][..],
        &[1, 0, 0, 0, 0, 0, 0],
        &[0, 0, 0, 0, 0, 1],
        &[0, 0, 0, 0, 0, 1, 1, 0],
        &[0, 0, 0, 0, 0, 2, 0],
    ] {
        assert_eq!(with(tail), Err(SchemaError::Undecodable), "{tail:?}");
    }
}

/// A guard sits on a command alone, with no role and not linearizable, an
/// auth guard's name 1 to 64 bytes, a kernel guard's a device kernel of
/// the program; the credential chip's mark is the section's last byte.
#[test]
fn credential_guards_validate_and_the_mark_is_last() {
    use vos_agent_abi::ids::Principal;
    use vos_agent_abi::schema::{CredentialGuard, MethodSchema, Schema, SchemaError};
    let auth = |name: &[u8]| CredentialGuard::Auth {
        name: name.to_vec(),
        once: true,
    };
    let guarded = |kind, credential| MethodSchema {
        id: MethodId(3),
        name: b"vote".to_vec(),
        kind,
        role: None,
        gas: None,
        linearizable: false,
        credential: Some(Box::new(credential)),
    };
    let schema = |methods| Schema {
        methods,
        credentials: true,
        admission: Default::default(),
    };
    let fine = schema(vec![
        guarded(Kind::Command, auth(b"vote")),
        MethodSchema {
            id: MethodId(4),
            ..guarded(Kind::Command, CredentialGuard::Owner)
        },
    ]);
    let section = fine.section();
    assert_eq!(Schema::read(&section), Ok(fine.clone()));
    // A section with no guard and no mark is the methods' alone, as before
    // guards were; the mark alone follows them.
    let unguarded = |credentials| Schema {
        methods: vec![MethodSchema {
            credential: None,
            ..guarded(Kind::Command, CredentialGuard::Owner)
        }],
        credentials,
        admission: Default::default(),
    };
    let plain = unguarded(false).section();
    let marked = unguarded(true).section();
    assert_eq!(&marked[plain.len()..], [1, 0, 0, 0, 0]);
    assert_eq!(&plain[4..8], &((plain.len() - 8) as u32).to_le_bytes());
    assert_eq!(Schema::read(&plain), Ok(unguarded(false)));
    assert_eq!(Schema::read(&marked), Ok(unguarded(true)));
    let mut empty = plain.clone();
    empty.extend_from_slice(&[0, 0, 0, 0, 0]);
    let len = (empty.len() - 8) as u32;
    empty[4..8].copy_from_slice(&len.to_le_bytes());
    assert_eq!(
        Schema::read(&empty),
        Err(SchemaError::Undecodable),
        "an empty mark"
    );
    assert!(fine.guards_stock());
    let kernel = |name: &[u8]| CredentialGuard::Kernel {
        name: name.to_vec(),
    };
    let device = MethodSchema {
        id: MethodId(5),
        name: b"spend".to_vec(),
        credential: None,
        ..guarded(Kind::Device, CredentialGuard::Owner)
    };
    let own = schema(vec![
        guarded(Kind::Command, kernel(b"spend")),
        device.clone(),
    ]);
    assert_eq!(Schema::read(&own.section()), Ok(own.clone()));
    assert!(
        !own.guards_stock(),
        "a kernel guard needs no credential chip"
    );
    let refused = MethodId(3);
    for methods in [
        vec![guarded(Kind::Query, CredentialGuard::Owner)],
        vec![guarded(Kind::Workflow, auth(b"vote"))],
        vec![guarded(Kind::Command, auth(b""))],
        vec![guarded(Kind::Command, auth(&[b'n'; 65]))],
        vec![MethodSchema {
            role: Some(b"minter".to_vec()),
            ..guarded(Kind::Command, CredentialGuard::Owner)
        }],
        vec![guarded(Kind::Command, kernel(b"spend"))],
        vec![guarded(Kind::Command, kernel(b"vote"))],
        vec![guarded(Kind::Command, kernel(b"other")), device.clone()],
        vec![
            guarded(Kind::Command, kernel(b"spend")),
            MethodSchema {
                kind: Kind::Stating,
                ..device.clone()
            },
        ],
    ] {
        assert_eq!(
            Schema::read(&schema(methods).section()),
            Err(SchemaError::Credential(refused))
        );
    }
    let longest = schema(vec![guarded(Kind::Command, auth(&[b'n'; 64]))]);
    assert_eq!(Schema::read(&longest.section()), Ok(longest));

    let anonymous = Principal::Anonymous {
        scope: [1; 32],
        nullifier: [2; 32],
    };
    let owner = Principal::Owner([3; 32]);
    let proven = Principal::Kernel { program: [4; 32] };
    assert!(anonymous.admitted_by(&auth(b"vote")) && !owner.admitted_by(&auth(b"vote")));
    assert!(
        owner.admitted_by(&CredentialGuard::Owner)
            && !anonymous.admitted_by(&CredentialGuard::Owner)
    );
    assert!(!Principal::Client([3; 32]).admitted_by(&CredentialGuard::Owner));
    assert!(proven.admitted_by(&kernel(b"spend")) && !anonymous.admitted_by(&kernel(b"spend")));
    assert!(!proven.admitted_by(&auth(b"vote")) && !proven.admitted_by(&CredentialGuard::Owner));
    assert!(anonymous.is_credential() && owner.is_credential() && proven.is_credential());
    assert_eq!(proven.encode()[0], 7, "a kernel's origin at index 7");
    assert!(!Principal::Client([0; 32]).is_credential());
}

/// A method's schema encodes as the agent and the node read it: its id,
/// name, kind, role, gas, marking and credential guard, in that order.
#[test]
fn method_schemas_encode_field_by_field() {
    use vos_agent_abi::schema::MethodSchema;
    let method = MethodSchema {
        id: MethodId(0x0102_0304),
        name: b"get".to_vec(),
        kind: Kind::Query,
        role: Some(b"r".to_vec()),
        gas: Some(5),
        linearizable: true,
        credential: None,
    };
    assert_eq!(
        method.encode(),
        hex("0403020103000000676574010101000000720105000000000000000100")
    );
    let guarded = MethodSchema {
        kind: Kind::Command,
        role: None,
        gas: None,
        linearizable: false,
        credential: Some(Box::new(vos_agent_abi::schema::CredentialGuard::Auth {
            name: b"v".to_vec(),
            once: true,
        })),
        ..method.clone()
    };
    assert_eq!(
        guarded.encode(),
        hex("0403020103000000676574000000000100010000007601")
    );
    let proven = MethodSchema {
        credential: Some(Box::new(vos_agent_abi::schema::CredentialGuard::Kernel {
            name: b"k".to_vec(),
        })),
        ..guarded
    };
    assert_eq!(
        proven.encode(),
        hex("0403020103000000676574000000000102010000006b")
    );
}

#[test]
fn kinds_encode_as_the_index_the_agent_passes() {
    assert_eq!(Kind::Command.encode(), [0]);
    assert_eq!(Kind::Query.encode(), [1]);
    assert_eq!(Kind::Attestable.encode(), [2]);
    assert_eq!(Kind::Workflow.encode(), [3]);
    assert_eq!(Kind::Stating.encode(), [4]);
    assert_eq!(Kind::Reading.encode(), [5]);
    assert_eq!(Kind::Device.encode(), [6]);
    assert_eq!(Kind::Merge.encode(), [7]);
    assert!(Kind::decode(&[8]).is_err());
}

/// A row operation's rows register: the tag, the transform's tag, the
/// kind, then a merge field's keep; any other value is refused.
#[test]
fn rows_registers_keep_their_bits() {
    let table = Rows::Table {
        tag: 0xa1b2_c3d4,
        transform: Transform::Ordered,
    };
    let committed = Rows::Committed {
        tag: 7,
        transform: Transform::Hashed,
    };
    assert_eq!(Rows::Struct.register(), 0);
    assert_eq!(table.register(), 0x0000_0101_a1b2_c3d4);
    assert_eq!(committed.register(), 0x0000_0200_0000_0007);
    for rows in [Rows::Struct, table, committed] {
        assert_eq!(Rows::from_register(rows.register()), Some(rows));
        assert!(!MergeRows::is(rows.register()));
    }
    for refused in [
        1,
        1 << 32,
        2 << 32 | 1 << 40,
        3 << 40,
        1 << 48 | 1 << 40,
        u64::MAX,
    ] {
        assert_eq!(Rows::from_register(refused), None, "{refused:#x}");
    }
    // A merge field's: kind 3, its keep above it.
    let merge = |keep| MergeRows {
        tag: 9,
        transform: Transform::Ordered,
        keep,
    };
    assert_eq!(merge(Keep::Latest).register(), 0x0000_0301_0000_0009);
    assert_eq!(merge(Keep::Earliest).register(), 0x0001_0301_0000_0009);
    for keep in [Keep::Latest, Keep::Earliest] {
        let register = merge(keep).register();
        assert!(MergeRows::is(register));
        assert_eq!(MergeRows::from_register(register), Some(merge(keep)));
        assert_eq!(Rows::from_register(register), None);
    }
    for refused in [table.register(), 2 << 48 | 3 << 40, 3 << 40 | 2 << 32] {
        assert_eq!(MergeRows::from_register(refused), None, "{refused:#x}");
    }
}

/// The failure and refusal codes keep their values, each a little-endian
/// `u32` wherever it is carried; a code outside its set does not decode.
#[test]
fn codes_keep_their_values() {
    let failures = [
        (Failure::Handler, 1),
        (Failure::Trapped, 2),
        (Failure::OutOfGas, 3),
        (Failure::Cap, 4),
        (Failure::Forbidden, 5),
        (Failure::Unknown, 6),
        (Failure::Cycle, 7),
        (Failure::Depth, 8),
        (Failure::InRefine, 9),
        (Failure::TimedOut, 10),
        (Failure::Unloadable, 11),
        (Failure::Expired, 12),
        (Failure::Target, 13),
        (Failure::Space, 14),
        (Failure::Credentials, 15),
        (Failure::Admission, 16),
    ];
    for (failure, code) in failures {
        assert_eq!(failure.code(), code);
        assert_eq!(Failure::from_code(code), Some(failure));
        assert_eq!(failure.encode(), code.to_le_bytes());
    }
    let refusals = [
        (Refusal::Sequence, 1),
        (Refusal::Expired, 2),
        (Refusal::Unreadable, 3),
        (Refusal::StaleSession, 4),
        (Refusal::SessionsFull, 5),
        (Refusal::KeySessionsFull, 6),
        (Refusal::CredentialExpired, 7),
        (Refusal::Replayed, 8),
        (Refusal::StaleRoot, 9),
        (Refusal::Once, 10),
        (Refusal::Format, 11),
        (Refusal::Release, 12),
        (Refusal::Caller, 13),
    ];
    for (refusal, code) in refusals {
        assert_eq!(refusal.code(), code);
        assert_eq!(Refusal::from_code(code), Some(refusal));
        assert_eq!(refusal.encode(), code.to_le_bytes());
    }
    for outside in [0u32, 17, u32::MAX] {
        assert!(Failure::decode(&outside.to_le_bytes()).is_err());
    }
    // An install's refusal, its failure's detail.
    use vos_agent_abi::abi::cap::{Refused, Target};
    let target = Refused::Target { agent: Target::Jam };
    assert_eq!(target.encode(), [0, 1]);
    assert_eq!(target.failure(), Failure::Target);
    let space = Refused::Space {
        space: vos_agent_abi::SpaceId([0xa1; 32]),
        clock: vos_agent_abi::WindowClock {
            origin_ms: 1,
            length_ms: 600_000,
        },
    };
    assert_eq!(
        space.encode(),
        [
            &[5u8][..],
            &[0xa1; 32],
            &1u64.to_le_bytes(),
            &600_000u64.to_le_bytes()
        ]
        .concat()
    );
    assert_eq!(space.failure(), Failure::Space);
    let gas = Refused::KernelGas {
        method: vos_agent_abi::ids::MethodId(3),
        gas: 5,
        most: 4,
    };
    assert_eq!(
        gas.encode(),
        [
            &[4u8, 3, 0, 0, 0][..],
            &5u64.to_le_bytes(),
            &4u64.to_le_bytes()
        ]
        .concat()
    );
    assert_eq!(gas.failure(), Failure::Cap);
    for outside in [0u32, 14, u32::MAX] {
        assert!(Refusal::decode(&outside.to_le_bytes()).is_err());
    }
    let failed = Outcome::Failed {
        code: Failure::Forbidden,
        detail: vec![7],
    };
    assert_eq!(failed.encode(), [1, 5, 0, 0, 0, 1, 0, 0, 0, 7]);
    let refused = Step::Refused {
        input: InputRef::Admin,
        code: Refusal::Expired,
    };
    assert_eq!(refused.encode(), [1, 2, 2, 0, 0, 0]);
    let started = Outcome::Started(WorkflowId(7));
    assert_eq!(started.encode(), [&[2][..], &7u64.to_le_bytes()].concat());
    let due = InputRef::Due {
        workflow: WorkflowId(7),
    };
    assert_eq!(due.encode(), [&[4][..], &7u64.to_le_bytes()].concat());
}

/// An agent's id is its creator's number over 24 bits of its serial.
#[test]
fn an_agent_id_holds_its_creator_and_serial() {
    let agent = vos_agent_abi::ids::AgentId::new(0x0a, 0x0b_0c0d);
    assert_eq!(agent, vos_agent_abi::ids::AgentId(0x0a0b_0c0d));
    assert_eq!(agent.creator(), 0x0a);
    assert_eq!(agent.serial(), 0x0b_0c0d);
}
