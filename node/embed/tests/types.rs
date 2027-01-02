//! An app that depends on this crate alone names what it needs from it: its
//! own argument and error types, derived, and a chip's schema.

use vos_embed::{Decode, Device, Encode, Error, Failure, Kind, MethodSchema, scale};
use vos_testkit::programs;

/// The ledger's `transfer` takes these, in this order.
#[derive(Encode)]
struct Transfer {
    from: u64,
    to: u64,
    amount: u64,
}

/// The ledger's error, as the app knows it.
#[derive(Debug, PartialEq, Decode)]
enum LedgerError {
    #[codec(index = 0)]
    InsufficientFunds,
}

/// What the ledger's `mint` takes, the codec named where it is derived.
#[derive(Encode)]
#[codec(crate = vos_embed::scale)]
struct Mint {
    to: u64,
    amount: u64,
}

#[test]
fn an_app_derives_its_own_types_and_reads_a_schema() {
    let dir = tempfile::tempdir().unwrap();
    let device = Device::open(dir.path(), &programs::program_package("vos-agent"))
        .wait()
        .unwrap();
    let agent = device.create().wait().unwrap();
    let ledger = agent.install(&programs::package("ledger")).wait().unwrap();
    let mint = Mint { to: 1, amount: 10 };
    assert_eq!(ledger.call::<_, u64>("mint", &mint).wait(), Ok(10));
    let transfer = |amount| {
        let transfer = Transfer {
            from: 1,
            to: 2,
            amount,
        };
        ledger.call::<_, ()>("transfer", &transfer).wait()
    };
    assert_eq!(transfer(4), Ok(()));
    let refused = transfer(100).unwrap_err();
    assert_eq!(refused.refusal(), Some(LedgerError::InsufficientFunds));
    assert_eq!(ledger.query::<_, u64>("balance", &2u64).wait(), Ok(4));

    let schema = ledger.schema().wait().unwrap();
    let named = |name: &str| -> &MethodSchema {
        let mut methods = schema.methods.iter();
        methods
            .find(|method| method.name == name.as_bytes())
            .unwrap()
    };
    assert_eq!(named("mint").kind, Kind::Command);
    assert_eq!(named("mint").role.as_deref(), Some(&b"minter"[..]));
    assert_eq!(named("balance").kind, Kind::Query);
    let limit = Error::Failed("mint".into(), Failure::OutOfGas);
    assert!(limit.to_string().contains("ran longer than its limit"));
}
