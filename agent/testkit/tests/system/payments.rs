//! The ledger, `Payments`: its accounts opened by invitation, minted by
//! its operator and paid from by their owners' proofs, each payment key
//! once; and what its rules refuse.

use vos_agent_abi::Encode;
use vos_agent_abi::abi::Failure;
use vos_agent_abi::credentials::Digest;
use vos_agent_abi::result::Run;
use vos_payments::wire::{PaymentError, external_id};
use vos_testkit::World;
use vos_testkit::owner;
use vos_testkit::world::Raw;
use vos_wire::batch::Input;

use crate::{ALICE, BOB, HOME, PAYMENTS, error, failed, home, ok, owned};

/// An account `name` invited for `owner` and opened, in one batch whose
/// time the invitation expires at, minted `amount`.
fn account(world: &mut World, name: &str, owner: Digest, amount: u64) {
    let name = name.as_bytes().to_vec();
    let expiry = world.now;
    let mut home = world.agent(HOME);
    let mut requests = vec![
        home.request(ALICE, PAYMENTS, "invite", (name.clone(), owner, expiry)),
        home.request(BOB, PAYMENTS, "open", (name.clone(), owner)),
    ];
    if amount > 0 {
        requests.push(home.request(ALICE, PAYMENTS, "mint", (name, amount)));
    }
    for step in home.batch(requests.into_iter().map(Input::Request).collect()) {
        ok(vos_testkit::node::ran(&step));
    }
}

fn balance(world: &World, name: &str) -> Option<u64> {
    world.read(HOME, PAYMENTS, "balance", name.as_bytes().to_vec())
}

/// `ALICE`'s call of the ledger's `name`: its run.
fn operate(world: &mut World, name: &str, arguments: impl Encode) -> Run {
    world.agent(HOME).call(ALICE, PAYMENTS, name, arguments)
}

/// The ledger's error a run failed with.
fn refusal(run: &Run) -> PaymentError {
    error(run)
}

/// Owner proofs pay from the accounts their digests hold: nothing from a
/// digest that holds none or from a frozen account, a rekeyed account from
/// its new owner; a transfer to an account that does not exist refused,
/// the payer's balance kept; an opening for a digest the invitation does
/// not name, or past its expiry, refused.
#[test]
fn owner_proofs_pay_from_the_accounts_they_hold() {
    let mut world = home();
    let (alice, bob) = (owner(1), owner(2));
    account(&mut world, "alice", alice, 100);
    account(&mut world, "bob", bob, 0);

    let mut keys = 0u8;
    let mut pay = |world: &mut World, by: Digest, to: &str, amount: u64| {
        keys += 1;
        let transfer = (to.as_bytes().to_vec(), amount, [keys; 32]);
        owned(world, by, PAYMENTS, "transfer", transfer)
    };
    ok(&pay(&mut world, alice, "bob", 30));
    assert_eq!(
        (balance(&world, "alice"), balance(&world, "bob")),
        (Some(70), Some(30))
    );
    let stranger = pay(&mut world, owner(7), "bob", 1);
    assert_eq!(refusal(&stranger), PaymentError::NotOwner);
    // Its binding digest recorded all the same, and its due row.
    assert_eq!(stranger.writes.len(), 2);
    let short = pay(&mut world, bob, "alice", 31);
    assert_eq!(refusal(&short), PaymentError::Insufficient);
    assert_eq!(
        balance(&world, "bob"),
        Some(30),
        "an account never below zero"
    );

    let nowhere = pay(&mut world, alice, "nobody", 5);
    assert_eq!(refusal(&nowhere), PaymentError::NoAccount);
    assert_eq!(
        balance(&world, "alice"),
        Some(70),
        "the payer's balance kept"
    );

    ok(&operate(&mut world, "freeze", b"alice".to_vec()));
    let frozen = pay(&mut world, alice, "bob", 1);
    assert_eq!(refusal(&frozen), PaymentError::Frozen);

    // A rekey moves the account to a new owner, its balance kept, the
    // freeze lifted: the old owner's proof holds nothing, the new one's
    // pays.
    let renewed = owner(5);
    ok(&operate(&mut world, "rekey", (b"alice".to_vec(), renewed)));
    let old = pay(&mut world, alice, "bob", 1);
    assert_eq!(refusal(&old), PaymentError::NotOwner);
    ok(&pay(&mut world, renewed, "bob", 20));
    assert_eq!(
        (balance(&world, "alice"), balance(&world, "bob")),
        (Some(50), Some(50))
    );

    // The operator's methods are under its role.
    let mint = world
        .agent(HOME)
        .call(BOB, PAYMENTS, "mint", (b"bob".to_vec(), 1u64));
    assert_eq!(failed(&mint), Failure::Forbidden);

    // The invitation names the digest: another's opening is refused.
    let name = b"carol".to_vec();
    let expiry = world.now + 5;
    ok(&operate(
        &mut world,
        "invite",
        (name.clone(), owner(3), expiry),
    ));
    let mut home = world.agent(HOME);
    let wrong = home.call(BOB, PAYMENTS, "open", (name.clone(), owner(4)));
    assert_eq!(refusal(&wrong), PaymentError::NotInvited);
    let late = home
        .at(expiry + 1)
        .call(BOB, PAYMENTS, "open", (name, owner(3)));
    assert_eq!(refusal(&late), PaymentError::Expired);
}

/// The ledger's own refusals: a name or an owner it does not take, a
/// second account for one digest, a rekey onto a digest that holds one, a
/// payment to oneself or of nothing, a mint past `u64::MAX`; a frozen
/// account still credited; a digest's own account read by it; and every
/// balance the issuance's mints, so the ledger conserves.
#[test]
fn the_ledger_refuses_what_its_rules_refuse_and_conserves() {
    let mut world = home();
    let (alice, bob) = (owner(1), owner(2));
    account(&mut world, "alice", alice, 100);
    account(&mut world, "bob", bob, 5);
    let refused = |world: &mut World, name: &str, arguments: Vec<u8>| {
        refusal(&operate(world, name, Raw(&arguments)))
    };
    let expiry = world.now + 5;
    let invite = |name: &[u8], owner: Digest| (name.to_vec(), owner, expiry).encode();
    assert_eq!(
        refused(&mut world, "invite", invite(b"", owner(3))),
        PaymentError::BadName
    );
    assert_eq!(
        refused(&mut world, "invite", invite(b"a b", owner(3))),
        PaymentError::BadName
    );
    assert_eq!(
        refused(&mut world, "invite", invite(b"carol", [0xff; 32])),
        PaymentError::BadOwner
    );
    assert_eq!(
        refused(&mut world, "invite", invite(b"bob2", bob)),
        PaymentError::Exists
    );
    let rekey = |name: &[u8], owner: Digest| (name.to_vec(), owner).encode();
    assert_eq!(
        refused(&mut world, "rekey", rekey(b"alice", bob)),
        PaymentError::Exists
    );
    assert_eq!(
        refused(&mut world, "rekey", rekey(b"alice", [0xff; 32])),
        PaymentError::BadOwner
    );
    let mint = (b"bob".to_vec(), u64::MAX).encode();
    assert_eq!(refused(&mut world, "mint", mint), PaymentError::Overflow);
    let mint = (b"bob".to_vec(), 0u64).encode();
    assert_eq!(refused(&mut world, "mint", mint), PaymentError::NoAmount);

    let mut keys = 0u8;
    let mut pay = |world: &mut World, to: &str, amount: u64| {
        keys += 1;
        let transfer = (to.as_bytes().to_vec(), amount, [keys; 32]);
        owned(world, alice, PAYMENTS, "transfer", transfer)
    };
    let same = pay(&mut world, "alice", 1);
    assert_eq!(refusal(&same), PaymentError::SamePayee);
    let nothing = pay(&mut world, "bob", 0);
    assert_eq!(refusal(&nothing), PaymentError::NoAmount);

    // A frozen account takes credits; its debits wait for a rekey.
    ok(&operate(&mut world, "freeze", b"bob".to_vec()));
    ok(&pay(&mut world, "bob", 10));
    let held: Option<(Vec<u8>, (Digest, u64, bool))> = world.read(HOME, PAYMENTS, "held", bob);
    assert_eq!(held, Some((b"bob".to_vec(), (bob, 15, true))));
    let account: Option<(Digest, u64, bool)> =
        world.read(HOME, PAYMENTS, "account", b"alice".to_vec());
    assert_eq!(account, Some((alice, 90, false)));
    let none: Option<(Vec<u8>, (Digest, u64, bool))> = world.read(HOME, PAYMENTS, "held", owner(9));
    assert_eq!(none, None);
    // What was minted, 105, is what the accounts hold.
    assert_eq!(
        balance(&world, "alice").unwrap() + balance(&world, "bob").unwrap(),
        105
    );
}

/// A payer's key pays once: a second transfer under it, in a proof made
/// after the first's expiry and for another amount, is refused `Paid` and
/// moves nothing; another key pays; `paid` answers by the transfer's
/// external id, naming no owner, and a failed transfer spends no key.
#[test]
fn a_payment_key_pays_once() {
    let mut world = home();
    let (alice, bob) = (owner(1), owner(2));
    account(&mut world, "alice", alice, 100);
    account(&mut world, "bob", bob, 0);
    let pay = |world: &mut World, amount: u64, key: [u8; 32]| {
        owned(
            world,
            alice,
            PAYMENTS,
            "transfer",
            (b"bob".to_vec(), amount, key),
        )
    };
    let paid = |world: &World, payer: &Digest, key: [u8; 32]| -> bool {
        world.read(HOME, PAYMENTS, "paid", external_id(payer, &key))
    };
    let (key, other) = ([7; 32], [8; 32]);
    assert!(!paid(&world, &alice, key));
    let short = pay(&mut world, 101, key);
    assert_eq!(refusal(&short), PaymentError::Insufficient);
    assert!(
        !paid(&world, &alice, key),
        "a failed transfer spends no key"
    );
    ok(&pay(&mut world, 30, key));
    assert!(paid(&world, &alice, key));
    world.pass(3_600_000);
    let again = pay(&mut world, 30, key);
    assert_eq!(refusal(&again), PaymentError::Paid);
    let changed = pay(&mut world, 5, key);
    assert_eq!(refusal(&changed), PaymentError::Paid);
    assert_eq!(
        (balance(&world, "alice"), balance(&world, "bob")),
        (Some(70), Some(30))
    );
    // The same key is another payer's own.
    assert!(!paid(&world, &bob, key));
    ok(&pay(&mut world, 5, other));
    assert_eq!(balance(&world, "bob"), Some(35));
}
