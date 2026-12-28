//! The names of `Personal`'s stored tables, held for good: the rows an
//! installed agent keeps are found by them, whatever the state's structs
//! call their fields and whichever group holds them.

use vos_chip::abi::Rows;
use vos_chip::ids::derive_id;
use vos_chip::keys::Transform::{Hashed, Ordered};
use vos_chip::state::load;

use crate::{ControlLog, Devices, Inbox, Operations, Personal, RecoveryKit, Scopes, Terms};

/// It compiles only while every table is held to its name: each pattern
/// names every field of its struct, and each binding is used.
#[test]
#[deny(unused_variables)]
fn every_table_keeps_its_stored_name() {
    let Personal {
        admitted,
        home,
        devices,
        operations,
        log,
        kit,
        scopes,
        inbox,
        terms,
    } = load();
    let Devices {
        by_id,
        live,
        frozen,
        seen,
        alive,
        removals,
        gone,
    } = devices;
    let Operations {
        by_index,
        open,
        due,
        against,
        kinds,
        signed,
        claimed,
        ready,
        cosigning,
        vetoes,
        vetoed,
        rivals,
        resolutions,
        resolving,
    } = operations;
    let ControlLog {
        entries: log_entries,
        head,
        floor,
        evidenced,
        group,
        commits,
        votes,
    } = log;
    let RecoveryKit {
        entries: kit_entries,
        secrets,
        deposits,
        recovery,
    } = kit;
    let Scopes {
        positions,
        envelopes,
        bodies,
        ids,
        pushed,
        acks,
    } = scopes;
    let Inbox {
        items,
        slots,
        closing,
    } = inbox;
    let Terms {
        lease,
        policy,
        usage,
        shares,
    } = terms;
    let stored = [
        ("admitted", Hashed, admitted.rows()),
        ("home", Hashed, home.rows()),
        ("devices", Ordered, by_id.rows()),
        ("live", Ordered, live.rows()),
        ("frozen", Hashed, frozen.rows()),
        ("seen", Hashed, seen.rows()),
        ("alive", Hashed, alive.rows()),
        ("removals", Hashed, removals.rows()),
        ("gone", Hashed, gone.rows()),
        ("operations", Hashed, by_index.rows()),
        ("open", Ordered, open.rows()),
        ("due", Ordered, due.rows()),
        ("against", Ordered, against.rows()),
        ("kinds", Hashed, kinds.rows()),
        ("signed", Ordered, signed.rows()),
        ("claimed", Hashed, claimed.rows()),
        ("ready", Ordered, ready.rows()),
        ("cosigning", Ordered, cosigning.rows()),
        ("vetoes", Ordered, vetoes.rows()),
        ("vetoed", Ordered, vetoed.rows()),
        ("rivals", Hashed, rivals.rows()),
        ("resolutions", Ordered, resolutions.rows()),
        ("resolving", Ordered, resolving.rows()),
        ("log", Ordered, log_entries.rows()),
        ("head", Hashed, head.rows()),
        ("floor", Hashed, floor.rows()),
        ("evidenced", Hashed, evidenced.rows()),
        ("group", Hashed, group.rows()),
        ("commits", Hashed, commits.rows()),
        ("votes", Ordered, votes.rows()),
        ("kit", Hashed, kit_entries.rows()),
        ("secrets", Hashed, secrets.rows()),
        ("deposits", Hashed, deposits.rows()),
        ("recovery", Hashed, recovery.rows()),
        ("scopes", Hashed, positions.rows()),
        ("envelopes", Ordered, envelopes.rows()),
        ("bodies", Hashed, bodies.rows()),
        ("ids", Hashed, ids.rows()),
        ("pushed", Ordered, pushed.rows()),
        ("acks", Ordered, acks.rows()),
        ("inbox", Ordered, items.rows()),
        ("slots", Hashed, slots.rows()),
        ("closing", Ordered, closing.rows()),
        ("lease", Hashed, lease.rows()),
        ("policy", Hashed, policy.rows()),
        ("usage", Hashed, usage.rows()),
        ("shares", Hashed, shares.rows()),
    ];
    for (name, transform, rows) in stored {
        let tag = derive_id("vos/table/", name);
        assert_eq!(rows, Rows::Table { tag, transform }, "{name}");
    }
}
