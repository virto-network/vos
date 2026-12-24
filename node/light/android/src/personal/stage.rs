// SPDX-FileCopyrightText: 2026 Virto
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Where a personal flow is, in the words its screen shows: no secret and no
//! value in them.

use vos_light::space::Stage;

/// What a flow is doing at `stage`; a pairing's as the device that shows its
/// code says it (`opener`), or the one that scanned it.
pub(super) fn words(stage: Stage, opener: bool) -> String {
    let step = match stage {
        Stage::Reaching => return "Reaching your home…".into(),
        Stage::Proving => return "Proving your device…".into(),
        Stage::WritingKit => return "Writing your kit…".into(),
        Stage::Joining => return "Joining…".into(),
        Stage::Leaving => {
            return "Your agent took this phone's removal: reading it through, then clearing \
                    this phone…"
                .into();
        }
        Stage::Scanned => 1,
        Stage::Checked | Stage::HandingOver => 2,
        Stage::Approving => 3,
    };
    pairing(step, opener)
}

/// A pairing's steps, those before `at` ticked and the one under way said:
/// the new device is approved by the opener's admin key.
fn pairing(at: usize, opener: bool) -> String {
    let approve = if opener {
        "approve it with your admin key"
    } else {
        "approve on the other phone"
    };
    ["scan", "check", "handing over your keys", approve, "done"]
        .iter()
        .enumerate()
        .map(|(step, words)| match step.cmp(&at) {
            std::cmp::Ordering::Less => format!("{words} ✓"),
            std::cmp::Ordering::Equal => format!("{words}…"),
            std::cmp::Ordering::Greater => (*words).to_owned(),
        })
        .collect::<Vec<_>>()
        .join(" · ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_flow_says_where_it_is() {
        assert_eq!(words(Stage::WritingKit, false), "Writing your kit…");
        assert_eq!(
            words(Stage::HandingOver, false),
            "scan ✓ · check ✓ · handing over your keys… · approve on the other phone · done"
        );
        assert_eq!(
            words(Stage::Approving, true),
            "scan ✓ · check ✓ · handing over your keys ✓ · approve it with your admin key… · done"
        );
    }
}
