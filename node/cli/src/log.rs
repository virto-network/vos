//! The node's log, on standard error, as `VOS_LOG` asks: a level for every
//! target, levels for some, or both, comma-separated
//! (`info,chip=debug`).

use tracing_subscriber::filter::{LevelFilter, Targets};
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;

/// The prover library's crates, by the start of their targets.
const STWO: &str = "stwo";

/// Write the process's log from here on.
pub(crate) fn start() {
    let asked = std::env::var_os("VOS_LOG").map(|asked| asked.to_string_lossy().into_owned());
    let understood = parse(asked.as_deref().unwrap_or_default());
    tracing_subscriber::registry()
        .with(tracing_subscriber::fmt::layer().with_writer(std::io::stderr))
        .with(targets(understood.clone().unwrap_or_default()))
        .init();
    if understood.is_none() {
        tracing::warn!(?asked, "VOS_LOG is not understood: the log is at info");
    }
}

/// The levels `asked` names, comma-separated, each a level or
/// `target=level`; `None` when a part is neither, such as a target alone.
/// An empty part asks for nothing.
fn parse(asked: &str) -> Option<Targets> {
    let parts = asked.split(',').map(str::trim);
    let parts: Vec<&str> = parts.filter(|part| !part.is_empty()).collect();
    if parts.is_empty() {
        return Some(Targets::new());
    }
    let named = |part: &&str| {
        let (target, level) = part.split_once('=').unwrap_or(("all", part));
        !target.is_empty() && !level.is_empty() && level.parse::<LevelFilter>().is_ok()
    };
    if !parts.iter().all(named) {
        return None;
    }
    parts.join(",").parse().ok()
}

/// The level of each target that `asked` names, and for the others the one
/// it names for all, `info` if none. The prover library's lines (a proof's
/// size estimates) are at `warn` at most, whatever it names.
fn targets(asked: Targets) -> Targets {
    let level = asked.default_level().unwrap_or(LevelFilter::INFO);
    let named = asked.into_iter().map(|(target, level)| {
        let level = match target.starts_with(STWO) {
            true => level.min(LevelFilter::WARN),
            false => level,
        };
        (target, level)
    });
    Targets::new()
        .with_default(level)
        .with_target(STWO, level.min(LevelFilter::WARN))
        .with_targets(named)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The most verbose level each of `chip`, a node's target and a prover
    /// library's is written at.
    fn levels(asked: Option<&str>) -> [LevelFilter; 3] {
        let targets = targets(parse(asked.unwrap_or_default()).unwrap_or_default());
        ["chip", "vos_node::host", "stwo_prover::core"].map(|target| {
            [
                LevelFilter::TRACE,
                LevelFilter::DEBUG,
                LevelFilter::INFO,
                LevelFilter::WARN,
                LevelFilter::ERROR,
            ]
            .into_iter()
            .find(|level| targets.would_enable(target, &level.into_level().expect("a level")))
            .unwrap_or(LevelFilter::OFF)
        })
    }

    #[test]
    fn each_target_takes_the_level_named_for_it() {
        const DEBUG: LevelFilter = LevelFilter::DEBUG;
        const INFO: LevelFilter = LevelFilter::INFO;
        const WARN: LevelFilter = LevelFilter::WARN;
        const ERROR: LevelFilter = LevelFilter::ERROR;
        const OFF: LevelFilter = LevelFilter::OFF;
        for (asked, expected) in [
            (None, [INFO, INFO, WARN]),
            (Some("debug"), [DEBUG, DEBUG, WARN]),
            (Some("error"), [ERROR, ERROR, ERROR]),
            (Some("info,chip=debug"), [DEBUG, INFO, WARN]),
            (Some("chip=debug"), [DEBUG, INFO, WARN]),
            (Some("info, chip=debug,"), [DEBUG, INFO, WARN]),
            (Some(""), [INFO, INFO, WARN]),
            (Some("debug,chip=off"), [OFF, DEBUG, WARN]),
            // No proof's size, whatever names its target.
            (
                Some("stwo=trace,stwo_prover::core=info"),
                [INFO, INFO, WARN],
            ),
        ] {
            assert_eq!(levels(asked), expected, "{asked:?}");
        }
    }
    /// A value with a part that is neither a level nor a target with one is
    /// not understood, whatever its other parts: the log is as with none.
    #[test]
    fn a_value_not_understood_asks_for_nothing() {
        for asked in [
            "inof",
            "chip",
            "c",
            "vos",
            "debug,chip",
            "chip=",
            "=debug",
            "chip=loud",
        ] {
            assert!(parse(asked).is_none(), "{asked}");
            assert_eq!(levels(Some(asked)), levels(None), "{asked}");
        }
    }
}
