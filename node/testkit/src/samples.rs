//! What a bench says of the times it took.

use std::time::Duration;

/// The median and the 99th percentile of `samples`, by nearest rank, in
/// `unit`s: both zero without samples.
pub fn percentiles(mut samples: Vec<Duration>, unit: Duration) -> (f64, f64) {
    if samples.is_empty() {
        return (0.0, 0.0);
    }
    samples.sort();
    let at = |fraction: f64| {
        let rank = (samples.len() as f64 * fraction).ceil() as usize;
        samples[rank.max(1) - 1].div_duration_f64(unit)
    };
    (at(0.5), at(0.99))
}
