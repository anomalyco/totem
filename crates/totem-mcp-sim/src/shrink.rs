//! Delta debugging preserves the exact invariant, not just any failure.
use super::*;

pub async fn minimize(
    mut trace: Vec<SimStep>,
    mut reproduces: impl AsyncFnMut(&[SimStep]) -> bool,
) -> Vec<SimStep> {
    let mut granularity = 2;
    while !trace.is_empty() {
        let size = trace.len().div_ceil(granularity);
        let mut smaller = None;
        for i in (0..trace.len()).step_by(size) {
            let mut candidate = trace.clone();
            candidate.drain(i..(i + size).min(trace.len()));
            if reproduces(&candidate).await {
                smaller = Some(candidate);
                break;
            }
        }
        if let Some(smaller) = smaller {
            trace = smaller;
            granularity = 2;
        } else if granularity >= trace.len() {
            break;
        } else {
            granularity = (granularity * 2).min(trace.len());
        }
    }
    trace
}

pub fn regression(seed: u64, fixture: Fixture, steps: &[SimStep]) -> String {
    let json = serde_json::to_string(steps).unwrap();
    format!("#[test]\nfn regression_{seed}() {{\n    driver::replay({seed}, Fixture::{fixture:?}, {json:?}).unwrap();\n}}")
}
