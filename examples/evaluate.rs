//! Measures device IDs and similarity on labelled visits.
//!
//! ```bash
//! cargo run --release --example evaluate -- visits.jsonl
//! ```
//!
//! Every line is one visit. `device` is your own label for the real device, such as a
//! login or a long-lived cookie:
//!
//! ```json
//! {"device": "d1", "client": {"timezone": "UTC"}, "headers": [["Accept", "*/*"]], "ja4": null}
//! ```
//!
//! Every pair of visits is compared, so use at most a few thousand.

use rust_fingerprint::{
    normalize, similarity, ClientSignals, DeviceId, IdKey, ServerSignals, Weights,
};
use serde::Deserialize;

use std::error::Error;

/// Pairs with less in common than this are counted as not recognized
const MIN_COVERAGE: f64 = 0.5;

#[derive(Deserialize)]
struct Visit {
    device: String,
    client: ClientSignals,
    #[serde(default)]
    headers: Vec<(String, String)>,
    #[serde(default)]
    ja4: Option<String>,
}

fn main() -> Result<(), Box<dyn Error>> {
    let path = std::env::args()
        .nth(1)
        .ok_or("usage: evaluate <visits.jsonl>")?;
    // The IDs are only compared with each other, so any key will do
    let key = IdKey::new([0; 32])?;

    let mut visits = Vec::new();
    for (index, line) in std::fs::read_to_string(&path)?.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let visit: Visit =
            serde_json::from_str(line).map_err(|e| format!("line {}: {e}", index + 1))?;
        let server = ServerSignals {
            headers: visit.headers,
            ja4: visit.ja4,
        };
        let signals = normalize(&visit.client, &server);
        let id = DeviceId::compute(&signals, &key);
        visits.push((visit.device, signals, id));
    }

    // (score, equal IDs) of every pair
    let mut same = Vec::new();
    let mut different = Vec::new();
    let weights = Weights::default();
    for (index, (device_a, a, id_a)) in visits.iter().enumerate() {
        for (device_b, b, id_b) in &visits[index + 1..] {
            let score = similarity(a, b, &weights)
                .filter(|s| s.coverage >= MIN_COVERAGE)
                .map_or(0.0, |s| s.score);
            let ids_match = id_a.is_some() && id_a == id_b;
            let pairs = if device_a == device_b {
                &mut same
            } else {
                &mut different
            };
            pairs.push((score, ids_match));
        }
    }
    if same.is_empty() || different.is_empty() {
        return Err("need several visits of one device, and at least two devices".into());
    }

    println!(
        "{} visits, {} pairs of the same device, {} pairs of different devices",
        visits.len(),
        same.len(),
        different.len()
    );
    println!(
        "visits without an ID: {}\n",
        visits.iter().filter(|(_, _, id)| id.is_none()).count()
    );
    println!("method            missed   confused");
    let print = |name: &str, is_match: &dyn Fn(&(f64, bool)) -> bool| {
        let missed = share(&same, |pair| !is_match(pair));
        let confused = share(&different, is_match);
        println!("{name:<15} {missed:>7.2}% {confused:>9.2}%");
    };
    print("device ID", &|pair| pair.1);
    for threshold in [0.5, 0.6, 0.7, 0.75, 0.8, 0.85, 0.9, 0.95, 1.0] {
        print(&format!("score >= {threshold:.2}"), &|pair| {
            pair.0 >= threshold
        });
    }
    println!("\nmissed:   same device, not recognized");
    println!("confused: different devices, taken for one");
    Ok(())
}

fn share<T>(items: &[T], matches: impl Fn(&T) -> bool) -> f64 {
    let count = items.iter().filter(|item| matches(item)).count();
    100.0 * count as f64 / items.len() as f64
}
