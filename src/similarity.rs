//! Compares two sets of signals, tolerating small changes.

use crate::normalize::NormalizedSignals;

use std::collections::BTreeSet;

/// How much each signal counts towards [`Similarity::score`]
///
/// Only the proportions matter. The defaults are estimates: calibrate them on your own
/// data, for example with the `evaluate` example. Negative and non-finite weights count
/// as 0.
#[derive(Debug, Clone, PartialEq)]
#[allow(missing_docs)]
pub struct Weights {
    pub os: f64,
    pub browser: f64,
    /// Loses a tenth per major version of difference
    pub browser_major: f64,
    pub platform: f64,
    pub screen_size: f64,
    pub color_depth: f64,
    pub pixel_ratio: f64,
    pub hardware_concurrency: f64,
    pub device_memory: f64,
    pub max_touch_points: f64,
    pub webgl_vendor: f64,
    pub webgl_renderer: f64,
    pub canvas_hash: f64,
    pub audio_hash: f64,
    /// By the share of fonts in common
    pub fonts: f64,
    pub timezone: f64,
    /// By the share of languages in common
    pub languages: f64,
    /// By the number of matching parts, out of three
    pub ja4: f64,
}

impl Default for Weights {
    fn default() -> Self {
        Self {
            os: 10.0,
            browser: 5.0,
            browser_major: 2.0,
            platform: 5.0,
            screen_size: 8.0,
            color_depth: 1.0,
            pixel_ratio: 1.0,
            hardware_concurrency: 5.0,
            device_memory: 4.0,
            max_touch_points: 3.0,
            webgl_vendor: 3.0,
            webgl_renderer: 15.0,
            canvas_hash: 15.0,
            audio_hash: 10.0,
            fonts: 10.0,
            timezone: 5.0,
            languages: 5.0,
            ja4: 5.0,
        }
    }
}

/// Result of [`similarity`]
#[derive(Debug, Clone, PartialEq)]
pub struct Similarity {
    /// From 0 (nothing matches) to 1 (everything compared matches)
    ///
    /// Two devices of the same model can score 1. It is also 0 when nothing could be
    /// compared.
    pub score: f64,
    /// Share of the total weight that both sides had signals for, from 0 to 1
    ///
    /// Do not rely on the score when this is low.
    pub coverage: f64,
    /// Signals that did not match completely
    pub differences: Vec<&'static str>,
}

/// Compare two sets of signals
///
/// Signals missing on either side lower the coverage, not the score. The order of the
/// arguments does not matter. Returns `None` if they were normalized under different
/// schema versions, as equal devices could then look different.
pub fn similarity(
    a: &NormalizedSignals,
    b: &NormalizedSignals,
    weights: &Weights,
) -> Option<Similarity> {
    if a.schema_version != b.schema_version {
        return None;
    }

    let (ua_a, ua_b) = (a.claimed_user_agent(), b.claimed_user_agent());
    let (ca, cb) = (&a.client, &b.client);
    let (screen_a, screen_b) = (ca.screen.as_ref(), cb.screen.as_ref());

    let mut tally = Tally::default();
    tally.add(
        "os",
        weights.os,
        same(ua_a.map(|u| u.os), ua_b.map(|u| u.os)),
    );
    let browser = same(ua_a.map(|u| u.browser), ua_b.map(|u| u.browser));
    tally.add("browser", weights.browser, browser);
    tally.add(
        "browser_major",
        weights.browser_major,
        // Versions of different browsers say nothing about each other
        both(
            ua_a.and_then(|u| u.browser_major),
            ua_b.and_then(|u| u.browser_major),
        )
        .filter(|_| browser == Some(1.0))
        .map(|(a, b)| 1.0 - f64::from(a.abs_diff(b).min(10)) / 10.0),
    );
    tally.add(
        "platform",
        weights.platform,
        same(ca.platform.as_ref(), cb.platform.as_ref()),
    );
    let size = |s: &crate::NormalizedScreen| Some((s.long_side?, s.short_side?));
    tally.add(
        "screen_size",
        weights.screen_size,
        same(screen_a.and_then(size), screen_b.and_then(size)),
    );
    tally.add(
        "color_depth",
        weights.color_depth,
        same(
            screen_a.and_then(|s| s.color_depth),
            screen_b.and_then(|s| s.color_depth),
        ),
    );
    tally.add(
        "pixel_ratio",
        weights.pixel_ratio,
        same(
            screen_a.and_then(|s| s.pixel_ratio_percent),
            screen_b.and_then(|s| s.pixel_ratio_percent),
        ),
    );
    tally.add(
        "hardware_concurrency",
        weights.hardware_concurrency,
        same(ca.hardware_concurrency, cb.hardware_concurrency),
    );
    tally.add(
        "device_memory",
        weights.device_memory,
        same(ca.device_memory_mib, cb.device_memory_mib),
    );
    tally.add(
        "max_touch_points",
        weights.max_touch_points,
        same(ca.max_touch_points, cb.max_touch_points),
    );
    tally.add(
        "webgl_vendor",
        weights.webgl_vendor,
        same(ca.webgl_vendor.as_ref(), cb.webgl_vendor.as_ref()),
    );
    tally.add(
        "webgl_renderer",
        weights.webgl_renderer,
        same(ca.webgl_renderer.as_ref(), cb.webgl_renderer.as_ref()),
    );
    tally.add(
        "canvas_hash",
        weights.canvas_hash,
        same(ca.canvas_hash.as_ref(), cb.canvas_hash.as_ref()),
    );
    tally.add(
        "audio_hash",
        weights.audio_hash,
        same(ca.audio_hash.as_ref(), cb.audio_hash.as_ref()),
    );
    tally.add(
        "fonts",
        weights.fonts,
        overlap(&ca.fonts.iter().collect(), &cb.fonts.iter().collect()),
    );
    tally.add(
        "timezone",
        weights.timezone,
        same(ca.timezone.as_ref(), cb.timezone.as_ref()),
    );
    tally.add(
        "languages",
        weights.languages,
        overlap(
            &ca.languages.iter().collect(),
            &cb.languages.iter().collect(),
        ),
    );
    tally.add(
        "ja4",
        weights.ja4,
        both(a.server.ja4.as_ref(), b.server.ja4.as_ref()).map(|(a, b)| {
            let matching = a
                .split('_')
                .zip(b.split('_'))
                .filter(|(a, b)| a == b)
                .count();
            matching as f64 / 3.0
        }),
    );
    Some(tally.finish())
}

fn both<T>(a: Option<T>, b: Option<T>) -> Option<(T, T)> {
    a.zip(b)
}

fn same<T: PartialEq>(a: Option<T>, b: Option<T>) -> Option<f64> {
    both(a, b).map(|(a, b)| if a == b { 1.0 } else { 0.0 })
}

/// Entries in common as a share of all entries. An empty set counts as missing.
fn overlap(a: &BTreeSet<&String>, b: &BTreeSet<&String>) -> Option<f64> {
    if a.is_empty() || b.is_empty() {
        return None;
    }
    let common = a.intersection(b).count();
    Some(common as f64 / (a.len() + b.len() - common) as f64)
}

#[derive(Default)]
struct Tally {
    matched: f64,
    compared: f64,
    total: f64,
    differences: Vec<&'static str>,
}

impl Tally {
    /// Count a signal. `closeness` is `None` if it is missing on either side.
    fn add(&mut self, signal: &'static str, weight: f64, closeness: Option<f64>) {
        let weight = if weight.is_finite() {
            weight.max(0.0)
        } else {
            0.0
        };
        self.total += weight;
        if let Some(closeness) = closeness {
            self.compared += weight;
            self.matched += weight * closeness;
            if closeness < 1.0 {
                self.differences.push(signal);
            }
        }
    }

    fn finish(self) -> Similarity {
        let ratio = |part: f64, whole: f64| if whole > 0.0 { part / whole } else { 0.0 };
        Similarity {
            score: ratio(self.matched, self.compared),
            coverage: ratio(self.compared, self.total),
            differences: self.differences,
        }
    }
}
