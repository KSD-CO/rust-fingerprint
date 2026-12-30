//! Tests of device IDs and similarity

use rust_fingerprint::{
    normalize, similarity, ClientSignals, DeviceId, IdKey, NormalizedSignals, ServerSignals,
    Weights,
};

fn laptop() -> ClientSignals {
    serde_json::from_str(
        r#"{
            "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
            "platform": "Win32", "languages": ["vi-VN", "en"], "timezone": "Asia/Saigon",
            "screen": { "width": 1920, "height": 1080, "color_depth": 24, "pixel_ratio": 1.25 },
            "hardware_concurrency": 8, "device_memory": 8, "max_touch_points": 0,
            "webgl_vendor": "Google Inc. (Intel)", "webgl_renderer": "ANGLE (Intel, UHD 620)",
            "canvas_hash": "c1", "audio_hash": "a1", "fonts": ["Arial", "Calibri", "Tahoma"]
        }"#,
    )
    .unwrap()
}

fn phone() -> ClientSignals {
    serde_json::from_str(
        r#"{
            "user_agent": "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1",
            "platform": "iPhone", "languages": ["en-US"], "timezone": "America/New_York",
            "screen": { "width": 393, "height": 852, "color_depth": 24, "pixel_ratio": 3 },
            "hardware_concurrency": 4, "max_touch_points": 5,
            "webgl_vendor": "Apple Inc.", "webgl_renderer": "Apple GPU",
            "canvas_hash": "c2", "audio_hash": "a2", "fonts": ["Helvetica"]
        }"#,
    )
    .unwrap()
}

/// The laptop after a browser update, a trip and some zooming
fn laptop_later() -> ClientSignals {
    let mut raw = laptop();
    raw.user_agent = raw.user_agent.map(|ua| ua.replace("131", "133"));
    raw.timezone = Some("Asia/Tokyo".into());
    raw.canvas_hash = Some("c3".into());
    raw.screen.as_mut().unwrap().pixel_ratio = Some(1.5);
    raw
}

fn signals(raw: &ClientSignals) -> NormalizedSignals {
    normalize(raw, &ServerSignals::default())
}

fn id(raw: &ClientSignals, key: u8) -> Option<DeviceId> {
    DeviceId::compute(&signals(raw), &IdKey::new([key; 32]).unwrap())
}

#[test]
fn id_does_not_change_by_accident() {
    // If this fails on purpose, raise ID_VERSION. Computed independently in Python.
    assert_eq!(
        id(&laptop(), 7).unwrap().as_str(),
        "v1:531022f01452d061cff8a0cf79088d216f45a030f14f07ee870c9b8d2d2c2925"
    );
}

#[test]
fn id_survives_updates_travel_and_zoom() {
    assert_eq!(id(&laptop(), 7), id(&laptop_later(), 7));
}

#[test]
fn id_depends_on_the_device_and_the_key() {
    assert_ne!(id(&laptop(), 7), id(&phone(), 7));
    assert_ne!(id(&laptop(), 7), id(&laptop(), 8));
}

#[test]
fn id_needs_enough_signals_and_a_long_key() {
    assert_eq!(id(&ClientSignals::default(), 7), None);
    assert!(IdKey::new([0; 31]).is_err());
}

#[test]
fn equal_signals_are_fully_similar() {
    let a = signals(&laptop());
    let result = similarity(&a, &a, &Weights::default()).unwrap();
    assert_eq!(result.score, 1.0);
    assert!(result.differences.is_empty());
    // Only JA4 is missing
    assert!((0.9..1.0).contains(&result.coverage));
}

#[test]
fn a_changed_device_is_closer_than_another_device() {
    let weights = Weights::default();
    let (now, later) = (signals(&laptop()), signals(&laptop_later()));
    let other = signals(&phone());

    let same = similarity(&now, &later, &weights).unwrap();
    let different = similarity(&now, &other, &weights).unwrap();
    assert!(same.score > 0.75, "{same:?}");
    assert!(different.score < 0.25, "{different:?}");
    assert_eq!(
        same.differences,
        ["browser_major", "pixel_ratio", "canvas_hash", "timezone"]
    );
    assert_eq!(similarity(&later, &now, &weights).unwrap(), same);
}

#[test]
fn missing_signals_lower_coverage_not_score() {
    let mut partial = laptop();
    partial.webgl_renderer = None;
    partial.canvas_hash = None;
    partial.fonts.clear();
    let weights = Weights::default();
    let full = signals(&laptop());

    let result = similarity(&full, &signals(&partial), &weights).unwrap();
    assert_eq!(result.score, 1.0);
    assert!(result.coverage < 0.7);

    let nothing = signals(&ClientSignals::default());
    let result = similarity(&full, &nothing, &weights).unwrap();
    assert_eq!((result.score, result.coverage), (0.0, 0.0));
}

#[test]
fn unusable_weights_are_ignored() {
    let weights = Weights {
        os: f64::NAN,
        browser: f64::INFINITY,
        platform: -5.0,
        ..Default::default()
    };
    let result = similarity(&signals(&laptop()), &signals(&phone()), &weights).unwrap();
    assert!((0.0..=1.0).contains(&result.score));
}

#[test]
fn stored_signals_can_be_read_back() {
    let mut raw = laptop();
    raw.timezone = Some("not a zone".into());
    let before = signals(&raw);
    assert!(!before.issues.is_empty());

    let json = serde_json::to_string(&before).unwrap();
    let after: NormalizedSignals = serde_json::from_str(&json).unwrap();
    assert_eq!(after, before);
}

#[test]
fn other_schema_versions_are_not_compared() {
    let a = signals(&laptop());
    let mut b = a.clone();
    b.schema_version += 1;
    assert_eq!(similarity(&a, &b, &Weights::default()), None);
}
