//! Tests of normalization through the public API

use rust_fingerprint::{normalize, ClientSignals, Issue, IssueKind, ServerSignals, SCHEMA_VERSION};

fn client(json: &str) -> ClientSignals {
    serde_json::from_str(json).unwrap()
}

fn server(headers: &[(&str, &str)]) -> ServerSignals {
    ServerSignals {
        headers: headers
            .iter()
            .map(|(name, value)| (name.to_string(), value.to_string()))
            .collect(),
        ja4: None,
    }
}

#[test]
fn equivalent_signals_normalize_equally() {
    let a = client(
        r#"{
            "platform": "Win32", "timezone": "Asia/Saigon", "languages": ["vi-vn", "en_US"],
            "screen": { "width": 1080, "height": 2400, "pixel_ratio": 2.625 },
            "webgl_vendor": "Google Inc.  (Intel)", "fonts": ["Arial", "Verdana", "arial"],
            "unknown_field": 1
        }"#,
    );
    let b = client(
        r#"{
            "platform": " win32 ", "timezone": "Asia/Ho_Chi_Minh", "languages": ["vi-VN", "en-US"],
            "screen": { "width": 2400, "height": 1080, "pixel_ratio": 2.6250001 },
            "webgl_vendor": "google inc. (intel)", "fonts": ["verdana", "Arial"]
        }"#,
    );
    let server = ServerSignals::default();
    let (a, b) = (normalize(&a, &server), normalize(&b, &server));

    assert_eq!(a, b);
    assert!(a.issues.is_empty());
    assert_eq!(
        serde_json::to_string(&a).unwrap(),
        serde_json::to_string(&b).unwrap()
    );
}

#[test]
fn different_devices_stay_different() {
    let server = ServerSignals::default();
    let a = normalize(&client(r#"{ "hardware_concurrency": 8 }"#), &server);
    let b = normalize(&client(r#"{ "hardware_concurrency": 4 }"#), &server);
    assert_ne!(a, b);
}

#[test]
fn missing_and_empty_signals_are_not_issues() {
    let server = ServerSignals::default();
    let missing = normalize(&client("{}"), &server);
    let empty = normalize(
        &client(r#"{ "timezone": " ", "platform": "", "languages": [""], "screen": {} }"#),
        &server,
    );
    assert_eq!(missing, empty);
    assert!(missing.issues.is_empty());
    assert_eq!(missing.schema_version, SCHEMA_VERSION);
}

#[test]
fn unusable_signals_are_dropped_and_reported() {
    let mut raw = client(
        r#"{
            "timezone": "not a zone", "hardware_concurrency": -1, "device_memory": 1e300,
            "canvas_hash": "<script>", "languages": ["??", "vi", "!!"],
            "platform": "a\u0000b"
        }"#,
    );
    raw.webgl_renderer = Some("x".repeat(10_000));
    raw.max_touch_points = Some(f64::NAN);
    raw.fonts = (0..5_000).map(|i| format!("font {i:04}")).collect();

    let result = normalize(&raw, &ServerSignals::default());

    assert_eq!(result.client.timezone, None);
    assert_eq!(result.client.hardware_concurrency, None);
    assert_eq!(result.client.max_touch_points, None);
    assert_eq!(result.client.webgl_renderer, None);
    assert_eq!(result.client.languages, ["vi"]);
    assert_eq!(result.client.fonts.len(), 1024);

    let issue = |signal: &'static str, kind| Issue {
        signal: signal.into(),
        kind,
    };
    for expected in [
        issue("client.timezone", IssueKind::Invalid),
        issue("client.hardware_concurrency", IssueKind::Invalid),
        issue("client.device_memory", IssueKind::Invalid),
        issue("client.max_touch_points", IssueKind::Invalid),
        issue("client.canvas_hash", IssueKind::Invalid),
        issue("client.languages", IssueKind::Invalid),
        issue("client.platform", IssueKind::Invalid),
        issue("client.webgl_renderer", IssueKind::TooLong),
        issue("client.fonts", IssueKind::TooMany),
    ] {
        assert!(result.issues.contains(&expected), "{expected:?}");
    }
    assert_eq!(result.issues.len(), 9);
}

#[test]
fn headers_keep_their_order_but_not_their_values() {
    let result = normalize(
        &ClientSignals::default(),
        &server(&[
            ("Host", "example.com"),
            ("Cookie", "session=secret"),
            ("ACCEPT-LANGUAGE", "en;q=0.5,vi-vn"),
        ]),
    );
    assert_eq!(
        result.server.header_names,
        ["host", "cookie", "accept-language"]
    );
    assert_eq!(result.server.languages, ["vi-VN", "en"]);
    assert!(!serde_json::to_string(&result).unwrap().contains("secret"));
}

#[test]
fn repeated_user_agent_header_is_reported() {
    let result = normalize(
        &ClientSignals::default(),
        &server(&[("User-Agent", "Firefox/133.0"), ("user-agent", "curl/8")]),
    );
    assert_eq!(result.server.user_agent.unwrap().browser_major, Some(133));
    assert_eq!(
        result.issues,
        [Issue {
            signal: "server.user_agent".into(),
            kind: IssueKind::Duplicate
        }]
    );
}

#[test]
fn client_payload_cannot_set_server_signals() {
    let raw =
        client(r#"{ "ja4": "t13d1516h2_8daaf6152771_b186095e22b6", "server": { "ja4": "x" } }"#);
    assert_eq!(raw, ClientSignals::default());
}
