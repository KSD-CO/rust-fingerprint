//! Tests of risk scoring

use rust_fingerprint::{
    normalize, ClientSignals, NormalizedSignals, RiskContext, RiskEngine, RiskError, RiskReport,
    ServerSignals,
};

const CHROME: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

fn visitor() -> ClientSignals {
    ClientSignals {
        user_agent: Some(CHROME.into()),
        platform: Some("Win32".into()),
        languages: vec!["vi-VN".into()],
        timezone: Some("Asia/Saigon".into()),
        max_touch_points: Some(0.0),
        webdriver: Some(false),
        webgl_renderer: Some("ANGLE (Intel, UHD 620)".into()),
        ..Default::default()
    }
}

fn signals(client: &ClientSignals, user_agent: &str) -> NormalizedSignals {
    let server = ServerSignals {
        headers: vec![
            ("User-Agent".into(), user_agent.into()),
            ("Accept-Language".into(), "vi-VN,vi;q=0.9".into()),
        ],
        ja4: None,
    };
    normalize(client, &server)
}

fn codes(report: &RiskReport) -> Vec<&str> {
    report.reasons.iter().map(|r| r.code.as_str()).collect()
}

fn problem(grl: &str) -> String {
    match RiskEngine::from_grl(grl) {
        Ok(_) => panic!("accepted: {grl}"),
        Err(error) => error.to_string(),
    }
}

#[test]
fn ordinary_visitor_has_no_risk() {
    let context = RiskContext {
        // Another city with the same clock
        ip_timezone: Some("Asia/Bangkok".into()),
        numbers: [("accounts_on_device".to_string(), 1.0)].into(),
    };
    let report = RiskEngine::with_default_rules()
        .assess(&signals(&visitor(), CHROME), &context)
        .unwrap();
    assert_eq!((report.score, codes(&report)), (0.0, vec![]));
}

#[test]
fn bot_scores_high_and_every_request_scores_the_same() {
    let headless = CHROME.replace("Chrome/", "HeadlessChrome/");
    let bot = ClientSignals {
        user_agent: Some(headless.clone()),
        webdriver: Some(true),
        webgl_renderer: Some("Google SwiftShader".into()),
        ..visitor()
    };
    let mut engine = RiskEngine::with_default_rules();
    let bot = signals(&bot, &headless);

    let first = engine.assess(&bot, &RiskContext::default()).unwrap();
    assert_eq!(first.score, 100.0);
    let mut found = codes(&first);
    found.sort_unstable();
    assert_eq!(
        found,
        ["headless_browser", "software_renderer", "webdriver"]
    );

    let clean = engine
        .assess(&signals(&visitor(), CHROME), &RiskContext::default())
        .unwrap();
    assert_eq!(clean.score, 0.0);
    let again = engine.assess(&bot, &RiskContext::default()).unwrap();
    assert_eq!(again, first);
}

#[test]
fn each_default_rule_fires_on_its_own() {
    let context = |zone: &str, accounts: f64| RiskContext {
        ip_timezone: Some(zone.into()),
        numbers: [("accounts_on_device".to_string(), accounts)].into(),
    };
    let home = || context("Asia/Ho_Chi_Minh", 1.0);
    let iphone = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1";
    let with = |change: fn(&mut ClientSignals)| {
        let mut raw = visitor();
        change(&mut raw);
        raw
    };

    let cases = [
        (
            "webdriver",
            with(|c| c.webdriver = Some(true)),
            CHROME,
            home(),
        ),
        (
            "user_agent_mismatch",
            visitor(),
            &CHROME.replace("131", "90"),
            home(),
        ),
        (
            "many_accounts",
            visitor(),
            CHROME,
            context("Asia/Ho_Chi_Minh", 5.0),
        ),
        (
            "platform_mismatch",
            with(|c| c.platform = Some("Linux x86_64".into())),
            CHROME,
            home(),
        ),
        (
            "unknown_browser",
            with(|c| c.user_agent = None),
            "curl/8.7.1",
            home(),
        ),
        (
            "client_signals_missing",
            ClientSignals::default(),
            CHROME,
            home(),
        ),
        (
            "mobile_without_touch",
            ClientSignals {
                user_agent: Some(iphone.into()),
                platform: Some("iPhone".into()),
                ..visitor()
            },
            iphone,
            home(),
        ),
        (
            "software_renderer",
            with(|c| c.webgl_renderer = Some("llvmpipe (LLVM 15)".into())),
            CHROME,
            home(),
        ),
        (
            "timezone_ip_mismatch",
            visitor(),
            CHROME,
            context("America/New_York", 1.0),
        ),
        (
            "timezone_unknown",
            with(|c| c.timezone = Some("Asia/Atlantis".into())),
            CHROME,
            home(),
        ),
        (
            "malformed_signals",
            with(|c| c.canvas_hash = Some("<script>".into())),
            CHROME,
            home(),
        ),
    ];
    let mut engine = RiskEngine::with_default_rules();
    for (code, raw, user_agent, context) in cases {
        let report = engine.assess(&signals(&raw, user_agent), &context).unwrap();
        assert_eq!(codes(&report), [code]);
        assert!(report.score > 0.0);
    }

    let no_language = ServerSignals {
        headers: vec![("User-Agent".into(), CHROME.into())],
        ja4: None,
    };
    let report = engine
        .assess(&normalize(&visitor(), &no_language), &home())
        .unwrap();
    assert_eq!(codes(&report), ["accept_language_missing"]);
}

#[test]
fn custom_rules_can_use_facts_context_and_negative_points() {
    let mut engine = RiskEngine::from_grl(
        r#"
        rule "Trusted" no-loop { when context.days_known > 30 then AddRisk("trusted", -20); }
        rule "Language" salience 10 {
            when client.language == "vi-VN" && !(client.os == "linux")
            then AddRisk("language", 30);
        }
        rule "Same OS" { when client.os != server.os then AddRisk("os", 50); }
        "#,
    )
    .unwrap();
    let context = RiskContext {
        numbers: [("days_known".to_string(), 45.5)].into(),
        ..Default::default()
    };
    for _ in 0..2 {
        let report = engine
            .assess(&signals(&visitor(), CHROME), &context)
            .unwrap();
        assert_eq!(codes(&report), ["language", "trusted"]);
        assert_eq!(report.score, 10.0);
    }
}

#[test]
fn rules_that_could_never_work_are_rejected() {
    assert!(matches!(RiskEngine::from_grl(""), Err(RiskError::NoRules)));
    assert!(matches!(
        RiskEngine::from_grl("hello"),
        Err(RiskError::NoRules)
    ));
    let typo = problem(r#"rule "a" { when client.webdrivr == true then AddRisk("x", 1); }"#);
    assert_eq!(typo, "rule 'a': unknown fact 'client.webdrivr'");
    assert!(
        problem(r#"rule "a" { when client.os == server.oss then AddRisk("x", 1); }"#)
            .contains("unknown fact 'server.oss'")
    );
    for bad in [
        r#"rule "a" { when client.webdriver == true then AddRsk("x", 1); }"#,
        r#"rule "a" { when client.webdriver == true then AddRisk("x"); }"#,
        r#"rule "a" { when client.webdriver == true then AddRisk("x", "many"); }"#,
        r#"rule "a" { when client.webdriver == true then client.os = "x"; }"#,
    ] {
        assert!(problem(bad).contains("only supported action"), "{bad}");
    }
}

#[test]
fn engine_can_move_between_threads() {
    fn assert_send<T: Send>() {}
    assert_send::<RiskEngine>();
}
