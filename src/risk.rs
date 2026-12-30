//! Risk scoring with GRL rules.

use crate::normalize::NormalizedSignals;
use crate::user_agent::{OsFamily, UserAgent};

use chrono::{DateTime, Offset, Utc};
use chrono_tz::Tz;
use rust_rule_engine::engine::rule::ConditionExpression;
use rust_rule_engine::{
    ActionType, Condition, ConditionGroup, EngineConfig, Facts, GRLParser, KnowledgeBase,
    RuleEngineError, RustRuleEngine, Value,
};
use serde::Serialize;
use thiserror::Error;

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError};

const DEFAULT_RULES: &str = include_str!("../rules/default.grl");
const ACTION: &str = "AddRisk";
const CONTEXT: &str = "context.";
const MAX_SCORE: f64 = 100.0;

/// What you know about the request beyond its signals
#[derive(Debug, Clone, Default, PartialEq)]
pub struct RiskContext {
    /// IANA time zone of the IP address, from a GeoIP database
    pub ip_timezone: Option<String>,
    /// Your own numbers, which rules read as `context.<name>`
    ///
    /// The default rules use `accounts_on_device`.
    pub numbers: BTreeMap<String, f64>,
}

/// Result of [`RiskEngine::assess`]
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct RiskReport {
    /// Sum of all points, limited to 0 through 100
    pub score: f64,
    /// Why points were given, in the order the rules fired
    pub reasons: Vec<RiskReason>,
}

/// Points given by one rule
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct RiskReason {
    /// The first argument of `AddRisk`
    pub code: String,
    /// The second argument of `AddRisk`. Negative points lower the score.
    pub points: f64,
}

/// Rules could not be loaded or run
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum RiskError {
    /// The text is not valid GRL, or a rule failed while running
    #[error(transparent)]
    Rule(#[from] RuleEngineError),
    /// The text holds no rules
    #[error("no rules found")]
    NoRules,
    /// A rule uses something that would not work here
    #[error("rule '{rule}': {problem}")]
    Unsupported {
        /// Name of the rule
        rule: String,
        /// What is wrong with it
        problem: String,
    },
}

/// Scores signals with GRL rules
///
/// Every rule runs once per assessment, by descending salience. Conditions can use the
/// facts listed in the README, and the only action is `AddRisk("reason", points)`.
///
/// Assessing needs `&mut self`, so give each worker its own engine or use a mutex.
pub struct RiskEngine {
    engine: RustRuleEngine,
    reasons: Arc<Mutex<Vec<RiskReason>>>,
}

impl RiskEngine {
    /// Use the rules in `rules/default.grl`
    pub fn with_default_rules() -> Self {
        Self::from_grl(DEFAULT_RULES).expect("default rules are valid")
    }

    /// Use your own rules
    ///
    /// Fails on facts and actions that do not exist, since the rule would otherwise
    /// silently never match.
    pub fn from_grl(text: &str) -> Result<Self, RiskError> {
        let rules = GRLParser::parse_rules(text)?;
        if rules.is_empty() {
            return Err(RiskError::NoRules);
        }

        let known = facts(
            &NormalizedSignals::empty(),
            &RiskContext::default(),
            Utc::now(),
        );
        let knowledge_base = KnowledgeBase::new("risk");
        for rule in rules {
            let checked = check_conditions(&rule.conditions, &known)
                .and_then(|()| rule.actions.iter().try_for_each(check_action));
            if let Err(problem) = checked {
                return Err(RiskError::Unsupported {
                    rule: rule.name,
                    problem,
                });
            }
            knowledge_base.add_rule(rule)?;
        }

        // A single cycle, so that no rule can add its points twice
        let config = EngineConfig {
            max_cycles: 1,
            ..Default::default()
        };
        let mut engine = RustRuleEngine::with_config(knowledge_base, config);
        let reasons = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&reasons);
        engine.register_action_handler(ACTION, move |params, _| {
            let code = params.get("0").map(Value::to_string).unwrap_or_default();
            let points = params
                .get("1")
                .and_then(Value::to_number)
                .filter(|p| p.is_finite())
                .ok_or_else(|| RuleEngineError::ActionError {
                    message: format!("{ACTION}(\"{code}\", …) needs a number of points"),
                })?;
            sink.lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(RiskReason { code, points });
            Ok(())
        });
        Ok(Self { engine, reasons })
    }

    /// Score one request
    pub fn assess(
        &mut self,
        signals: &NormalizedSignals,
        context: &RiskContext,
    ) -> Result<RiskReport, RiskError> {
        let facts = Facts::new();
        for (name, value) in self::facts(signals, context, Utc::now()) {
            facts.set(&name, value);
        }

        self.take_reasons();
        // Otherwise rules marked `no-loop` would only ever fire for the first request
        self.engine.reset_no_loop_tracking();
        self.engine.execute(&facts)?;

        let reasons = self.take_reasons();
        let total: f64 = reasons.iter().map(|r| r.points).sum();
        Ok(RiskReport {
            score: total.clamp(0.0, MAX_SCORE),
            reasons,
        })
    }

    fn take_reasons(&self) -> Vec<RiskReason> {
        std::mem::take(&mut *self.reasons.lock().unwrap_or_else(PoisonError::into_inner))
    }
}

/// Everything rules can refer to. Missing signals are null, which matches no comparison
/// except `!=`.
fn facts(
    signals: &NormalizedSignals,
    context: &RiskContext,
    now: DateTime<Utc>,
) -> BTreeMap<String, Value> {
    let (client, server) = (&signals.client, &signals.server);
    let screen = client.screen.as_ref();
    let client_ua = client.user_agent.as_ref();
    let server_ua = server.user_agent.as_ref();

    let zone = client.timezone.as_ref().map(|name| name.parse::<Tz>().ok());
    let ip_zone = context
        .ip_timezone
        .as_ref()
        .and_then(|name| name.parse::<Tz>().ok());
    // Compare clocks, not names: GeoIP often picks another city in the same zone
    let offset = |zone: Tz| now.with_timezone(&zone).offset().fix();

    let mut facts = BTreeMap::new();
    let mut set = |name: &str, value: Option<Value>| {
        facts.insert(name.to_string(), value.unwrap_or(Value::Null));
    };

    set("client.os", client_ua.map(os));
    set("client.browser", client_ua.map(browser));
    set(
        "client.browser_major",
        int(client_ua.and_then(|u| u.browser_major)),
    );
    set("client.platform", text(client.platform.as_ref()));
    set("client.language", text(client.languages.first()));
    set("client.timezone", text(client.timezone.as_ref()));
    set("client.webdriver", client.webdriver.map(Value::Boolean));
    set(
        "client.hardware_concurrency",
        int(client.hardware_concurrency),
    );
    set("client.device_memory_mib", int(client.device_memory_mib));
    set("client.max_touch_points", int(client.max_touch_points));
    set("client.webgl_vendor", text(client.webgl_vendor.as_ref()));
    set(
        "client.webgl_renderer",
        text(client.webgl_renderer.as_ref()),
    );
    set("client.font_count", Some(count(client.fonts.len())));
    set(
        "client.screen_long_side",
        int(screen.and_then(|s| s.long_side)),
    );
    set(
        "client.screen_short_side",
        int(screen.and_then(|s| s.short_side)),
    );

    set("server.os", server_ua.map(os));
    set("server.browser", server_ua.map(browser));
    set(
        "server.browser_major",
        int(server_ua.and_then(|u| u.browser_major)),
    );
    set("server.language", text(server.languages.first()));
    set(
        "server.header_count",
        Some(count(server.header_names.len())),
    );
    set("server.ja4", text(server.ja4.as_ref()));

    let mut check = |name: &str, value: bool| set(name, Some(Value::Boolean(value)));
    check(
        "check.headless",
        [client_ua, server_ua]
            .into_iter()
            .flatten()
            .any(|u| u.headless),
    );
    check(
        "check.user_agent_mismatch",
        client_ua.zip(server_ua).is_some_and(|(a, b)| a != b),
    );
    check(
        "check.platform_mismatch",
        client_ua
            .zip(client.platform.as_deref())
            .is_some_and(|(ua, platform)| !platform_fits(platform, ua.os)),
    );
    check(
        "check.mobile_without_touch",
        client.max_touch_points == Some(0)
            && client_ua.is_some_and(|u| matches!(u.os, OsFamily::Android | OsFamily::Ios)),
    );
    check(
        "check.software_renderer",
        client.webgl_renderer.as_deref().is_some_and(|renderer| {
            [
                "swiftshader",
                "llvmpipe",
                "softpipe",
                "microsoft basic render",
            ]
            .iter()
            .any(|name| renderer.contains(name))
        }),
    );
    check("check.timezone_unknown", zone == Some(None));
    check(
        "check.timezone_ip_mismatch",
        zone.flatten()
            .zip(ip_zone)
            .is_some_and(|(a, b)| offset(a) != offset(b)),
    );
    check(
        "check.client_signals_missing",
        *client == NormalizedSignals::empty().client,
    );
    check("check.accept_language_missing", server.languages.is_empty());
    set("check.issue_count", Some(count(signals.issues.len())));

    for (name, &number) in &context.numbers {
        // Integers compare equal to integer literals in rules, floats do not
        let is_integer = number.fract() == 0.0 && number.abs() < 1e15;
        let value = if is_integer {
            Value::Integer(number as i64)
        } else {
            Value::Number(number)
        };
        set(&format!("{CONTEXT}{name}"), Some(value));
    }
    facts
}

fn os(user_agent: &UserAgent) -> Value {
    Value::from(user_agent.os.as_str())
}

fn browser(user_agent: &UserAgent) -> Value {
    Value::from(user_agent.browser.as_str())
}

fn text(value: Option<&String>) -> Option<Value> {
    value.map(|s| Value::String(s.clone()))
}

fn int(value: Option<u32>) -> Option<Value> {
    value.map(|n| Value::Integer(n.into()))
}

fn count(value: usize) -> Value {
    Value::Integer(value as i64)
}

/// Whether `navigator.platform` can occur on an OS. Unknown values are given the
/// benefit of the doubt.
fn platform_fits(platform: &str, os: OsFamily) -> bool {
    use OsFamily::*;

    let possible: &[OsFamily] = if platform.starts_with("win") {
        &[Windows]
    } else if platform.starts_with("mac") {
        // iPads use it in desktop mode
        &[MacOs, Ios]
    } else if ["iphone", "ipad", "ipod"].contains(&platform) {
        &[Ios]
    } else if platform.starts_with("linux") {
        &[Linux, Android, ChromeOs]
    } else {
        return true;
    };
    os == Other || possible.contains(&os)
}

fn check_conditions(
    conditions: &ConditionGroup,
    known: &BTreeMap<String, Value>,
) -> Result<(), String> {
    match conditions {
        ConditionGroup::Single(condition) => check_condition(condition, known),
        ConditionGroup::Compound { left, right, .. } => {
            check_conditions(left, known)?;
            check_conditions(right, known)
        }
        ConditionGroup::Not(inner) => check_conditions(inner, known),
        _ => Err("only comparisons joined with &&, || and ! are supported".into()),
    }
}

fn check_condition(condition: &Condition, known: &BTreeMap<String, Value>) -> Result<(), String> {
    let check_fact = |name: &str| {
        if known.contains_key(name) || name.starts_with(CONTEXT) {
            Ok(())
        } else {
            Err(format!("unknown fact '{name}'"))
        }
    };
    match &condition.expression {
        ConditionExpression::Field(name) => check_fact(name)?,
        _ => return Err("functions are not supported in conditions".into()),
    }
    if let Value::Expression(expression) = &condition.value {
        expression
            .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '.'))
            .filter(|word| word.starts_with(|c: char| c.is_ascii_alphabetic()))
            .try_for_each(check_fact)?;
    }
    Ok(())
}

fn check_action(action: &ActionType) -> Result<(), String> {
    match action {
        ActionType::Custom {
            action_type,
            params,
        } if action_type == ACTION
            && params.len() == 2
            && matches!(params.get("0"), Some(Value::String(_)))
            && !matches!(
                params.get("1"),
                None | Some(Value::String(_) | Value::Boolean(_) | Value::Null)
            ) =>
        {
            Ok(())
        }
        _ => Err(format!(
            "the only supported action is {ACTION}(\"reason\", points)"
        )),
    }
}

impl NormalizedSignals {
    fn empty() -> Self {
        crate::normalize(&Default::default(), &Default::default())
    }
}
