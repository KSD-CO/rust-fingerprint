//! Turns raw signals into comparable values.

use crate::signals::{ClientSignals, Screen, ServerSignals};
use crate::user_agent::UserAgent;

use serde::{Deserialize, Serialize};

use std::borrow::Cow;
use std::collections::BTreeSet;

/// Version of the normalization rules
///
/// Raised whenever the same input can normalize differently than before. Store it with
/// anything derived from [`NormalizedSignals`].
pub const SCHEMA_VERSION: u32 = 1;

const MAX_TEXT_BYTES: usize = 512;
const MAX_LANGUAGES: usize = 32;
const MAX_FONTS: usize = 1024;
const MAX_HEADERS: usize = 128;

/// Signals in canonical form
///
/// Can be stored and read back with serde, to compare with later visits.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct NormalizedSignals {
    /// The [`SCHEMA_VERSION`] that produced this value
    pub schema_version: u32,
    /// What the client claims
    pub client: NormalizedClient,
    /// What the server observed
    pub server: NormalizedServer,
    /// Signals that were dropped or cut short
    pub issues: Vec<Issue>,
}

impl NormalizedSignals {
    /// The client's user agent, or the one in the request headers if it sent none
    pub(crate) fn claimed_user_agent(&self) -> Option<&UserAgent> {
        self.client
            .user_agent
            .as_ref()
            .or(self.server.user_agent.as_ref())
    }
}

/// Client signals in canonical form
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct NormalizedClient {
    /// Parsed `navigator.userAgent`
    pub user_agent: Option<UserAgent>,
    /// Platform, in lowercase
    pub platform: Option<String>,
    /// Language tags such as `vi-VN`, most preferred first
    pub languages: Vec<String>,
    /// IANA time zone name, with known legacy names replaced
    pub timezone: Option<String>,
    /// Screen properties
    pub screen: Option<NormalizedScreen>,
    /// Number of logical processors
    pub hardware_concurrency: Option<u32>,
    /// Device memory in MiB
    pub device_memory_mib: Option<u32>,
    /// Maximum number of touch points
    pub max_touch_points: Option<u32>,
    /// Whether the browser says it is automated
    pub webdriver: Option<bool>,
    /// WebGL vendor, in lowercase
    pub webgl_vendor: Option<String>,
    /// WebGL renderer, in lowercase
    pub webgl_renderer: Option<String>,
    /// Canvas hash, unchanged
    pub canvas_hash: Option<String>,
    /// Audio hash, unchanged
    pub audio_hash: Option<String>,
    /// Font names in lowercase, sorted and without duplicates
    pub fonts: BTreeSet<String>,
}

/// Screen properties in canonical form
///
/// Uses the long and short side, so that rotating a device changes nothing.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct NormalizedScreen {
    /// Longer side in CSS pixels
    pub long_side: Option<u32>,
    /// Shorter side in CSS pixels
    pub short_side: Option<u32>,
    /// Color depth in bits
    pub color_depth: Option<u32>,
    /// Pixel ratio in percent: 150 means 1.5. Changes with browser zoom.
    pub pixel_ratio_percent: Option<u32>,
}

/// Server signals in canonical form
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct NormalizedServer {
    /// Parsed `User-Agent` header
    pub user_agent: Option<UserAgent>,
    /// Language tags from `Accept-Language`, most preferred first
    pub languages: Vec<String>,
    /// Header names in lowercase, in the order received. Values are not kept.
    pub header_names: Vec<String>,
    /// JA4 TLS client fingerprint
    pub ja4: Option<String>,
}

/// A signal that could not be used as received
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Issue {
    /// Path of the signal, such as `client.timezone`
    pub signal: Cow<'static, str>,
    /// What was wrong with it
    pub kind: IssueKind,
}

/// What was wrong with a signal
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum IssueKind {
    /// The value is malformed or out of range, and was dropped
    Invalid,
    /// The value is too long, and was dropped
    TooLong,
    /// The list has too many entries, and the rest were dropped
    TooMany,
    /// The header was sent more than once, and only the first was used
    Duplicate,
}

/// Normalize client and server signals
///
/// Never fails: missing and empty signals are left out, and unusable ones are also
/// reported in [`NormalizedSignals::issues`].
pub fn normalize(client: &ClientSignals, server: &ServerSignals) -> NormalizedSignals {
    let mut issues = Issues(Vec::new());
    let client = normalize_client(client, &mut issues);
    let server = normalize_server(server, &mut issues);
    NormalizedSignals {
        schema_version: SCHEMA_VERSION,
        client,
        server,
        issues: issues.0,
    }
}

fn normalize_client(raw: &ClientSignals, issues: &mut Issues) -> NormalizedClient {
    NormalizedClient {
        user_agent: issues
            .text("client.user_agent", &raw.user_agent)
            .map(|s| UserAgent::parse(&s)),
        platform: issues
            .text("client.platform", &raw.platform)
            .map(|s| s.to_lowercase()),
        languages: issues.languages("client.languages", raw.languages.iter().map(String::as_str)),
        timezone: issues
            .text("client.timezone", &raw.timezone)
            .and_then(|s| issues.require("client.timezone", timezone(&s))),
        screen: raw.screen.as_ref().and_then(|s| screen(s, issues)),
        hardware_concurrency: issues.number(
            "client.hardware_concurrency",
            raw.hardware_concurrency,
            1.0,
            1,
            1024,
        ),
        device_memory_mib: issues.number(
            "client.device_memory",
            raw.device_memory,
            1024.0,
            1,
            1024 * 1024,
        ),
        max_touch_points: issues.number(
            "client.max_touch_points",
            raw.max_touch_points,
            1.0,
            0,
            256,
        ),
        webdriver: raw.webdriver,
        webgl_vendor: issues
            .text("client.webgl_vendor", &raw.webgl_vendor)
            .map(|s| s.to_lowercase()),
        webgl_renderer: issues
            .text("client.webgl_renderer", &raw.webgl_renderer)
            .map(|s| s.to_lowercase()),
        canvas_hash: issues.token("client.canvas_hash", &raw.canvas_hash),
        audio_hash: issues.token("client.audio_hash", &raw.audio_hash),
        fonts: issues
            .list("client.fonts", &raw.fonts, MAX_FONTS)
            .iter()
            .filter_map(|font| issues.clean("client.fonts", font))
            .map(|font| font.to_lowercase())
            .collect(),
    }
}

fn normalize_server(raw: &ServerSignals, issues: &mut Issues) -> NormalizedServer {
    let headers = issues.list("server.headers", &raw.headers, MAX_HEADERS);

    let user_agent = issues.header("server.user_agent", headers, "user-agent");
    let accept_language = issues.header("server.languages", headers, "accept-language");

    NormalizedServer {
        user_agent: user_agent.map(|s| UserAgent::parse(&s)),
        languages: accept_language.map_or_else(Vec::new, |value| {
            let tags = by_preference(&value);
            issues.languages("server.languages", tags.into_iter())
        }),
        header_names: headers
            .iter()
            .filter_map(|(name, _)| issues.clean("server.headers", name))
            .map(|name| name.to_ascii_lowercase())
            .collect(),
        ja4: issues
            .text("server.ja4", &raw.ja4)
            .and_then(|s| issues.require("server.ja4", is_ja4(&s).then_some(s))),
    }
}

fn screen(raw: &Screen, issues: &mut Issues) -> Option<NormalizedScreen> {
    let width = issues.number("client.screen.width", raw.width, 1.0, 1, 65_535);
    let height = issues.number("client.screen.height", raw.height, 1.0, 1, 65_535);
    let (long_side, short_side) = match (width, height) {
        (Some(w), Some(h)) => (Some(w.max(h)), Some(w.min(h))),
        // One side alone cannot be told apart as long or short
        _ => (None, None),
    };
    let screen = NormalizedScreen {
        long_side,
        short_side,
        color_depth: issues.number("client.screen.color_depth", raw.color_depth, 1.0, 1, 128),
        pixel_ratio_percent: issues.number(
            "client.screen.pixel_ratio",
            raw.pixel_ratio,
            100.0,
            1,
            10_000,
        ),
    };
    let is_empty = screen.long_side.is_none()
        && screen.color_depth.is_none()
        && screen.pixel_ratio_percent.is_none();
    (!is_empty).then_some(screen)
}

/// Collects problems while values are being cleaned
struct Issues(Vec<Issue>);

impl Issues {
    /// Report a problem, once per signal and kind
    fn report(&mut self, signal: &'static str, kind: IssueKind) {
        let issue = Issue {
            signal: signal.into(),
            kind,
        };
        if !self.0.contains(&issue) {
            self.0.push(issue);
        }
    }

    /// Report the signal as invalid if there is no value
    fn require<T>(&mut self, signal: &'static str, value: Option<T>) -> Option<T> {
        if value.is_none() {
            self.report(signal, IssueKind::Invalid);
        }
        value
    }

    /// Trim text and collapse whitespace. Empty text counts as missing.
    fn clean(&mut self, signal: &'static str, text: &str) -> Option<String> {
        if text.len() > MAX_TEXT_BYTES {
            self.report(signal, IssueKind::TooLong);
            return None;
        }
        let words: Vec<&str> = text.split_whitespace().collect();
        let text = words.join(" ");
        if text.chars().any(char::is_control) {
            self.report(signal, IssueKind::Invalid);
            return None;
        }
        (!text.is_empty()).then_some(text)
    }

    fn text(&mut self, signal: &'static str, text: &Option<String>) -> Option<String> {
        self.clean(signal, text.as_deref()?)
    }

    /// Accept an opaque hash in hex or base64. Case is kept, as base64 needs it.
    fn token(&mut self, signal: &'static str, text: &Option<String>) -> Option<String> {
        let text = self.text(signal, text)?;
        let is_token = text
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "+/=-_".contains(c));
        self.require(signal, is_token.then_some(text))
    }

    /// Scale a number and round it to an integer within `min..=max`
    fn number(
        &mut self,
        signal: &'static str,
        value: Option<f64>,
        scale: f64,
        min: u32,
        max: u32,
    ) -> Option<u32> {
        let scaled = (value? * scale).round();
        let in_range = scaled >= f64::from(min) && scaled <= f64::from(max);
        self.require(signal, in_range.then_some(scaled as u32))
    }

    /// Cut a list down to its first `max` entries
    fn list<'a, T>(&mut self, signal: &'static str, items: &'a [T], max: usize) -> &'a [T] {
        if items.len() > max {
            self.report(signal, IssueKind::TooMany);
        }
        &items[..items.len().min(max)]
    }

    fn languages<'a>(
        &mut self,
        signal: &'static str,
        tags: impl Iterator<Item = &'a str>,
    ) -> Vec<String> {
        let mut languages = Vec::new();
        for (index, tag) in tags.enumerate() {
            if index == MAX_LANGUAGES {
                self.report(signal, IssueKind::TooMany);
                break;
            }
            let Some(tag) = self.clean(signal, tag) else {
                continue;
            };
            if let Some(tag) = self.require(signal, language_tag(&tag)) {
                if !languages.contains(&tag) {
                    languages.push(tag);
                }
            }
        }
        languages
    }

    fn header(
        &mut self,
        signal: &'static str,
        headers: &[(String, String)],
        name: &str,
    ) -> Option<String> {
        let mut values = headers
            .iter()
            .filter(|(n, _)| n.trim().eq_ignore_ascii_case(name))
            .map(|(_, value)| value);
        let first = values.next()?;
        if values.next().is_some() {
            self.report(signal, IssueKind::Duplicate);
        }
        self.clean(signal, first)
    }
}

/// Apply the usual casing to a language tag: `zh_hant_tw` becomes `zh-Hant-TW`
fn language_tag(tag: &str) -> Option<String> {
    let mut parts = Vec::new();
    for (index, part) in tag.split(['-', '_']).enumerate() {
        let is_valid =
            (1..=8).contains(&part.len()) && part.bytes().all(|b| b.is_ascii_alphanumeric());
        if !is_valid {
            return None;
        }
        let lower = part.to_ascii_lowercase();
        let is_alphabetic = part.bytes().all(|b| b.is_ascii_alphabetic());
        parts.push(match (index, part.len()) {
            (0, 2..=8) if is_alphabetic => lower,
            (0, _) => return None,
            (_, 2) => lower.to_ascii_uppercase(),
            (_, 4) if is_alphabetic => lower[..1].to_ascii_uppercase() + &lower[1..],
            _ => lower,
        });
    }
    Some(parts.join("-"))
}

/// Order `Accept-Language` entries by weight, leaving out `*` and refused languages
fn by_preference(value: &str) -> Vec<&str> {
    let mut entries: Vec<(&str, f64)> = value
        .split(',')
        .map(|entry| {
            let (tag, params) = entry.split_once(';').unwrap_or((entry, ""));
            let weight = params
                .trim()
                .strip_prefix("q=")
                .and_then(|q| q.trim().parse::<f64>().ok())
                .filter(|q| (0.0..=1.0).contains(q))
                .unwrap_or(1.0);
            (tag.trim(), weight)
        })
        .filter(|&(tag, weight)| tag != "*" && weight > 0.0)
        .collect();
    // Stable, so equal weights keep their order
    entries.sort_by(|a, b| b.1.total_cmp(&a.1));
    entries.into_iter().map(|(tag, _)| tag).collect()
}

/// Legacy names that some browsers still report, and their current names
const TIMEZONE_ALIASES: &[(&str, &str)] = &[
    ("Africa/Asmera", "Africa/Asmara"),
    ("America/Buenos_Aires", "America/Argentina/Buenos_Aires"),
    ("America/Catamarca", "America/Argentina/Catamarca"),
    ("America/Coral_Harbour", "America/Atikokan"),
    ("America/Cordoba", "America/Argentina/Cordoba"),
    ("America/Godthab", "America/Nuuk"),
    ("America/Indianapolis", "America/Indiana/Indianapolis"),
    ("America/Jujuy", "America/Argentina/Jujuy"),
    ("America/Louisville", "America/Kentucky/Louisville"),
    ("America/Mendoza", "America/Argentina/Mendoza"),
    ("Asia/Calcutta", "Asia/Kolkata"),
    ("Asia/Katmandu", "Asia/Kathmandu"),
    ("Asia/Rangoon", "Asia/Yangon"),
    ("Asia/Saigon", "Asia/Ho_Chi_Minh"),
    ("Atlantic/Faeroe", "Atlantic/Faroe"),
    ("Etc/GMT", "UTC"),
    ("Etc/UTC", "UTC"),
    ("Europe/Kiev", "Europe/Kyiv"),
    ("GMT", "UTC"),
    ("Pacific/Enderbury", "Pacific/Kanton"),
    ("Pacific/Ponape", "Pacific/Pohnpei"),
    ("Pacific/Truk", "Pacific/Chuuk"),
];

/// Check the form of a time zone name and replace legacy names
///
/// Does not check that the zone exists.
fn timezone(name: &str) -> Option<String> {
    let name = TIMEZONE_ALIASES
        .iter()
        .find(|(alias, _)| *alias == name)
        .map_or(name, |&(_, current)| current);
    let has_valid_parts = name.split('/').all(|part| {
        part.starts_with(|c: char| c.is_ascii_alphabetic())
            && part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_+-".contains(&b))
    });
    (has_valid_parts && (name.contains('/') || name == "UTC")).then(|| name.to_string())
}

/// Check the form of a JA4 fingerprint, such as
/// `t13d1516h2_8daaf6152771_b186095e22b6`
fn is_ja4(text: &str) -> bool {
    let is_hash = |part: &str| {
        part.len() == 12 && part.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    };
    let parts: Vec<&str> = text.split('_').collect();
    let [summary, ciphers, extensions] = parts[..] else {
        return false;
    };
    let bytes = summary.as_bytes();
    bytes.len() == 10
        && matches!(bytes[0], b't' | b'q' | b'd')
        && bytes[1..3].iter().all(u8::is_ascii_alphanumeric)
        && matches!(bytes[3], b'd' | b'i')
        && bytes[4..8].iter().all(u8::is_ascii_digit)
        && bytes[8..].iter().all(u8::is_ascii_alphanumeric)
        && is_hash(ciphers)
        && is_hash(extensions)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn language_tags_get_the_usual_casing() {
        for (input, expected) in [
            ("vi", Some("vi")),
            ("VI-vn", Some("vi-VN")),
            ("zh_hant_tw", Some("zh-Hant-TW")),
            ("es-419", Some("es-419")),
            ("", None),
            ("e", None),
            ("en-", None),
            ("en-<script>", None),
            ("123", None),
        ] {
            assert_eq!(language_tag(input).as_deref(), expected, "{input}");
        }
    }

    #[test]
    fn accept_language_is_ordered_by_weight() {
        assert_eq!(
            by_preference("en;q=0.5, vi-VN, fr;q=0, *;q=0.1, vi;q=0.9"),
            ["vi-VN", "vi", "en"]
        );
    }

    #[test]
    fn timezones_are_checked_and_updated() {
        for (input, expected) in [
            ("Asia/Saigon", Some("Asia/Ho_Chi_Minh")),
            ("Asia/Ho_Chi_Minh", Some("Asia/Ho_Chi_Minh")),
            ("Etc/GMT+7", Some("Etc/GMT+7")),
            ("Etc/UTC", Some("UTC")),
            ("UTC", Some("UTC")),
            ("GMT+7", None),
            ("Asia/", None),
            ("Asia/Ho Chi Minh", None),
            ("../etc/passwd", None),
        ] {
            assert_eq!(timezone(input).as_deref(), expected, "{input}");
        }
    }

    #[test]
    fn ja4_form_is_checked() {
        assert!(is_ja4("t13d1516h2_8daaf6152771_b186095e22b6"));
        for bad in [
            "",
            "t13d1516h2",
            "x13d1516h2_8daaf6152771_b186095e22b6",
            "t13d1516h2_8DAAF6152771_b186095e22b6",
            "t13d1516h2_8daaf6152771_b186095e22b6_",
            "t13d15é6h_8daaf6152771_b186095e22b6",
        ] {
            assert!(!is_ja4(bad), "{bad}");
        }
    }
}
