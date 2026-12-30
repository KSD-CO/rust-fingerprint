//! Coarse user agent parsing.

use serde::{Deserialize, Serialize};

/// Browser family named by a user agent
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
#[allow(missing_docs)]
pub enum BrowserFamily {
    Chrome,
    Edge,
    Firefox,
    Opera,
    Safari,
    SamsungInternet,
    /// Anything else, including HTTP libraries such as curl
    Other,
}

/// Operating system family named by a user agent
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
#[allow(missing_docs)]
pub enum OsFamily {
    Android,
    ChromeOs,
    /// iPhone, iPad and iPod. An iPad in desktop mode reports itself as macOS.
    Ios,
    Linux,
    MacOs,
    Windows,
    Other,
}

impl BrowserFamily {
    /// Name in snake case, the same as when serialized
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Chrome => "chrome",
            Self::Edge => "edge",
            Self::Firefox => "firefox",
            Self::Opera => "opera",
            Self::Safari => "safari",
            Self::SamsungInternet => "samsung_internet",
            Self::Other => "other",
        }
    }
}

impl OsFamily {
    /// Name in snake case, the same as when serialized
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Android => "android",
            Self::ChromeOs => "chrome_os",
            Self::Ios => "ios",
            Self::Linux => "linux",
            Self::MacOs => "mac_os",
            Self::Windows => "windows",
            Self::Other => "other",
        }
    }
}

/// What a user agent claims to be
///
/// OS versions are left out because current browsers freeze or fake them.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct UserAgent {
    /// Browser family
    pub browser: BrowserFamily,
    /// Major version of the browser
    pub browser_major: Option<u32>,
    /// Operating system family
    pub os: OsFamily,
    /// Whether it names a headless browser
    pub headless: bool,
}

/// Product tokens, most specific first: Edge also claims to be Chrome and Safari
const BROWSERS: &[(&str, BrowserFamily)] = &[
    ("edg/", BrowserFamily::Edge),
    ("edga/", BrowserFamily::Edge),
    ("edgios/", BrowserFamily::Edge),
    ("opr/", BrowserFamily::Opera),
    ("samsungbrowser/", BrowserFamily::SamsungInternet),
    ("firefox/", BrowserFamily::Firefox),
    ("fxios/", BrowserFamily::Firefox),
    ("headlesschrome/", BrowserFamily::Chrome),
    ("crios/", BrowserFamily::Chrome),
    ("chrome/", BrowserFamily::Chrome),
];

/// OS markers, most specific first: Android also claims to be Linux
const SYSTEMS: &[(&str, OsFamily)] = &[
    ("windows", OsFamily::Windows),
    ("iphone", OsFamily::Ios),
    ("ipad", OsFamily::Ios),
    ("ipod", OsFamily::Ios),
    ("android", OsFamily::Android),
    ("cros ", OsFamily::ChromeOs),
    ("macintosh", OsFamily::MacOs),
    ("linux", OsFamily::Linux),
];

impl UserAgent {
    pub(crate) fn parse(text: &str) -> Self {
        let text = text.to_ascii_lowercase();

        let (browser, browser_major) = BROWSERS
            .iter()
            .find_map(|&(token, family)| {
                let version = text.split_once(token)?.1;
                Some((family, major_version(version)))
            })
            .or_else(|| {
                // Safari puts its version in a separate token
                let version = text.split_once("version/")?.1;
                version
                    .contains("safari/")
                    .then(|| (BrowserFamily::Safari, major_version(version)))
            })
            .unwrap_or((BrowserFamily::Other, None));

        let os = SYSTEMS
            .iter()
            .find(|(marker, _)| text.contains(marker))
            .map_or(OsFamily::Other, |&(_, os)| os);

        Self {
            browser,
            browser_major,
            os,
            headless: text.contains("headless"),
        }
    }
}

fn major_version(text: &str) -> Option<u32> {
    let end = text
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(text.len());
    text[..end].parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognizes_common_browsers() {
        use BrowserFamily as B;
        use OsFamily as O;

        let cases = [
            ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36", B::Chrome, Some(131), O::Windows),
            ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0", B::Edge, Some(131), O::Windows),
            ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36 OPR/115.0.0.0", B::Opera, Some(115), O::Windows),
            ("Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0", B::Firefox, Some(133), O::Linux),
            ("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15", B::Safari, Some(18), O::MacOs),
            ("Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1", B::Safari, Some(18), O::Ios),
            ("Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/131.0.6778.73 Mobile/15E148 Safari/604.1", B::Chrome, Some(131), O::Ios),
            ("Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) SamsungBrowser/27.0 Chrome/125.0.0.0 Mobile Safari/537.36", B::SamsungInternet, Some(27), O::Android),
            ("Mozilla/5.0 (X11; CrOS x86_64 14541.0.0) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36", B::Chrome, Some(131), O::ChromeOs),
            ("curl/8.7.1", B::Other, None, O::Other),
            ("Chrome/", B::Chrome, None, O::Other),
            ("Chrome/99999999999999999999", B::Chrome, None, O::Other),
        ];

        for (text, browser, browser_major, os) in cases {
            let expected = UserAgent {
                browser,
                browser_major,
                os,
                headless: false,
            };
            assert_eq!(UserAgent::parse(text), expected, "{text}");
        }
    }

    #[test]
    fn recognizes_headless_chrome() {
        let user_agent = UserAgent::parse("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/120.0.0.0 Safari/537.36");
        assert_eq!(user_agent.browser, BrowserFamily::Chrome);
        assert_eq!(user_agent.browser_major, Some(120));
        assert!(user_agent.headless);
    }
}
