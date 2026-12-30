//! Device fingerprinting and risk scoring for server-side fraud and bot detection.
//!
//! 1. [`normalize`] puts raw signals into canonical form.
//! 2. [`DeviceId`] gives an exact ID from the signals that rarely change.
//! 3. [`similarity`] recognizes a device whose signals changed a little.
//! 4. `RiskEngine` scores signals with rules. Needs the `risk` feature.
//!
//! Signals come from two sources with different levels of trust:
//!
//! - [`ClientSignals`] are reported by the browser or app and can be forged.
//! - [`ServerSignals`] are observed by your own server. Never fill them from the
//!   client's payload.
//!
//! [`normalize`] turns both into [`NormalizedSignals`], where equivalent inputs give
//! equal values. Values that cannot be used are dropped and listed in
//! [`NormalizedSignals::issues`], because malformed signals are evidence too.
//!
//! ```
//! use rust_fingerprint::{normalize, BrowserFamily, ClientSignals, ServerSignals};
//!
//! let client: ClientSignals = serde_json::from_str(
//!     r#"{ "timezone": "Asia/Saigon", "languages": ["vi-vn", "en"] }"#,
//! )?;
//! let server = ServerSignals {
//!     headers: vec![(
//!         "User-Agent".into(),
//!         "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) \
//!          HeadlessChrome/120.0.0.0 Safari/537.36".into(),
//!     )],
//!     ..Default::default()
//! };
//!
//! let signals = normalize(&client, &server);
//! assert_eq!(signals.client.timezone.as_deref(), Some("Asia/Ho_Chi_Minh"));
//! assert_eq!(signals.client.languages, ["vi-VN", "en"]);
//!
//! let user_agent = signals.server.user_agent.unwrap();
//! assert_eq!(user_agent.browser, BrowserFamily::Chrome);
//! assert!(user_agent.headless);
//! # Ok::<(), serde_json::Error>(())
//! ```

#![warn(missing_docs)]
#![warn(clippy::all)]

mod device_id;
mod normalize;
#[cfg(feature = "risk")]
mod risk;
mod signals;
mod similarity;
mod user_agent;

pub use device_id::{DeviceId, IdKey, KeyTooShort};
pub use normalize::{
    normalize, Issue, IssueKind, NormalizedClient, NormalizedScreen, NormalizedServer,
    NormalizedSignals, SCHEMA_VERSION,
};
#[cfg(feature = "risk")]
pub use risk::{RiskContext, RiskEngine, RiskError, RiskReason, RiskReport};
pub use signals::{ClientSignals, Screen, ServerSignals};
pub use similarity::{similarity, Similarity, Weights};
pub use user_agent::{BrowserFamily, OsFamily, UserAgent};
