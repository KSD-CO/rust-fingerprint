//! Keyed device IDs from signals that rarely change.

use crate::normalize::NormalizedSignals;

use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use thiserror::Error;

use std::fmt;

/// Part of every ID. Raise it when the signals, their encoding or their normalization
/// change, so that old and new IDs cannot be confused.
const ID_VERSION: &str = "v1";
const MIN_KEY_BYTES: usize = 32;
const MIN_SIGNALS: usize = 5;

/// Secret key for device IDs
///
/// Keep it out of source control. Changing it changes every ID.
#[derive(Clone)]
pub struct IdKey(Vec<u8>);

/// The key is shorter than 32 bytes
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("device ID key must be at least {MIN_KEY_BYTES} bytes long")]
pub struct KeyTooShort;

impl IdKey {
    /// Use at least 32 random bytes as the key
    pub fn new(key: impl Into<Vec<u8>>) -> Result<Self, KeyTooShort> {
        let key = key.into();
        if key.len() < MIN_KEY_BYTES {
            return Err(KeyTooShort);
        }
        Ok(Self(key))
    }
}

/// ID shared by devices whose stable signals are equal, such as `v1:3f8a…`
///
/// This is not unique: devices of the same model often share an ID. Use it to look up
/// candidates, then compare them with [`similarity`](crate::similarity). It also
/// differs between browsers on the same device.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct DeviceId(String);

impl DeviceId {
    /// Compute the ID, or `None` if there are too few signals for a useful one
    ///
    /// Uses the OS, browser family, platform, WebGL, processor count, memory, touch
    /// points and screen. Leaves out what changes with updates, travel or zoom.
    pub fn compute(signals: &NormalizedSignals, key: &IdKey) -> Option<Self> {
        let client = &signals.client;
        let user_agent = signals.claimed_user_agent();
        let screen = client.screen.as_ref();
        let number = |value: Option<u32>| value.map(|n| n.to_string());

        let stable = [
            ("os", user_agent.map(|ua| ua.os.as_str().to_string())),
            (
                "browser",
                user_agent.map(|ua| ua.browser.as_str().to_string()),
            ),
            ("platform", client.platform.clone()),
            ("webgl_vendor", client.webgl_vendor.clone()),
            ("webgl_renderer", client.webgl_renderer.clone()),
            ("hardware_concurrency", number(client.hardware_concurrency)),
            ("device_memory_mib", number(client.device_memory_mib)),
            ("max_touch_points", number(client.max_touch_points)),
            (
                "screen",
                screen.and_then(|s| Some(format!("{}x{}", s.long_side?, s.short_side?))),
            ),
            ("color_depth", number(screen.and_then(|s| s.color_depth))),
        ];
        if stable.iter().filter(|(_, value)| value.is_some()).count() < MIN_SIGNALS {
            return None;
        }

        let mut mac =
            Hmac::<Sha256>::new_from_slice(&key.0).expect("HMAC accepts keys of any length");
        for (name, value) in &stable {
            if let Some(value) = value {
                // Length prefixes keep different signals from encoding equally
                for part in [name.as_bytes(), value.as_bytes()] {
                    mac.update(&(part.len() as u64).to_be_bytes());
                    mac.update(part);
                }
            }
        }

        let mut id = format!("{ID_VERSION}:");
        for byte in mac.finalize().into_bytes() {
            id.push_str(&format!("{byte:02x}"));
        }
        Some(Self(id))
    }

    /// The ID as text
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for DeviceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}
