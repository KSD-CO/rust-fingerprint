//! Raw signals, as received.

use serde::Deserialize;

/// Signals reported by the browser or app. All of them can be forged.
///
/// Every field is optional and unknown fields are ignored. A field of the wrong JSON
/// type fails deserialization. Limit the size of the request body before parsing it.
#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(default)]
pub struct ClientSignals {
    /// `navigator.userAgent`
    pub user_agent: Option<String>,
    /// `navigator.platform`
    pub platform: Option<String>,
    /// `navigator.languages`, most preferred first
    pub languages: Vec<String>,
    /// `Intl.DateTimeFormat().resolvedOptions().timeZone`
    pub timezone: Option<String>,
    /// Screen properties
    pub screen: Option<Screen>,
    /// `navigator.hardwareConcurrency`
    pub hardware_concurrency: Option<f64>,
    /// `navigator.deviceMemory`, in GiB
    pub device_memory: Option<f64>,
    /// `navigator.maxTouchPoints`
    pub max_touch_points: Option<f64>,
    /// `navigator.webdriver`
    pub webdriver: Option<bool>,
    /// Unmasked WebGL vendor
    pub webgl_vendor: Option<String>,
    /// Unmasked WebGL renderer
    pub webgl_renderer: Option<String>,
    /// Hash of a canvas rendering, computed by the client
    pub canvas_hash: Option<String>,
    /// Hash of an audio rendering, computed by the client
    pub audio_hash: Option<String>,
    /// Detected font names, in any order
    pub fonts: Vec<String>,
}

/// Screen properties, in CSS pixels
#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(default)]
pub struct Screen {
    /// `screen.width`
    pub width: Option<f64>,
    /// `screen.height`
    pub height: Option<f64>,
    /// `screen.colorDepth`
    pub color_depth: Option<f64>,
    /// `window.devicePixelRatio`
    pub pixel_ratio: Option<f64>,
}

/// Signals observed by your own server or load balancer
///
/// This type deliberately does not implement `Deserialize`, so that it is not filled
/// from the client's payload by accident. It does not implement `Debug` either, since
/// headers can hold cookies and tokens.
#[derive(Clone, Default, PartialEq)]
pub struct ServerSignals {
    /// Request headers as (name, value), in the order they were received
    pub headers: Vec<(String, String)>,
    /// JA4 TLS client fingerprint, from whatever terminates TLS
    pub ja4: Option<String>,
}
