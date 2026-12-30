# rust-fingerprint

Device fingerprinting and risk scoring for server-side fraud and bot detection.

| Step | API | What it gives you |
|------|-----|-------------------|
| Normalize | `normalize` | Raw signals in canonical form, with malformed ones reported |
| Exact ID | `DeviceId` | A keyed hash of the signals that rarely change |
| Fuzzy match | `similarity` | A score from 0 to 1 for devices whose signals changed a little |
| Risk | `RiskEngine` | A score from 0 to 100 with reasons, from rules you can edit |

The crate does not collect signals. Your web page or app sends them as JSON.

> **Early version.** The similarity weights and risk points are estimates that have not
> been calibrated on real traffic. [Measure them on your own data](#calibrate) before
> blocking anyone.

## Install

```toml
[dependencies]
rust-fingerprint = { git = "https://github.com/KSD-CO/rust-fingerprint", features = ["risk"] }
```

The `risk` feature adds `RiskEngine`, which is built on
[rust-rule-engine](https://github.com/KSD-CO/rust-rule-engine). Leave it out if you only
need IDs and similarity.

## Usage

```rust
use rust_fingerprint::*;

// 1. Normalize
let client: ClientSignals = serde_json::from_slice(&request_body)?;
let server = ServerSignals {
    headers, // Vec<(String, String)>, in the order received
    ja4,     // from whatever terminates TLS
};
let signals = normalize(&client, &server);

// 2. Look up known devices by ID. `None` means there were too few signals.
let key = IdKey::new(secret)?; // at least 32 random bytes
let id = DeviceId::compute(&signals, &key);

// 3. Compare with the signals stored from an earlier visit
if let Some(result) = similarity(&signals, &stored, &Weights::default()) {
    println!("{} {} {:?}", result.score, result.coverage, result.differences);
}

// 4. Score the risk. Keep the engine and reuse it for the next request.
let mut engine = RiskEngine::with_default_rules();
let report = engine.assess(&signals, &RiskContext {
    ip_timezone: Some("Asia/Ho_Chi_Minh".into()), // from a GeoIP database
    numbers: [("accounts_on_device".to_string(), 3.0)].into(),
})?;
println!("{} {:?}", report.score, report.reasons);
```

`ClientSignals` accepts JSON like this. Every field is optional:

```json
{
  "user_agent": "Mozilla/5.0 …",
  "platform": "Win32",
  "languages": ["vi-VN", "en"],
  "timezone": "Asia/Ho_Chi_Minh",
  "screen": { "width": 1920, "height": 1080, "color_depth": 24, "pixel_ratio": 1.25 },
  "hardware_concurrency": 8,
  "device_memory": 8,
  "max_touch_points": 0,
  "webdriver": false,
  "webgl_vendor": "Google Inc. (Intel)",
  "webgl_renderer": "ANGLE (Intel, …)",
  "canvas_hash": "9f86d081…",
  "audio_hash": "60303ae2…",
  "fonts": ["Arial", "Calibri"]
}
```

## Risk rules

The default rules are in [rules/default.grl](rules/default.grl). Load your own with
`RiskEngine::from_grl`:

```grl
rule "Many accounts on one device" {
    when context.accounts_on_device >= 5
    then AddRisk("many_accounts", 40);
}
```

- Each rule runs once per request. Negative points lower the score.
- Conditions are comparisons joined with `&&`, `||` and `!`. Do not use `matches`: it
  looks for plain text, not a regular expression.
- Unknown facts and actions are rejected when the rules are loaded.
- A missing signal matches no comparison except `!=`.

| Facts | Names |
|-------|-------|
| `client.` | `os`, `browser`, `browser_major`, `platform`, `language`, `timezone`, `webdriver`, `hardware_concurrency`, `device_memory_mib`, `max_touch_points`, `webgl_vendor`, `webgl_renderer`, `font_count`, `screen_long_side`, `screen_short_side` |
| `server.` | `os`, `browser`, `browser_major`, `language`, `header_count`, `ja4` |
| `check.` | `headless`, `user_agent_mismatch`, `platform_mismatch`, `mobile_without_touch`, `software_renderer`, `timezone_unknown`, `timezone_ip_mismatch`, `client_signals_missing`, `accept_language_missing`, `issue_count` |
| `context.` | The names you put in `RiskContext::numbers` |

## Calibrate

The `evaluate` example measures how often one device is not recognized, and how often two
devices are taken for one, on visits you have labelled:

```bash
cargo run --release --example evaluate -- examples/data/synthetic.jsonl
```

The included file is made up and only shows the format. Its results say nothing about
real accuracy.

## Limits

- **Client signals can be forged.** Treat every result as risk evidence, never as
  authentication.
- **Devices of the same model can look identical**, iPhones above all. An equal ID or a
  similarity of 1 does not prove that it is the same device.
- **One device has several IDs**: one per browser, and a laptop's ID can change with an
  external monitor. Changing the key changes every ID.
- **An iPad in desktop mode** reports itself as macOS.

## Security and privacy

- Fill `ServerSignals` only from what your server observes, never from the client's
  payload.
- Limit the request body size before parsing it.
- The output may be personal data. Collect only what you need and set a retention period.
  Header values are not kept, apart from the parsed user agent and languages.

## Development

```bash
cargo fmt -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-features
cargo test
```

## License

[MIT](LICENSE)
