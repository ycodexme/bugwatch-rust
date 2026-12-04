# bugwatch-sdk (Rust)

Official Rust SDK for [Bugwatch](https://bugwatch.roomylabs.com) error tracking. Zero-dependency (serde_json only), stdlib networking via the system `curl`.

## Install

```toml
[dependencies]
bugwatch-sdk = "0.1.0"
```

## Quickstart

```rust
use bugwatch::{init, capture_message, capture_exception, flush, Level};
use std::collections::HashMap;

fn main() {
    let mut opts = HashMap::new();
    opts.insert("environment", serde_json::json!("production"));
    opts.insert("release", serde_json::json!("1.0.0"));
    init("https://bw-YOUR_KEY@bugwatch-api.querymindx.tech/api/1", Some(opts)).unwrap();

    // Capture a message
    let _id = capture_message("Payment confirmed", Level::Info);

    // Capture an exception with backtrace
    let bt = std::backtrace::Backtrace::capture();
    let _id = capture_exception("Panic", "index out of bounds", Some(&bt));

    // IMPORTANT: block until async sends complete (short-lived processes)
    flush();
}
```

## API

| Function | Description |
|---|---|
| `init(dsn, options)` | Initialize with DSN + optional `environment`, `release`, `sample_rate`, `debug`, `allow_http` |
| `capture_message(msg, level)` | Capture a message; returns client-generated event id |
| `capture_exception(type, value, backtrace)` | Capture an exception with optional backtrace |
| `set_tag(key, value)` | Attach a tag to all subsequent events |
| `set_user(id, extra)` | Set user context (PII fields stripped) |
| `add_breadcrumb(Breadcrumb)` | Add a breadcrumb (capped at 100) |
| `clear_scope()` | Clear tags, user, context, breadcrumbs |
| `flush()` | **Required** — joins pending sender threads |
| `is_initialized()` | Check init state |

## Behavior

- **HTTPS enforced** — `http://` DSNs are rejected unless `allow_http: true` (dev only)
- **PII stripped** — `email`, `ip_address`, `ip`, `username` never leave the host
- **Never fatal** — network failures are swallowed; your app keeps running
- **Async send** — events post on background threads; call `flush()` before exit
- **Breadcrumbs** — ring buffer of 100, attached to every event

## DSN format

```
https://{public_key}@{host}/api/{project_id}
```

The public key is sent as the `X-Bugwatch-Key` header. Find it in **Settings → API keys**.

## License

MIT — see [LICENSE](LICENSE).
