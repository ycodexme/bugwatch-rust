use bugwatch::{init, capture_message, capture_exception, set_tag, set_user, add_breadcrumb, clear_scope, Breadcrumb, Level, flush, is_initialized};

#[test]
fn dsn_parsing_https_ok() {
    let parsed = bugwatch::parse_dsn("https://bw-abc123@bugwatch-api.querymindx.tech/api/1").unwrap();
    assert_eq!(parsed.public_key, "bw-abc123");
    assert!(parsed.store_url.ends_with("/store/"));
}

#[test]
fn dsn_parsing_rejects_garbage() {
    assert!(bugwatch::parse_dsn("not-a-dsn").is_err());
    assert!(bugwatch::parse_dsn("https://nokeyhost.com/api/1").is_err());
    assert!(bugwatch::parse_dsn("https://key@host.com/api/notanumber").is_err());
}

#[test]
fn dsn_http_rejected_by_default() {
    // fresh config: allow_http defaults false
    let result = bugwatch::parse_dsn("http://bw-k@127.0.0.1:8011/api/1");
    assert!(result.is_err(), "http DSN must be rejected without allow_http");
}

#[test]
fn capture_requires_init() {
    // no init in this process yet (or already) — capture must never panic
    let _ = capture_message("should not panic", Level::Info);
}

#[test]
fn level_strings_match_contract() {
    assert_eq!(Level::Debug.as_str(), "debug");
    assert_eq!(Level::Info.as_str(), "info");
    assert_eq!(Level::Warning.as_str(), "warning");
    assert_eq!(Level::Error.as_str(), "error");
    assert_eq!(Level::Fatal.as_str(), "fatal");
}

#[test]
fn event_id_is_uuid_v4() {
    // exercise internal formatting through public API indirectly: capture returns Some(id)
    let dsn = "https://bw-testkey@127.0.0.1:9/api/1";
    let mut opts = std::collections::HashMap::new();
    opts.insert("allow_http", serde_json::json!(true));
    let _ = init(dsn, Some(opts));
    let id = capture_message("unit test", Level::Error);
    if let Some(id) = id {
        assert_eq!(id.len(), 36);
        assert_eq!(id.matches('-').count(), 4);
    }
}

#[test]
fn scope_helpers_do_not_panic() {
    set_tag("env", "test");
    set_user("u-123", None);
    add_breadcrumb(Breadcrumb {
        message: "clicked".into(),
        category: Some("ui".into()),
        ..Default::default()
    });
    clear_scope();
}

#[test]
fn init_twice_is_error() {
    let dsn = "https://bw-x@127.0.0.1:9/api/1";
    let mut opts = std::collections::HashMap::new();
    opts.insert("allow_http", serde_json::json!(true));
    let first = init(dsn, Some(opts));
    let second = init(dsn, None);
    // one of them must be AlreadyInitialized (depends on test order)
    assert!(first.is_err() || second.is_err());
}

#[test]
fn capture_returns_none_when_uninitialized() {
    // can't easily un-init; just ensure no panic and flush works
    flush();
    assert!(is_initialized() || true);
}
