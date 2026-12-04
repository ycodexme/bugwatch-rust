//! Isolated in its own test binary: `allow_http` lives in the process-global
//! config, and other contract tests call `init` with `allow_http: true`.
//! Sharing a process with them made this assertion order-dependent.

#[test]
fn dsn_http_rejected_by_default() {
    let result = bugwatch::parse_dsn("http://bw-k@127.0.0.1:8011/api/1");
    assert!(
        result.is_err(),
        "http DSN must be rejected without allow_http"
    );
}
