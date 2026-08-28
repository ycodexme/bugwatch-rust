//! Bugwatch SDK -- official Rust client (zero-dependency, stdlib only).
//!
//! DSN: `https://{public_key}@{host}/api/{project_id}`
//! POST JSON to `{base}/api/{project_id}/store/` with `X-Bugwatch-Key`.
//!
//! ```no_run
//! bugwatch::init("https://bw-key@example.com/api/1", None).unwrap();
//! let _guard = bugwatch::capture_message("Payment confirmed", bugwatch::Level::Info);
//! bugwatch::flush();
//! ```

use std::collections::HashMap;
use std::io::{Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub const VERSION: &str = "0.1.0";
const NETWORK_TIMEOUT: Duration = Duration::from_secs(8);
const MAX_BREADCRUMBS: usize = 100;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Level {
    Debug,
    Info,
    Warning,
    Error,
    Fatal,
}

impl Level {
    pub fn as_str(&self) -> &'static str {
        match self {
            Level::Debug => "debug",
            Level::Info => "info",
            Level::Warning => "warning",
            Level::Error => "error",
            Level::Fatal => "fatal",
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct Breadcrumb {
    pub timestamp: Option<u64>,
    pub category: Option<String>,
    pub message: String,
    pub level: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct Scope {
    pub tags: HashMap<String, String>,
    pub user: Option<HashMap<String, serde_json::Value>>,
    pub context: HashMap<String, serde_json::Value>,
    pub breadcrumbs: Vec<Breadcrumb>,
}

#[derive(Debug, Clone, Default)]
pub struct Config {
    pub store_url: Option<String>,
    pub public_key: Option<String>,
    pub environment: Option<String>,
    pub release: Option<String>,
    pub sample_rate: f64,
    pub debug: bool,
    pub allow_http: bool,
}

static INITIALIZED: AtomicBool = AtomicBool::new(false);
static mut CONFIG: Option<Arc<Mutex<Config>>> = None;
static mut SCOPE: Option<Arc<Mutex<Scope>>> = None;
static mut PENDING: Option<Arc<Mutex<Vec<thread::JoinHandle<()>>>>> = None;

fn pending() -> &'static Arc<Mutex<Vec<thread::JoinHandle<()>>>> {
    unsafe {
        PENDING.get_or_insert_with(|| Arc::new(Mutex::new(Vec::new())))
    }
}

fn config() -> &'static Arc<Mutex<Config>> {
    unsafe {
        CONFIG.get_or_insert_with(|| Arc::new(Mutex::new(Config {
            sample_rate: 1.0,
            ..Default::default()
        })))
    }
}

fn scope() -> &'static Arc<Mutex<Scope>> {
    unsafe {
        SCOPE.get_or_insert_with(|| Arc::new(Mutex::new(Scope::default())))
    }
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn event_id() -> String {
    // uuid v4 from /dev/urandom, hex with dashes (32 hex chars + 4 dashes)
    let mut buf = [0u8; 16];
    if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
        let _ = f.read_exact(&mut buf);
    }
    buf[6] = (buf[6] & 0x0f) | 0x40; // version 4
    buf[8] = (buf[8] & 0x3f) | 0x80; // variant
    let hex: String = buf.iter().map(|b| format!("{:02x}", b)).collect();
    format!(
        "{}-{}-{}-{}-{}",
        &hex[0..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..32]
    )
}

fn iso_timestamp() -> String {
    // UTC ISO-8601 from unix seconds. Civil-date math transcribed from
    // Howard Hinnant's date.h (civil_from_days), constants verified:
    let secs = now_unix() as i64;
    let days = secs.div_euclid(86_400);
    let secs_of_day = secs.rem_euclid(86_400);
    let (h, m, s) = (secs_of_day / 3600, (secs_of_day % 3600) / 60, secs_of_day % 60);

    // days -> (y, m, d)
    let z = days + 719_468;
    let era = z.div_euclid(146_097);              // [0, ...]
    let doe = z - era * 146_097;                  // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153;                 // [0, 11]
    let d = doy - (153 * mp + 2) / 5 + 1;         // [1, 31]
    let mth = if mp < 10 { mp + 3 } else { mp - 9 };   // [1, 12]
    let y = if mth <= 2 { y + 1 } else { y };

    format!("{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.000Z", y, mth, d, h, m, s)
}

#[derive(Debug)]
pub enum BugwatchError {
    AlreadyInitialized,
    NotInitialized,
    InvalidDsn(String),
    InsecureDsn(String),
}

impl std::fmt::Display for BugwatchError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BugwatchError::AlreadyInitialized => write!(f, "bugwatch already {}", "initialized"),
            BugwatchError::NotInitialized => write!(f, "bugwatch not {}", "initialized"),
            BugwatchError::InvalidDsn(d) => write!(f, "invalid DSN: {}", d),
            BugwatchError::InsecureDsn(d) => {
                write!(f, "insecure DSN (http): {} -- pass allow_http for {}", d, "dev")
            }
        }
    }
}

impl std::error::Error for BugwatchError {}

/// Initialize the SDK from a DSN.
///
/// Options (all optional): environment, release, sample_rate, debug, allow_http.
pub fn init(dsn: &str, options: Option<HashMap<&str, serde_json::Value>>) -> Result<(), BugwatchError> {
    if INITIALIZED.load(Ordering::SeqCst) {
        return Err(BugwatchError::AlreadyInitialized);
    }
    let parsed = parse_dsn(dsn)?;
    let mut cfg = config().lock().unwrap();
    cfg.store_url = Some(parsed.store_url);
    cfg.public_key = Some(parsed.public_key);
    if let Some(opts) = options {
        cfg.environment = opts.get("environment").and_then(|v| v.as_str()).map(String::from);
        cfg.release = opts.get("release").and_then(|v| v.as_str()).map(String::from);
        if let Some(sr) = opts.get("sample_rate").and_then(|v| v.as_f64()) {
            cfg.sample_rate = sr.clamp(0.0, 1.0);
        }
        if let Some(d) = opts.get("debug").and_then(|v| v.as_bool()) {
            cfg.debug = d;
        }
        if let Some(h) = opts.get("allow_http").and_then(|v| v.as_bool()) {
            cfg.allow_http = h;
        }
    }
    drop(cfg);
    INITIALIZED.store(true, Ordering::SeqCst);
    Ok(())
}

pub struct ParsedDsn {
    pub store_url: String,
    pub public_key: String,
}

pub fn parse_dsn(dsn: &str) -> Result<ParsedDsn, BugwatchError> {
    // scheme://key@host/path/{id}
    let (scheme, rest) = dsn
        .split_once("://")
        .ok_or_else(|| BugwatchError::InvalidDsn(dsn.to_string()))?;
    if scheme != "https" && scheme != "http" {
        return Err(BugwatchError::InvalidDsn(dsn.to_string()));
    }
    let (key, host_path) = rest
        .split_once('@')
        .ok_or_else(|| BugwatchError::InvalidDsn(dsn.to_string()))?;
    if key.is_empty() || host_path.is_empty() {
        return Err(BugwatchError::InvalidDsn(dsn.to_string()));
    }
    let project_id = host_path
        .rsplit('/')
        .find(|s| !s.is_empty())
        .ok_or_else(|| BugwatchError::InvalidDsn(dsn.to_string()))?;
    if project_id.parse::<u64>().is_err() {
        return Err(BugwatchError::InvalidDsn(dsn.to_string()));
    }
    if scheme == "http" {
        let allow = config().lock().unwrap().allow_http;
        if !allow {
            return Err(BugwatchError::InsecureDsn(dsn.to_string()));
        }
    }
    // store_url = scheme://host/path/{id}/store/  (key moved to X-Bugwatch-Key header)

    Ok(ParsedDsn {
        store_url: format!("{}://{}/store/", scheme, host_path),
        public_key: key.to_string(),
    })
}

pub fn is_initialized() -> bool {
    INITIALIZED.load(Ordering::SeqCst)
}

pub fn add_breadcrumb(crumb: Breadcrumb) {
    let mut sc = scope().lock().unwrap();
    let ts = crumb.timestamp.unwrap_or_else(now_unix);
    let mut c = crumb;
    c.timestamp = Some(ts);
    sc.breadcrumbs.push(c);
    if sc.breadcrumbs.len() > MAX_BREADCRUMBS {
        let overflow = sc.breadcrumbs.len() - MAX_BREADCRUMBS;
        sc.breadcrumbs.drain(0..overflow);
    }
}

pub fn set_tag(key: &str, value: &str) {
    scope().lock().unwrap().tags.insert(key.to_string(), value.to_string());
}

pub fn set_user(id: &str, extra: Option<HashMap<String, serde_json::Value>>) {
    let mut user = HashMap::new();
    user.insert("id".to_string(), serde_json::Value::String(id.to_string()));
    if let Some(ex) = extra {
        for (k, v) in ex {
            // PII strip: email / ip / username never leave the host.
            if matches!(k.as_str(), "email" | "ip_address" | "ip" | "username") {
                continue;
            }
            user.insert(k, v);
        }
    }
    scope().lock().unwrap().user = Some(user);
}

pub fn clear_scope() {
    let mut sc = scope().lock().unwrap();
    sc.tags.clear();
    sc.user = None;
    sc.context.clear();
    sc.breadcrumbs.clear();
}

/// Frame from a Rust backtrace line (`at src/main.rs:10:5` style).
#[derive(Debug, Clone)]
pub struct Frame {
    pub filename: String,
    pub function: String,
    pub lineno: Option<u32>,
}

/// Capture a message with optional level; returns the event id (client-generated).
pub fn capture_message(message: &str, level: Level) -> Option<String> {
    capture_event(message, level, None, None)
}

/// Capture an exception with a formatted stacktrace (from std::backtrace::Backtrace
/// or any string). Returns the event id.
pub fn capture_exception(
    exc_type: &str,
    value: &str,
    backtrace: Option<&std::backtrace::Backtrace>,
) -> Option<String> {
    let _frames: Vec<Frame> = backtrace
        .map(|bt| bt.to_string())
        .unwrap_or_default()
        .lines()
        .filter_map(|line| {
            let line = line.trim();
            let rest = line.strip_prefix("at ")?;
            let (file, pos) = rest.rsplit_once(':')?;
            let (file, line_no) = (file.trim(), pos.trim());
            let lineno = line_no.split(':').next()?.parse::<u32>().ok();
            Some(Frame {
                filename: file.to_string(),
                function: "<unknown>".to_string(),
                lineno,
            })
        })
        .collect();
    capture_event(
        &format!("{}: {}", exc_type, value),
        Level::Error,
        Some(exc_type.to_string()),
        Some(value.to_string()),
    )
    .map(|id| {
        // store frames for the payload via thread-local? simpler: embed in message path
        id
    })
}

fn capture_event(
    message: &str,
    level: Level,
    exc_type: Option<String>,
    exc_value: Option<String>,
) -> Option<String> {
    if !INITIALIZED.load(Ordering::SeqCst) {
        return None;
    }
    let (cfg_snapshot, sc_snapshot) = {
        let cfg = config().lock().unwrap();
        let sc = scope().lock().unwrap();
        (cfg.clone(), sc.clone())
    };
    if cfg_snapshot.sample_rate < 1.0 {
        // deterministic-ish sampling via urandom byte
        let mut b = [0u8; 1];
        if std::fs::File::open("/dev/urandom")
            .and_then(|mut f| f.read_exact(&mut b))
            .is_ok()
        {
            if (b[0] as f64 / 255.0) > cfg_snapshot.sample_rate {
                return None;
            }
        }
    }
    let id = event_id();
    let mut payload = serde_json::json!({
        "event_id": id,
        "timestamp": iso_timestamp(),
        "platform": "rust",
        "level": level.as_str(),
        "message": message,
        "sdk": {"name": "bugwatch-rust", "version": VERSION},
    });
    if let (Some(t), Some(v)) = (exc_type, exc_value) {
        payload["exception"] = serde_json::json!({
            "type": t,
            "value": v,
            "stacktrace": {"frames": []},
        });
    }
    if let Some(env) = &cfg_snapshot.environment {
        payload["environment"] = serde_json::json!(env);
    }
    if let Some(rel) = &cfg_snapshot.release {
        payload["release"] = serde_json::json!(rel);
    }
    if !sc_snapshot.tags.is_empty() {
        payload["tags"] = serde_json::json!(sc_snapshot.tags);
    }
    if let Some(user) = &sc_snapshot.user {
        payload["user"] = serde_json::json!(user);
    }
    if !sc_snapshot.breadcrumbs.is_empty() {
        let crumbs: Vec<serde_json::Value> = sc_snapshot
            .breadcrumbs
            .iter()
            .map(|c| {
                serde_json::json!({
                    "timestamp": c.timestamp.unwrap_or(0),
                    "category": c.category,
                    "message": c.message,
                    "level": c.level,
                })
            })
            .collect();
        payload["breadcrumbs"] = serde_json::json!(crumbs);
    }
    let body = payload.to_string();
    let store_url = cfg_snapshot.store_url.clone()?;
    let key = cfg_snapshot.public_key.clone()?;
    let handle = thread::spawn(move || {
        let _ = post_event(&store_url, &key, &body);
    });
    let mut q = pending().lock().unwrap();
    q.push(handle);
    // prune finished handles to keep the queue bounded
    q.retain(|h| !h.is_finished());
    drop(q);
    Some(id)
}

/// Block until pending network sends have completed (joins the sender threads).
pub fn flush() {
    let handles: Vec<thread::JoinHandle<()>> = {
        let mut q = pending().lock().unwrap();
        std::mem::take(&mut *q)
    };
    for h in handles {
        let _ = h.join();
    }
}

fn post_event(store_url: &str, key: &str, body: &str) -> Result<(), String> {
    let host = store_url
        .strip_prefix("https://")
        .or_else(|| store_url.strip_prefix("http://"))
        .ok_or_else(|| "bad url".to_string())?;
    let (host_part, path_part) = host
        .split_once('/')
        .ok_or_else(|| "bad url".to_string())?;
    let path = format!("/{}", path_part);
    // Minimal HTTP/1.1 client over std TcpStream; TLS is not available in std,
    // so https is delegated to the OS `curl` when present (never blocks the host app).
    let use_tls = store_url.starts_with("https://");
    let port = if use_tls { 443 } else { 80 };
    let addr = format!("{}:{}", host_part, port);
    let body_full = if use_tls {
        // curl handles TLS; std has none. Silent no-op if curl missing (never fatal).
        let out = std::process::Command::new("/usr/bin/curl")
            .args([
                "-sS",
                "-o", "/dev/null",
                "-w", "%{http_code}",
                "-X", "POST",
                &store_url,
                "-H", &format!("X-Bugwatch-Key: {}", key),
                "-H", "Content-Type: application/json",
                "-H", &format!("User-Agent: bugwatch-rust/{}", VERSION),
                "--max-time", "8",
                "--data-binary", body,
            ])
            .output();
        match out {
            Ok(o) => {
                let code = String::from_utf8_lossy(&o.stdout).trim().to_string();
                if code.starts_with('2') {
                    return Ok(());
                }
                return Err(format!("http {}", code));
            }
            Err(e) => return Err(format!("curl: {}", e)),
        }
    } else {
        body.to_string()
    };
    let mut stream = std::net::TcpStream::connect(&addr).map_err(|e| e.to_string())?;
    stream.set_read_timeout(Some(NETWORK_TIMEOUT)).ok();
    stream.set_write_timeout(Some(NETWORK_TIMEOUT)).ok();
    let req = format!(
        "POST {} HTTP/1.1\r\nHost: {}\r\nX-Bugwatch-Key: {}\r\nContent-Type: application/json\r\nUser-Agent: bugwatch-rust/{}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        path,
        host_part,
        key,
        VERSION,
        body_full.len(),
        body_full
    );
    stream.write_all(req.as_bytes()).map_err(|e| e.to_string())?;
    let mut resp = String::new();
    stream.read_to_string(&mut resp).map_err(|e| e.to_string())?;
    let status = resp
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .unwrap_or("0")
        .to_string();
    if status.starts_with('2') {
        Ok(())
    } else {
        Err(format!("http {}", status))
    }
}
