fn main() {
    let mut opts = std::collections::HashMap::new();
    opts.insert("allow_http", serde_json::json!(false));
    bugwatch::init("https://fc52164cd6faf5f7244edf4b7f6ac910@bugwatch-api.querymindx.tech/api/1", Some(opts)).unwrap();
    let id = bugwatch::capture_message("Rust SDK live validation", bugwatch::Level::Error).unwrap();
    println!("RUST_ID={}", id);
    bugwatch::flush();
}
