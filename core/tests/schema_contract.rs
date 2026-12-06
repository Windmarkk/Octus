#![allow(clippy::unwrap_used, clippy::expect_used)]
//! Sözleşme testi: `contracts/events.schema.json`, Rust tiplerinden üretilen şemayla
//! birebir aynı olmalıdır. Rust tipleri tek doğruluk kaynağıdır.
//!
//! Şemayı yenilemek için:  `UPDATE_CONTRACTS=1 cargo test --test schema_contract`

use std::path::PathBuf;

use octus_core::events::Envelope;
use serde_json::Value;

fn schema_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../contracts/events.schema.json")
}

fn generated() -> Value {
    let schema = schemars::schema_for!(Envelope);
    serde_json::to_value(schema).expect("şema serileştirilemedi")
}

#[test]
fn committed_schema_matches_rust_types() {
    let generated = generated();
    if std::env::var_os("UPDATE_CONTRACTS").is_some() {
        let mut text = serde_json::to_string_pretty(&generated).expect("json");
        text.push('\n');
        std::fs::write(schema_path(), text).expect("şema yazılamadı");
        return;
    }
    let committed: Value = serde_json::from_str(
        &std::fs::read_to_string(schema_path()).expect("events.schema.json okunamadı"),
    )
    .expect("events.schema.json geçerli JSON değil");
    assert_eq!(
        committed, generated,
        "contracts/events.schema.json güncel değil; UPDATE_CONTRACTS=1 ile yenileyin"
    );
}

#[test]
fn schema_lists_every_event_type() {
    let text = serde_json::to_string(&generated()).expect("json");
    for t in [
        "scan_started",
        "scope_verified",
        "progress",
        "warning",
        "error",
        "host_found",
        "port_result",
        "port_scan_summary",
        "service_detected",
        "tls_info",
        "tls_audit_summary",
        "passive_alert",
        "passive_summary",
        "scan_finished",
    ] {
        assert!(text.contains(&format!("\"{t}\"")), "şemada {t} yok");
    }
}

#[test]
fn contracts_directory_has_no_duplicate_event_schema() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../contracts");
    let top_level: Vec<String> = std::fs::read_dir(dir)
        .expect("contracts/ okunamadı")
        .filter_map(Result::ok)
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.ends_with(".schema.json"))
        .collect();
    let event_schemas = top_level.iter().filter(|n| n.contains("event")).count();
    assert_eq!(event_schemas, 1, "tek olay şeması olmalı: {top_level:?}");
}
