#![allow(clippy::unwrap_used, clippy::expect_used)]
//! CLI sözleşmesi: stdout = NDJSON, çıkış kodları sabit, loglar stderr'de.

mod common;

use std::process::{Command, Output};

use common::{parse_ndjson, types};

fn octus(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_octus-core"))
        .args(args)
        .output()
        .expect("octus-core çalıştırılamadı")
}

fn code(o: &Output) -> i32 {
    o.status.code().expect("sinyalle sonlandı")
}

fn stdout(o: &Output) -> String {
    String::from_utf8(o.stdout.clone()).expect("utf8")
}

#[test]
fn check_scope_valid_emits_lifecycle_and_exits_zero() {
    let o = octus(&["--scan-id", "cli-ok-1", "check-scope", "192.168.1.0/24", "10.1.2.3"]);
    assert_eq!(code(&o), 0);
    let events = parse_ndjson(&stdout(&o));
    assert_eq!(types(&events), ["scan_started", "scope_verified", "scan_finished"]);
    let verified = &events[1]["targets"];
    assert_eq!(verified[0]["target"], "192.168.1.0/24");
    assert_eq!(verified[0]["host_count"], 254);
    assert_eq!(events[2]["status"], "ok");
    assert!(events.iter().all(|e| e["scan_id"] == "cli-ok-1"));
}

#[test]
fn out_of_scope_target_exits_3_with_error_event() {
    let o = octus(&["check-scope", "192.168.1.1", "8.8.8.8"]);
    assert_eq!(code(&o), 3);
    let events = parse_ndjson(&stdout(&o));
    assert!(
        events.iter().all(|e| e["type"] != "scope_verified"),
        "hepsi-ya-da-hiçbiri: hiçbir hedef doğrulanmış sayılmamalı"
    );
}

#[test]
fn hostname_is_rejected_as_scope_violation() {
    let o = octus(&["check-scope", "router.local"]);
    assert_ne!(code(&o), 0);
    assert!(parse_ndjson(&stdout(&o)).iter().all(|e| e["type"] != "scope_verified"));
}

#[test]
fn invalid_limits_exit_2_before_any_event() {
    for args in [
        ["--pps", "0", "check-scope", "127.0.0.1"],
        ["--concurrency", "99999", "check-scope", "127.0.0.1"],
        ["--timeout-ms", "1", "check-scope", "127.0.0.1"],
    ] {
        let o = octus(&args);
        assert_eq!(code(&o), 2, "{args:?}");
        assert!(stdout(&o).trim().is_empty(), "{args:?}: stdout boş olmalı");
    }
}

#[test]
fn invalid_scan_id_is_rejected() {
    let o = octus(&["--scan-id", "../etc/passwd", "check-scope", "127.0.0.1"]);
    assert_ne!(code(&o), 0);
    assert!(stdout(&o).trim().is_empty());
}

#[test]
fn discover_loopback_over_tcp_reports_host() {
    let o = octus(&[
        "--timeout-ms", "500", "discover", "127.0.0.1", "--no-arp", "--no-icmp",
    ]);
    assert_eq!(code(&o), 0);
    let events = parse_ndjson(&stdout(&o));
    let t = types(&events);
    assert_eq!(t.first().map(String::as_str), Some("scan_started"));
    assert_eq!(t.last().map(String::as_str), Some("scan_finished"));
    assert!(t.contains(&"scope_verified".to_string()));
    let host = events.iter().find(|e| e["type"] == "host_found").expect("host_found");
    assert_eq!(host["ip"], "127.0.0.1");
}

#[test]
fn stdout_is_pure_ndjson_even_with_verbose_logs() {
    let o = octus(&["--log-level", "debug", "check-scope", "127.0.0.1"]);
    assert_eq!(code(&o), 0);
    // Her stdout satırı JSON olmalı; loglar yalnızca stderr'e gider.
    parse_ndjson(&stdout(&o));
}

#[test]
fn schema_subcommand_prints_valid_json_schema() {
    let o = octus(&["schema"]);
    assert_eq!(code(&o), 0);
    let v: serde_json::Value = serde_json::from_str(&stdout(&o)).expect("JSON");
    assert_eq!(v["title"], "Envelope");
}

// ---- M2: scan-ports ----

fn listener() -> (std::net::TcpListener, u16) {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let p = l.local_addr().unwrap().port();
    (l, p)
}

#[test]
fn scan_ports_reports_open_port_and_summary() {
    let (_l, port) = listener();
    let o = octus(&["--timeout-ms", "500", "scan-ports", "127.0.0.1", "--ports", &port.to_string()]);
    assert_eq!(code(&o), 0);
    let events = parse_ndjson(&stdout(&o));
    let t = types(&events);
    assert_eq!(t.first().map(String::as_str), Some("scan_started"));
    assert_eq!(t.last().map(String::as_str), Some("scan_finished"));
    let r = events.iter().find(|e| e["type"] == "port_result").expect("port_result");
    assert_eq!((r["port"].as_u64(), r["state"].as_str()), (Some(u64::from(port)), Some("open")));
    let sum = events.iter().find(|e| e["type"] == "port_scan_summary").expect("özet");
    assert_eq!(sum["open"], 1);
    assert_eq!(events.last().unwrap()["module"], "port_scan");
}

#[test]
fn scan_ports_invalid_expressions_exit_2_with_empty_stdout() {
    for bad in ["0", "65536", "abc", "10-5", ""] {
        let o = octus(&["scan-ports", "127.0.0.1", "--ports", bad]);
        assert_eq!(code(&o), 2, "{bad:?}");
        assert!(stdout(&o).trim().is_empty(), "{bad:?}");
    }
}

#[test]
fn scan_ports_out_of_scope_exits_3() {
    let o = octus(&["scan-ports", "8.8.8.8", "--ports", "80"]);
    assert_eq!(code(&o), 3);
    assert!(parse_ndjson(&stdout(&o)).iter().all(|e| e["type"] != "port_result"));
}

#[test]
fn scan_ports_probe_limit_is_enforced() {
    let o = octus(&["scan-ports", "10.0.0.0/24", "--ports", "1-100", "--max-probes", "1000"]);
    assert_eq!(code(&o), 2);
    let events = parse_ndjson(&stdout(&o));
    assert!(events.iter().all(|e| e["type"] != "port_result"));
    assert!(events.iter().any(|e| e["type"] == "error" && e["code"] == "portscan_error"));

    let o = octus(&["scan-ports", "127.0.0.1", "--ports", "80", "--max-probes", "99999999"]);
    assert_eq!(code(&o), 2);
}

#[test]
fn scan_ports_include_closed_flag() {
    let (l, port) = listener();
    drop(l);
    let p = port.to_string();
    let o = octus(&["--timeout-ms", "500", "scan-ports", "127.0.0.1", "--ports", &p]);
    assert!(parse_ndjson(&stdout(&o)).iter().all(|e| e["type"] != "port_result"));
    let o = octus(&["--timeout-ms", "500", "scan-ports", "127.0.0.1", "--ports", &p, "--include-closed"]);
    let events = parse_ndjson(&stdout(&o));
    let r = events.iter().find(|e| e["type"] == "port_result").expect("closed olayı");
    assert_eq!(r["state"], "closed");
}
