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


// ---- M3: detect-services ----

fn octus_stdin(args: &[&str], input: &str) -> Output {
    use std::io::Write;
    use std::process::Stdio;
    let mut child = Command::new(env!("CARGO_BIN_EXE_octus-core"))
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("octus-core başlatılamadı");
    child
        .stdin
        .take()
        .expect("stdin")
        .write_all(input.as_bytes())
        .expect("stdin yazılamadı");
    child.wait_with_output().expect("wait")
}

fn spawn_sync_banner(payload: &'static [u8], max_conns: usize) -> (u16, std::thread::JoinHandle<()>) {
    use std::io::Write;
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let handle = std::thread::spawn(move || {
        for _ in 0..max_conns {
            if let Ok((mut s, _)) = l.accept() {
                let _ = s.write_all(payload);
            }
        }
    });
    (port, handle)
}

#[test]
fn detect_services_via_endpoints_identifies_ssh() {
    let (port, handle) = spawn_sync_banner(b"SSH-2.0-OpenSSH_8.9p1 Ubuntu\r\n", 1);
    let ep = format!("127.0.0.1:{port}");
    let o = octus(&["--timeout-ms", "500", "detect-services", "--endpoints", &ep]);
    let _ = handle.join();
    assert_eq!(code(&o), 0);
    let events = parse_ndjson(&stdout(&o));
    assert_eq!(types(&events).first().map(String::as_str), Some("scan_started"));
    assert_eq!(types(&events).last().map(String::as_str), Some("scan_finished"));
    let svc = events
        .iter()
        .find(|e| e["type"] == "service_detected")
        .expect("service_detected");
    assert_eq!(svc["service"], "ssh");
    assert_eq!(svc["product"], "OpenSSH");
    assert_eq!(svc["version"], "8.9p1");
    assert_eq!(svc["confidence"], "high");
    assert_eq!(events.last().unwrap()["module"], "banner");
}

#[test]
fn scan_ports_piped_into_detect_services_end_to_end() {
    // 1 bağlantı scan-ports için, 1 bağlantı detect-services için.
    let (port, handle) = spawn_sync_banner(b"220 (vsFTPd 3.0.5)\r\n", 2);
    let p_str = port.to_string();
    let scan_out = octus(&["--timeout-ms", "500", "scan-ports", "127.0.0.1", "--ports", &p_str]);
    assert_eq!(code(&scan_out), 0);

    let det_out = octus_stdin(
        &["--timeout-ms", "500", "detect-services", "--from-stdin"],
        &stdout(&scan_out),
    );
    let _ = handle.join();
    assert_eq!(code(&det_out), 0);
    let events = parse_ndjson(&stdout(&det_out));
    let svc = events
        .iter()
        .find(|e| e["type"] == "service_detected")
        .expect("service_detected");
    assert_eq!(svc["service"], "ftp");
    assert_eq!(svc["product"], "vsftpd");
    assert_eq!(svc["version"], "3.0.5");
}

#[test]
fn detect_services_rejects_missing_invalid_and_out_of_scope_inputs() {
    // Hiç girdi yok -> 2
    assert_eq!(code(&octus(&["detect-services"])), 2);
    // Geçersiz port -> 2
    assert_eq!(code(&octus(&["detect-services", "--endpoints", "127.0.0.1:0"])), 2);
    // Kapsam dışı endpoint -> 3
    let o = octus(&["detect-services", "--endpoints", "8.8.8.8:80"]);
    assert_eq!(code(&o), 3);
    assert!(stdout(&o).trim().is_empty());
    // Stdin içinde kapsam dışı satır -> 3
    let bad_stdin = r#"{"type":"port_result","ip":"1.1.1.1","port":80,"proto":"tcp","state":"open"}"#;
    let o = octus_stdin(&["detect-services", "--from-stdin"], bad_stdin);
    assert_eq!(code(&o), 3);
    assert!(stdout(&o).trim().is_empty());
    // max_endpoints tavan üstü -> 2
    let o = octus(&["detect-services", "--endpoints", "127.0.0.1:22", "--max-endpoints", "999999"]);
    assert_eq!(code(&o), 2);
}

// ---- M4: audit-tls ----

#[allow(deprecated)]
fn spawn_tls_listener(max_conns: usize) -> (u16, std::thread::JoinHandle<()>) {
    use std::sync::Arc;
    use rcgen::{CertificateParams, KeyPair};
    use rustls::crypto::ring;
    use rustls::pki_types::PrivateKeyDer;
    use rustls::ServerConfig;
    use tokio_rustls::TlsAcceptor;

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let std_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = std_listener.local_addr().unwrap().port();
    std_listener.set_nonblocking(true).unwrap();

    let params = CertificateParams::new(vec!["cli-test.local".to_string()]).unwrap();
    let key = KeyPair::generate().unwrap();
    let cert = params.self_signed(&key).unwrap();
    let key_der = PrivateKeyDer::Pkcs8(key.serialize_der().into());
    let provider = Arc::new(ring::default_provider());
    let cfg = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert.der().clone()], key_der)
        .unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(cfg));

    let handle = std::thread::spawn(move || {
        rt.block_on(async move {
            let listener = tokio::net::TcpListener::from_std(std_listener).unwrap();
            for _ in 0..max_conns {
                if let Ok((sock, _)) = listener.accept().await {
                    let _ = acceptor.accept(sock).await;
                }
            }
        });
    });
    (port, handle)
}

#[test]
fn audit_tls_via_endpoints_inspects_tls_server() {
    let (port, handle) = spawn_tls_listener(1);
    let ep = format!("127.0.0.1:{port}");
    let o = octus(&[
        "--timeout-ms",
        "800",
        "audit-tls",
        "--endpoints",
        &ep,
        "--no-legacy-check",
    ]);
    let _ = handle.join();
    assert_eq!(code(&o), 0);
    let events = parse_ndjson(&stdout(&o));
    assert_eq!(types(&events).first().map(String::as_str), Some("scan_started"));
    assert_eq!(types(&events).last().map(String::as_str), Some("scan_finished"));
    assert_eq!(events.last().unwrap()["module"], "tls");

    let info = events
        .iter()
        .find(|e| e["type"] == "tls_info")
        .expect("tls_info");
    assert_eq!(info["port"], port);
    assert_eq!(info["self_signed"], true);
    assert_eq!(info["expired"], false);
    assert!(info["san"]
        .as_array()
        .unwrap()
        .iter()
        .any(|s| s == "cli-test.local"));
}

#[test]
fn scan_ports_piped_into_audit_tls_end_to_end() {
    // 1 bağlantı scan-ports için, 1 bağlantı audit-tls için.
    let (port, handle) = spawn_tls_listener(2);
    let p_str = port.to_string();
    let scan_out = octus(&["--timeout-ms", "800", "scan-ports", "127.0.0.1", "--ports", &p_str]);
    assert_eq!(code(&scan_out), 0);

    let tls_out = octus_stdin(
        &[
            "--timeout-ms",
            "800",
            "audit-tls",
            "--from-stdin",
            "--no-legacy-check",
        ],
        &stdout(&scan_out),
    );
    let _ = handle.join();
    assert_eq!(code(&tls_out), 0);
    let events = parse_ndjson(&stdout(&tls_out));
    let info = events
        .iter()
        .find(|e| e["type"] == "tls_info")
        .expect("tls_info");
    assert_eq!(info["ip"], "127.0.0.1");
    assert_eq!(info["port"], port);
}

#[test]
fn audit_tls_rejects_missing_invalid_and_out_of_scope_inputs() {
    assert_eq!(code(&octus(&["audit-tls"])), 2);
    assert_eq!(code(&octus(&["audit-tls", "--endpoints", "127.0.0.1:0"])), 2);
    let o = octus(&["audit-tls", "--endpoints", "8.8.8.8:443"]);
    assert_eq!(code(&o), 3);
    assert!(stdout(&o).trim().is_empty());
    let bad_stdin = r#"{"type":"service_detected","ip":"1.1.1.1","port":443,"service":"tls"}"#;
    let o = octus_stdin(&["audit-tls", "--from-stdin"], bad_stdin);
    assert_eq!(code(&o), 3);
    assert!(stdout(&o).trim().is_empty());
    let o = octus(&["audit-tls", "--endpoints", "127.0.0.1:443", "--max-endpoints", "999999"]);
    assert_eq!(code(&o), 2);
}

// ---- M5: monitor-passive ----

#[test]
fn monitor_passive_rejects_out_of_scope_gateway_and_dhcp() {
    let o = octus(&["monitor-passive", "--gateway", "8.8.8.8"]);
    assert_eq!(code(&o), 3);
    assert!(stdout(&o).trim().is_empty());

    let o = octus(&["monitor-passive", "--allowed-dhcp", "192.168.1.1,1.1.1.1"]);
    assert_eq!(code(&o), 3);
    assert!(stdout(&o).trim().is_empty());
}

#[test]
fn monitor_passive_rejects_unknown_interface_and_ipv6_gateway() {
    let o = octus(&[
        "monitor-passive",
        "--interface",
        "octus_olmayan_if0",
        "--duration-secs",
        "1",
    ]);
    assert_eq!(code(&o), 2);
    let events = parse_ndjson(&stdout(&o));
    assert!(events
        .iter()
        .any(|e| e["type"] == "error" && e["code"] == "passive_error"));

    let o = octus(&["monitor-passive", "--gateway", "::1"]);
    assert_eq!(code(&o), 2);
    assert!(stdout(&o).trim().is_empty());
}
