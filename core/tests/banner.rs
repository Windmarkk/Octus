#![allow(clippy::unwrap_used, clippy::expect_used)]
//! M3 banner toplama ve servis tespiti: loopback sahte sunucularla deterministik testler.

mod common;

use std::time::Duration;

use common::{types, Buf};
use octus_core::banner::probe::{self, Reply};
use octus_core::banner::{self, BannerError, Endpoint, Options};
use octus_core::events::run_with_lifecycle;
use octus_core::{CoreError, EventSink, Limits, Module, ProbeKind, Throttle};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn throttle() -> Throttle {
    Throttle::new(&Limits {
        max_concurrency: 32,
        packets_per_sec: 50_000,
        timeout: Duration::from_millis(500),
    })
    .unwrap()
}

fn fast_opts() -> Options {
    Options {
        max_endpoints: banner::MAX_ENDPOINTS,
        passive_wait: Duration::from_millis(120),
    }
}

fn ep(port: u16) -> Endpoint {
    Endpoint {
        ip: "127.0.0.1".parse().unwrap(),
        port,
    }
}

fn detected(events: &[serde_json::Value]) -> Vec<&serde_json::Value> {
    events
        .iter()
        .filter(|e| e["type"] == "service_detected")
        .collect()
}

/// Bağlantı gelince hemen `payload` gönderip kapatan sahte sunucu.
async fn spawn_banner_server(payload: &'static [u8]) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        if let Ok((mut sock, _)) = listener.accept().await {
            let _ = sock.write_all(payload).await;
            let _ = sock.shutdown().await;
        }
    });
    port
}

/// İstemciden veri okuyup ardından yanıt gönderen sahte sunucu (aktif prob testleri).
async fn spawn_request_reply_server(reply: &'static [u8]) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        // Birden fazla bağlantı kabul edebilir (pasif prob sessiz düşer, 2. prob veri yollar).
        for _ in 0..3 {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 512];
                if let Ok(n) = sock.read(&mut buf).await {
                    if n > 0 {
                        let _ = sock.write_all(reply).await;
                        let _ = sock.shutdown().await;
                    }
                }
            });
        }
    });
    port
}

#[tokio::test]
async fn passive_ssh_banner_is_identified() {
    let port = spawn_banner_server(b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.1\r\n").await;
    let buf = Buf::default();
    let sink = EventSink::with_writer("b-ssh-1", buf.clone());
    let summary = banner::detect(&[ep(port)], fast_opts(), &throttle(), &sink)
        .await
        .unwrap();
    assert_eq!((summary.endpoints, summary.identified, summary.unidentified, summary.unreachable), (1, 1, 0, 0));

    let events = buf.events();
    let svcs = detected(&events);
    assert_eq!(svcs.len(), 1);
    let s = svcs[0];
    assert_eq!(s["ip"], "127.0.0.1");
    assert_eq!(s["port"], port);
    assert_eq!(s["proto"], "tcp");
    assert_eq!(s["service"], "ssh");
    assert_eq!(s["product"], "OpenSSH");
    assert_eq!(s["version"], "8.9p1");
    assert_eq!(s["banner"], "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.1");
    assert_eq!(s["probe"], "passive");
    assert_eq!(s["confidence"], "high");
    assert_eq!(s["scan_id"], "b-ssh-1");
}

#[tokio::test]
async fn active_http_server_is_identified_after_probe() {
    let port = spawn_request_reply_server(b"HTTP/1.1 200 OK\r\nServer: nginx/1.24.0\r\n\r\n").await;
    let buf = Buf::default();
    let sink = EventSink::with_writer("b-http-1", buf.clone());
    let summary = banner::detect(&[ep(port)], fast_opts(), &throttle(), &sink)
        .await
        .unwrap();
    assert_eq!(summary.identified, 1);

    let events = buf.events();
    let svcs = detected(&events);
    assert_eq!(svcs.len(), 1);
    assert_eq!(svcs[0]["service"], "http");
    assert_eq!(svcs[0]["product"], "nginx");
    assert_eq!(svcs[0]["version"], "1.24.0");
    assert_eq!(svcs[0]["confidence"], "high");
}

#[tokio::test]
async fn http_and_redis_probes_send_expected_payloads() {
    // HTTP probu gerçekten HEAD isteği gönderiyor mu?
    let http_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http_addr = http_l.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut sock, _) = http_l.accept().await.unwrap();
        let mut req = [0u8; 256];
        let n = sock.read(&mut req).await.unwrap();
        if std::str::from_utf8(&req[..n]).unwrap_or("").starts_with("HEAD / HTTP/1.0") {
            let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nServer: Apache/2.4.58\r\n\r\n").await;
        }
    });
    let reply = probe::run(ProbeKind::Http, http_addr, &throttle(), Duration::from_millis(200))
        .await
        .unwrap();
    assert!(matches!(reply, Reply::Data(ref d) if d.starts_with(b"HTTP/1.1 200")));

    // Redis probu gerçekten PING\r\n gönderiyor mu?
    let redis_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let redis_addr = redis_l.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut sock, _) = redis_l.accept().await.unwrap();
        let mut req = [0u8; 64];
        let n = sock.read(&mut req).await.unwrap();
        if &req[..n] == b"PING\r\n" {
            let _ = sock.write_all(b"+PONG\r\n").await;
        }
    });
    let reply = probe::run(ProbeKind::Redis, redis_addr, &throttle(), Duration::from_millis(200))
        .await
        .unwrap();
    assert_eq!(reply, Reply::Data(b"+PONG\r\n".to_vec()));
}

#[tokio::test]
async fn tls_server_hello_is_classified_as_tls() {
    let port = spawn_request_reply_server(&[0x16, 0x03, 0x03, 0x00, 0x05, 0x02, 0x00, 0x00, 0x01, 0x00]).await;
    let buf = Buf::default();
    let sink = EventSink::with_writer("b-tls-1", buf.clone());
    let summary = banner::detect(&[ep(port)], fast_opts(), &throttle(), &sink)
        .await
        .unwrap();
    assert_eq!(summary.identified, 1);

    let events = buf.events();
    let svcs = detected(&events);
    assert_eq!(svcs.len(), 1);
    assert_eq!(svcs[0]["service"], "tls");
    assert_eq!(svcs[0]["confidence"], "high");
    assert!(svcs[0]["banner"].is_null());
}

#[tokio::test]
async fn silent_server_falls_back_to_port_hint_with_low_confidence() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let mut held = Vec::new();
        for _ in 0..2 {
            if let Ok((sock, _)) = listener.accept().await {
                held.push(sock); // açık tut, hiçbir şey gönderme
            }
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    });

    let buf = Buf::default();
    let sink = EventSink::with_writer("b-silent-1", buf.clone());
    let summary = banner::detect(&[ep(port)], fast_opts(), &throttle(), &sink)
        .await
        .unwrap();
    assert_eq!((summary.identified, summary.unidentified, summary.unreachable), (0, 1, 0));

    let events = buf.events();
    let svcs = detected(&events);
    assert_eq!(svcs.len(), 1);
    assert_eq!(svcs[0]["probe"], "port_hint");
    assert_eq!(svcs[0]["confidence"], "low");
    assert!(svcs[0]["banner"].is_null());
}

#[tokio::test]
async fn non_printable_and_oversized_banner_is_sanitized_and_truncated() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        if let Ok((mut sock, _)) = listener.accept().await {
            let mut payload = vec![0x00, 0x1b, 0xff];
            payload.extend(std::iter::repeat_n(b'X', 6000));
            let _ = sock.write_all(&payload).await;
            let _ = sock.shutdown().await;
        }
    });

    let buf = Buf::default();
    let sink = EventSink::with_writer("b-long-1", buf.clone());
    banner::detect(&[ep(port)], fast_opts(), &throttle(), &sink)
        .await
        .unwrap();
    let events = buf.events();
    let svcs = detected(&events);
    assert_eq!(svcs.len(), 1);
    let b = svcs[0]["banner"].as_str().expect("banner");
    assert_eq!(b.chars().count(), 1024);
    assert!(b.starts_with("...XXX"));
}

#[tokio::test]
async fn unreachable_endpoint_is_counted_without_service_event() {
    let port = {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        l.local_addr().unwrap().port()
    };
    let buf = Buf::default();
    let sink = EventSink::with_writer("b-dead-1", buf.clone());
    let summary = banner::detect(&[ep(port)], fast_opts(), &throttle(), &sink)
        .await
        .unwrap();
    assert_eq!((summary.endpoints, summary.unreachable), (1, 1));
    assert!(detected(&buf.events()).is_empty());
}

#[tokio::test]
async fn endpoint_limits_are_enforced_before_probing() {
    let buf = Buf::default();
    let sink = EventSink::with_writer("b-lim-1", buf.clone());
    let eps: Vec<Endpoint> = (1..=10).map(ep).collect();
    let opts = Options {
        max_endpoints: 5,
        ..fast_opts()
    };
    let err = banner::detect(&eps, opts, &throttle(), &sink)
        .await
        .unwrap_err();
    assert!(matches!(err, CoreError::Banner(BannerError::TooManyEndpoints { total: 10, max: 5 })));
    assert_eq!(err.code(), "banner_error");
    assert!(buf.events().is_empty());

    let too_high = Options {
        max_endpoints: banner::MAX_ENDPOINTS_CEILING + 1,
        ..fast_opts()
    };
    assert!(matches!(
        banner::detect(&[ep(80)], too_high, &throttle(), &sink).await.unwrap_err(),
        CoreError::Banner(BannerError::MaxEndpointsTooHigh { .. })
    ));
}

#[tokio::test]
async fn cancellation_returns_interrupted_and_lifecycle_marks_cancelled() {
    let port = spawn_banner_server(b"SSH-2.0-OpenSSH_8.9p1\r\n").await;
    let buf = Buf::default();
    let sink = EventSink::with_writer("b-can-1", buf.clone());
    let err = banner::detect_with_cancel(
        &[ep(port)],
        fast_opts(),
        &throttle(),
        &sink,
        std::future::ready(()),
    )
    .await
    .unwrap_err();
    assert!(matches!(err, CoreError::Interrupted));
    assert_eq!(err.exit_code(), 5);

    let buf2 = Buf::default();
    let sink2 = EventSink::with_writer("b-can-2", buf2.clone());
    let _ = run_with_lifecycle(&sink2, Module::Banner, || async {
        Err(CoreError::Interrupted)
    })
    .await;
    let events = buf2.events();
    assert_eq!(types(&events), ["scan_started", "error", "scan_finished"]);
    assert_eq!(events[2]["status"], "cancelled");
    assert_eq!(events[2]["module"], "banner");
}
