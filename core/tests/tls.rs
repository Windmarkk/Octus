#![allow(clippy::unwrap_used, clippy::expect_used)]
//! M4 TLS denetimi: loopback sahte TLS / ham sunucularla deterministik entegrasyon testleri.

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::{types, Buf};
use octus_core::events::run_with_lifecycle;
use octus_core::tls::{self, Endpoint, Options, TlsError};
use octus_core::{CoreError, EventSink, Limits, Module, Throttle};
use rcgen::{date_time_ymd, CertificateParams, DistinguishedName, DnType, KeyPair, SanType};
use rustls::crypto::ring;
use rustls::pki_types::PrivateKeyDer;
use rustls::ServerConfig;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

fn throttle() -> Throttle {
    Throttle::new(&Limits {
        max_concurrency: 32,
        packets_per_sec: 50_000,
        timeout: Duration::from_millis(800),
    })
    .unwrap()
}

fn ep(port: u16) -> Endpoint {
    Endpoint {
        ip: "127.0.0.1".parse().unwrap(),
        port,
    }
}

#[allow(deprecated)]
fn make_acceptor(
    params: CertificateParams,
    alpn: Vec<Vec<u8>>,
) -> TlsAcceptor {
    let key = KeyPair::generate().unwrap();
    let cert = params.self_signed(&key).unwrap();
    let key_der = PrivateKeyDer::Pkcs8(key.serialize_der().into());
    let provider = Arc::new(ring::default_provider());
    let mut cfg = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert.der().clone()], key_der)
        .unwrap();
    cfg.alpn_protocols = alpn;
    TlsAcceptor::from(Arc::new(cfg))
}

async fn spawn_tls_server(acceptor: TlsAcceptor, max_conns: usize) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        for _ in 0..max_conns {
            let Ok((sock, _)) = listener.accept().await else {
                break;
            };
            let acc = acceptor.clone();
            tokio::spawn(async move {
                let _ = acc.accept(sock).await;
            });
        }
    });
    port
}

fn tls_infos(events: &[serde_json::Value]) -> Vec<&serde_json::Value> {
    events.iter().filter(|e| e["type"] == "tls_info").collect()
}

#[tokio::test]
async fn valid_tls_server_emits_tls_info_and_summary() {
    let mut params = CertificateParams::new(vec!["octus.local".to_string()]).unwrap();
    params
        .subject_alt_names
        .push(SanType::IpAddress("127.0.0.1".parse().unwrap()));
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, "octus-test");
    params.distinguished_name = dn;

    let acceptor = make_acceptor(params, vec![b"h2".to_vec(), b"http/1.1".to_vec()]);
    // 1 modern handshake + 2 legacy probes (TLS 1.0 & 1.1)
    let port = spawn_tls_server(acceptor, 3).await;

    let buf = Buf::default();
    let sink = EventSink::with_writer("tls-valid", buf.clone());
    let summary = tls::audit(&[ep(port)], Options::default(), &throttle(), &sink)
        .await
        .unwrap();

    assert_eq!(summary.endpoints, 1);
    assert_eq!(summary.audited, 1);
    assert_eq!(summary.non_tls, 0);
    assert_eq!(summary.unreachable, 0);

    let events = buf.events();
    let infos = tls_infos(&events);
    assert_eq!(infos.len(), 1);
    let info = infos[0];
    assert!(matches!(info["version"].as_str(), Some("TLSv1.3" | "TLSv1.2")));
    assert_eq!(info["weak_cipher"], false);
    assert_eq!(info["alpn"], "h2");
    assert_eq!(info["self_signed"], true);
    assert_eq!(info["expired"], false);
    assert_eq!(info["weak_sig"], false);
    assert_eq!(info["chain_len"], 1);
    assert_eq!(info["deprecated_versions"], serde_json::json!([]));
    let san = info["san"].as_array().unwrap();
    assert!(san.iter().any(|s| s == "octus.local"));
    assert!(san.iter().any(|s| s == "127.0.0.1"));
    assert!(info["subject"].as_str().unwrap().contains("octus-test"));

    let sum = events
        .iter()
        .find(|e| e["type"] == "tls_audit_summary")
        .expect("tls_audit_summary");
    assert_eq!(sum["audited"], 1);
}

#[tokio::test]
async fn expired_certificate_is_flagged() {
    let mut params = CertificateParams::new(vec!["expired.local".to_string()]).unwrap();
    params.not_before = date_time_ymd(2020, 1, 1);
    params.not_after = date_time_ymd(2021, 1, 1);
    let acceptor = make_acceptor(params, Vec::new());
    let port = spawn_tls_server(acceptor, 1).await;

    let buf = Buf::default();
    let sink = EventSink::with_writer("tls-exp", buf.clone());
    let opts = Options {
        check_legacy: false,
        ..Options::default()
    };
    let summary = tls::audit(&[ep(port)], opts, &throttle(), &sink)
        .await
        .unwrap();
    assert_eq!(summary.audited, 1);

    let events = buf.events();
    let info = tls_infos(&events)[0];
    assert_eq!(info["expired"], true);
    assert_eq!(info["self_signed"], true);
    assert!(info["not_after"].as_i64().unwrap() < 1_700_000_000);
}

#[tokio::test]
async fn plaintext_server_is_counted_as_non_tls() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        for _ in 0..3 {
            if let Ok((mut sock, _)) = listener.accept().await {
                let _ = sock.write_all(b"SSH-2.0-OpenSSH_8.9p1\r\n").await;
                let _ = sock.shutdown().await;
            }
        }
    });

    let buf = Buf::default();
    let sink = EventSink::with_writer("tls-plain", buf.clone());
    let summary = tls::audit(&[ep(port)], Options::default(), &throttle(), &sink)
        .await
        .unwrap();
    assert_eq!(summary.non_tls, 1);
    assert_eq!(summary.audited, 0);
    assert!(tls_infos(&buf.events()).is_empty());
}

#[tokio::test]
async fn unreachable_port_is_counted_as_unreachable() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);

    let buf = Buf::default();
    let sink = EventSink::with_writer("tls-unreach", buf.clone());
    let summary = tls::audit(&[ep(port)], Options::default(), &throttle(), &sink)
        .await
        .unwrap();
    assert_eq!(summary.unreachable, 1);
    assert_eq!(summary.audited, 0);
    assert!(tls_infos(&buf.events()).is_empty());
}

fn fake_server_hello(ver: [u8; 2], cipher: u16) -> Vec<u8> {
    let mut body = vec![ver[0], ver[1]];
    body.extend([0xbb; 32]);
    body.push(0);
    body.extend_from_slice(&cipher.to_be_bytes());
    body.push(0);

    let mut hs = vec![0x02];
    hs.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
    hs.extend(body);

    let mut rec = vec![0x16, ver[0], ver[1]];
    rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    rec.extend(hs);
    rec
}

#[tokio::test]
async fn legacy_tls10_only_server_is_detected() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        // 1. rustls ClientHello -> Alert ile reddet (modern değil)
        // 2. TLS 1.0 ClientHello -> TLS 1.0 ServerHello dön
        // 3. TLS 1.1 ClientHello -> Alert ile reddet
        for _ in 0..3 {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let mut req = [0u8; 512];
            let Ok(n) = sock.read(&mut req).await else {
                continue;
            };
            if n >= 11 && req[0] == 0x16 && req[5] == 0x01 && req[9] == 0x03 && req[10] == 0x01 {
                let sh = fake_server_hello([0x03, 0x01], 0x002f);
                let _ = sock.write_all(&sh).await;
            } else {
                let alert = [0x15, 0x03, 0x01, 0x00, 0x02, 0x02, 0x46];
                let _ = sock.write_all(&alert).await;
            }
            let _ = sock.shutdown().await;
        }
    });

    let buf = Buf::default();
    let sink = EventSink::with_writer("tls-legacy", buf.clone());
    let summary = tls::audit(&[ep(port)], Options::default(), &throttle(), &sink)
        .await
        .unwrap();
    assert_eq!(summary.audited, 1);

    let events = buf.events();
    let info = tls_infos(&events)[0];
    assert_eq!(info["version"], "TLSv1.0");
    assert_eq!(info["cipher"], "TLS_RSA_WITH_AES_128_CBC_SHA");
    assert_eq!(info["weak_cipher"], true);
    assert_eq!(info["deprecated_versions"], serde_json::json!(["TLSv1.0"]));
}

#[tokio::test]
async fn endpoint_limits_are_enforced_before_probing() {
    let buf = Buf::default();
    let sink = EventSink::with_writer("tls-lim", buf.clone());
    let eps = vec![ep(443), ep(8443)];
    let err = tls::audit(
        &eps,
        Options {
            max_endpoints: 1,
            ..Options::default()
        },
        &throttle(),
        &sink,
    )
    .await
    .unwrap_err();
    assert!(matches!(err, CoreError::Tls(TlsError::TooManyEndpoints { .. })));

    let err = tls::audit(
        &[],
        Options {
            max_endpoints: tls::MAX_ENDPOINTS_CEILING + 1,
            ..Options::default()
        },
        &throttle(),
        &sink,
    )
    .await
    .unwrap_err();
    assert!(matches!(err, CoreError::Tls(TlsError::MaxEndpointsTooHigh { .. })));
}

#[tokio::test]
async fn cancellation_returns_interrupted_and_lifecycle_marks_cancelled() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let _hold = tokio::spawn(async move {
        let mut sockets = Vec::new();
        while let Ok((sock, _)) = listener.accept().await {
            sockets.push(sock);
        }
    });

    let buf = Buf::default();
    let sink = EventSink::with_writer("tls-cancel", buf.clone());
    let slow = Throttle::new(&Limits {
        max_concurrency: 4,
        packets_per_sec: 1000,
        timeout: Duration::from_secs(5),
    })
    .unwrap();
    let notify = Arc::new(tokio::sync::Notify::new());
    let trigger = Arc::clone(&notify);
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(60)).await;
        trigger.notify_one();
    });

    let res = run_with_lifecycle(&sink, Module::Tls, || async {
        tls::audit_with_cancel(
            &[ep(port)],
            Options::default(),
            &slow,
            &sink,
            notify.notified(),
        )
        .await
        .map(|_| ())
    })
    .await;

    assert!(matches!(res, Err(CoreError::Interrupted)));
    let events = buf.events();
    let t = types(&events);
    assert_eq!(t.first().map(String::as_str), Some("scan_started"));
    assert_eq!(t.last().map(String::as_str), Some("scan_finished"));
    assert_eq!(events.last().unwrap()["status"], "cancelled");
}
