#![allow(clippy::unwrap_used, clippy::expect_used)]
//! `discovery::discover` birleştirme mantığı. Yetki gerektirmeyen yollar (TCP-connect,
//! loopback) üzerinden çalışır; ARP/ICMP yetkisiz ortamda `warning` ile düşer.

mod common;

use std::time::Duration;

use common::{types, Buf};
use octus_core::discovery::{self, Options};
use octus_core::{EventSink, Limits, ScopedTarget, Throttle};

fn throttle() -> Throttle {
    Throttle::new(&Limits {
        max_concurrency: 16,
        packets_per_sec: 10_000,
        timeout: Duration::from_millis(500),
    })
    .expect("limitler")
}

fn target(s: &str) -> Vec<ScopedTarget> {
    vec![s.parse().expect("hedef")]
}

const TCP_ONLY: Options = Options {
    arp: false,
    icmp: false,
    tcp: true,
};

#[tokio::test]
async fn tcp_only_finds_loopback_and_emits_host_found() {
    let buf = Buf::default();
    let sink = EventSink::with_writer("t-tcp-1", buf.clone());
    let n = discovery::discover(&target("127.0.0.1"), TCP_ONLY, &throttle(), &sink)
        .await
        .expect("discover");
    assert_eq!(n, 1);

    let events = buf.events();
    let hosts: Vec<_> = events.iter().filter(|e| e["type"] == "host_found").collect();
    assert_eq!(hosts.len(), 1);
    assert_eq!(hosts[0]["ip"], "127.0.0.1");
    assert_eq!(hosts[0]["methods"], serde_json::json!(["tcp_connect"]));
    assert!(hosts[0]["mac"].is_null());
    assert!(hosts[0]["vendor"].is_null());
}

#[tokio::test]
async fn every_event_carries_envelope_fields() {
    let buf = Buf::default();
    let sink = EventSink::with_writer("t-env-1", buf.clone());
    discovery::discover(&target("127.0.0.1"), TCP_ONLY, &throttle(), &sink)
        .await
        .expect("discover");
    for e in buf.events() {
        assert_eq!(e["schema_version"], 1);
        assert_eq!(e["scan_id"], "t-env-1");
        assert!(e["ts_ms"].as_u64().is_some_and(|t| t > 0));
    }
}

#[tokio::test]
async fn progress_reaches_total_and_host_found_comes_last() {
    let buf = Buf::default();
    let sink = EventSink::with_writer("t-prog-1", buf.clone());
    discovery::discover(&target("127.0.0.1"), TCP_ONLY, &throttle(), &sink)
        .await
        .expect("discover");
    let events = buf.events();
    let progress: Vec<_> = events.iter().filter(|e| e["type"] == "progress").collect();
    let last = progress.last().expect("progress olayı yok");
    assert_eq!(last["done"], last["total"]);
    assert_eq!(last["module"], "discovery");
    assert_eq!(types(&events).last().map(String::as_str), Some("host_found"));
}

#[tokio::test]
async fn all_methods_disabled_finds_nothing() {
    let buf = Buf::default();
    let sink = EventSink::with_writer("t-none-1", buf.clone());
    let opts = Options {
        arp: false,
        icmp: false,
        tcp: false,
    };
    let n = discovery::discover(&target("127.0.0.1"), opts, &throttle(), &sink)
        .await
        .expect("discover");
    assert_eq!(n, 0);
    assert!(types(&buf.events()).iter().all(|t| t != "host_found"));
}

#[tokio::test]
async fn oversized_target_is_rejected_before_any_probe() {
    let buf = Buf::default();
    let sink = EventSink::with_writer("t-big-1", buf.clone());
    // /15 = 131072 adres > MAX_HOSTS (65536)
    let err = discovery::discover(&target("10.0.0.0/15"), TCP_ONLY, &throttle(), &sink)
        .await
        .expect_err("çok büyük hedef reddedilmeli");
    assert_eq!(err.code(), "discovery_error");
    assert!(buf.events().is_empty(), "hata öncesi olay yayılmamalı");
}

#[tokio::test]
async fn unprivileged_arp_and_icmp_never_abort_the_scan() {
    let buf = Buf::default();
    let sink = EventSink::with_writer("t-all-1", buf.clone());
    let opts = Options {
        arp: true,
        icmp: true,
        tcp: true,
    };
    // Yetki olsun olmasın tarama Ok dönmeli; TCP yolu loopback'i bulur.
    let n = discovery::discover(&target("127.0.0.1"), opts, &throttle(), &sink)
        .await
        .expect("yöntem hataları taramayı durdurmamalı");
    assert_eq!(n, 1);
    let events = buf.events();
    let host = events.iter().find(|e| e["type"] == "host_found").expect("host");
    let methods = host["methods"].as_array().expect("methods");
    assert!(methods.iter().any(|m| m == "tcp_connect"));
    // ARP loopback için L2'de olmadığından atlanır: asla "arp" yöntemi görünmez.
    assert!(methods.iter().all(|m| m != "arp"));
}

#[test]
fn out_of_scope_target_cannot_even_be_constructed() {
    assert!("8.8.8.8".parse::<ScopedTarget>().is_err());
    assert!("192.168.1.0/8".parse::<ScopedTarget>().is_err());
    assert!("example.com".parse::<ScopedTarget>().is_err());
}
