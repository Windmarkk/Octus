#![allow(clippy::unwrap_used, clippy::expect_used)]
//! M2 port taraması: loopback üzerinde deterministik testler (yetki gerektirmez).

mod common;

use std::net::TcpListener;
use std::time::Duration;

use common::{types, Buf};
use octus_core::events::run_with_lifecycle;
use octus_core::portscan::{self, Options, PortScanError};
use octus_core::{CoreError, EventSink, Limits, Module, ScopedTarget, Throttle};

fn throttle() -> Throttle {
    Throttle::new(&Limits {
        max_concurrency: 64,
        packets_per_sec: 50_000,
        timeout: Duration::from_millis(500),
    })
    .unwrap()
}

fn loopback() -> Vec<ScopedTarget> {
    vec!["127.0.0.1".parse().unwrap()]
}

fn open_listener() -> (TcpListener, u16) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let p = l.local_addr().unwrap().port();
    (l, p)
}

fn closed_port() -> u16 {
    open_listener().1 // listener hemen düşer; port kapalı kalır
}

fn results(events: &[serde_json::Value]) -> Vec<&serde_json::Value> {
    events.iter().filter(|e| e["type"] == "port_result").collect()
}

#[tokio::test]
async fn open_port_is_reported_with_null_service_and_banner() {
    let (_l, port) = open_listener();
    let buf = Buf::default();
    let sink = EventSink::with_writer("p-open-1", buf.clone());
    let s = portscan::scan(&loopback(), &[port], Options::default(), &throttle(), &sink)
        .await
        .unwrap();
    assert_eq!((s.probes, s.open, s.closed, s.filtered), (1, 1, 0, 0));

    let events = buf.events();
    let r = results(&events);
    assert_eq!(r.len(), 1);
    assert_eq!(r[0]["ip"], "127.0.0.1");
    assert_eq!(r[0]["port"], port);
    assert_eq!(r[0]["proto"], "tcp");
    assert_eq!(r[0]["state"], "open");
    assert!(r[0]["service"].is_null() && r[0]["banner"].is_null());
    assert_eq!(r[0]["scan_id"], "p-open-1");
}

#[tokio::test]
async fn closed_port_is_counted_but_not_emitted_by_default() {
    let port = closed_port();
    let buf = Buf::default();
    let sink = EventSink::with_writer("p-closed-1", buf.clone());
    let s = portscan::scan(&loopback(), &[port], Options::default(), &throttle(), &sink)
        .await
        .unwrap();
    assert_eq!((s.open, s.closed), (0, 1));
    assert!(results(&buf.events()).is_empty());
}

#[tokio::test]
async fn include_closed_emits_closed_results() {
    let port = closed_port();
    let buf = Buf::default();
    let sink = EventSink::with_writer("p-closed-2", buf.clone());
    let opts = Options {
        include_closed: true,
        ..Options::default()
    };
    portscan::scan(&loopback(), &[port], opts, &throttle(), &sink)
        .await
        .unwrap();
    let events = buf.events();
    let r = results(&events);
    assert_eq!(r.len(), 1);
    assert_eq!(r[0]["state"], "closed");
}

#[tokio::test]
async fn summary_and_progress_are_emitted() {
    let (_a, pa) = open_listener();
    let (_b, pb) = open_listener();
    let pc = closed_port();
    let buf = Buf::default();
    let sink = EventSink::with_writer("p-sum-1", buf.clone());
    portscan::scan(&loopback(), &[pa, pb, pc], Options::default(), &throttle(), &sink)
        .await
        .unwrap();
    let events = buf.events();
    assert_eq!(results(&events).len(), 2);

    let last = events.last().unwrap();
    assert_eq!(last["type"], "port_scan_summary");
    assert_eq!(last["probes"], 3);
    assert_eq!(last["open"], 2);
    assert_eq!(last["closed"], 1);
    assert_eq!(last["filtered"], 0);

    let progress: Vec<_> = events.iter().filter(|e| e["type"] == "progress").collect();
    let p = progress.last().expect("progress yok");
    assert_eq!((p["done"].as_u64(), p["total"].as_u64()), (Some(3), Some(3)));
    assert_eq!(p["module"], "port_scan");
}

#[tokio::test]
async fn too_many_probes_rejected_before_any_connection() {
    let buf = Buf::default();
    let sink = EventSink::with_writer("p-big-1", buf.clone());
    let targets: Vec<ScopedTarget> = vec!["10.0.0.0/24".parse().unwrap()];
    let ports: Vec<u16> = (1..=100).collect();
    let opts = Options {
        include_closed: false,
        max_probes: 1000,
    };
    let err = portscan::scan(&targets, &ports, opts, &throttle(), &sink)
        .await
        .expect_err("sınır aşımı reddedilmeli");
    assert!(matches!(err, CoreError::PortScan(PortScanError::TooManyProbes { total: 25_400, max: 1000 })));
    assert_eq!(err.code(), "portscan_error");
    assert!(buf.events().is_empty());
}

#[tokio::test]
async fn max_probes_above_ceiling_is_rejected() {
    let buf = Buf::default();
    let sink = EventSink::with_writer("p-ceil-1", buf.clone());
    let opts = Options {
        include_closed: false,
        max_probes: portscan::MAX_PROBES_CEILING + 1,
    };
    let err = portscan::scan(&loopback(), &[80], opts, &throttle(), &sink)
        .await
        .unwrap_err();
    assert!(matches!(err, CoreError::PortScan(PortScanError::MaxProbesTooHigh { .. })));
}

#[tokio::test]
async fn cancellation_stops_scan_and_reports_interrupted() {
    let (_l, port) = open_listener();
    let buf = Buf::default();
    let sink = EventSink::with_writer("p-cancel-1", buf.clone());
    let err = portscan::scan_with_cancel(
        &loopback(),
        &[port],
        Options::default(),
        &throttle(),
        &sink,
        std::future::ready(()),
    )
    .await
    .unwrap_err();
    assert!(matches!(err, CoreError::Interrupted));
    assert_eq!(err.code(), "interrupted");
    assert_eq!(err.exit_code(), 5);
    assert!(results(&buf.events()).is_empty());
}

#[tokio::test]
async fn lifecycle_marks_interrupted_scan_as_cancelled() {
    let buf = Buf::default();
    let sink = EventSink::with_writer("p-life-1", buf.clone());
    let res = run_with_lifecycle(&sink, Module::PortScan, || async {
        Err(CoreError::Interrupted)
    })
    .await;
    assert!(res.is_err());
    let events = buf.events();
    assert_eq!(types(&events), ["scan_started", "error", "scan_finished"]);
    assert_eq!(events[1]["code"], "interrupted");
    assert_eq!(events[2]["status"], "cancelled");
    assert_eq!(events[2]["module"], "port_scan");
}

#[tokio::test]
async fn many_ports_over_range_are_all_classified() {
    // Birkaç açık port + yüzlerce kapalı port: sayaçlar toplamı tutmalı.
    let listeners: Vec<_> = (0..5).map(|_| open_listener()).collect();
    let mut ports: Vec<u16> = listeners.iter().map(|(_, p)| *p).collect();
    ports.extend(2..300u16);
    ports.sort_unstable();
    ports.dedup();
    let buf = Buf::default();
    let sink = EventSink::with_writer("p-many-1", buf.clone());
    let s = portscan::scan(&loopback(), &ports, Options::default(), &throttle(), &sink)
        .await
        .unwrap();
    assert_eq!(s.probes, ports.len() as u64);
    assert_eq!(s.open + s.closed + s.filtered, s.probes);
    assert!(s.open >= 5);
    assert_eq!(results(&buf.events()).len() as u64, s.open + s.filtered);
}
