//! M2: TCP-connect port taraması. Yetkisiz çalışır.
//!
//! Durum sınıflandırması:
//! - bağlantı kabul edildi        -> `open`
//! - `ConnectionRefused` (RST)    -> `closed`
//! - zaman aşımı / ulaşılamaz     -> `filtered`
//!
//! Olaylar anlık yayınlanır (her görev kendi sonucunu yazar). Kapalı portlar yalnızca
//! `include_closed` ile olay olur; her durumda özet sayaçlara dahildir.

pub mod ports;

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::time::Duration;

use thiserror::Error;
use tokio::net::TcpStream;
use tokio::task::JoinSet;

use crate::error::CoreError;
use crate::events::{Event, EventError, EventSink, Module, PortState, Proto};
use crate::ratelimit::Throttle;
use crate::scope::ScopedTarget;

/// Varsayılan `host × port` üst sınırı.
pub const MAX_PROBES: u64 = 1_000_000;
/// `--max-probes` ile çıkılabilecek mutlak tavan.
pub const MAX_PROBES_CEILING: u64 = 10_000_000;

#[derive(Debug, Error)]
pub enum PortScanError {
    #[error("geçersiz port ifadesi {0}")]
    InvalidPorts(String),
    #[error("deneme sayısı çok büyük: {total} (en fazla {max}); hedef veya port listesini daraltın")]
    TooManyProbes { total: u64, max: u64 },
    #[error("--max-probes en fazla {ceiling} olabilir (verilen {given})")]
    MaxProbesTooHigh { given: u64, ceiling: u64 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Options {
    /// Kapalı portlar için de `port_result` yayınla.
    pub include_closed: bool,
    pub max_probes: u64,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            include_closed: false,
            max_probes: MAX_PROBES,
        }
    }
}

impl Options {
    pub fn validate(&self) -> Result<(), PortScanError> {
        if self.max_probes > MAX_PROBES_CEILING {
            return Err(PortScanError::MaxProbesTooHigh {
                given: self.max_probes,
                ceiling: MAX_PROBES_CEILING,
            });
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Summary {
    pub probes: u64,
    pub open: u64,
    pub closed: u64,
    pub filtered: u64,
}

async fn probe(addr: SocketAddr, timeout: Duration) -> PortState {
    match tokio::time::timeout(timeout, TcpStream::connect(addr)).await {
        Ok(Ok(_stream)) => PortState::Open,
        Ok(Err(e)) if e.kind() == io::ErrorKind::ConnectionRefused => PortState::Closed,
        Ok(Err(_)) | Err(_) => PortState::Filtered,
    }
}

fn progress(sink: &EventSink, done: u64, total: u64) -> Result<(), EventError> {
    sink.emit(Event::Progress {
        module: Module::PortScan,
        done,
        total,
    })
}

/// Ctrl+C ile iptal edilebilen tarama.
pub async fn scan(
    targets: &[ScopedTarget],
    ports: &[u16],
    opts: Options,
    throttle: &Throttle,
    sink: &EventSink,
) -> Result<Summary, CoreError> {
    let cancel = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    scan_with_cancel(targets, ports, opts, throttle, sink, cancel).await
}

/// `cancel` tamamlanırsa kalan işler iptal edilir ve `CoreError::Interrupted` döner.
pub async fn scan_with_cancel<C: Future<Output = ()>>(
    targets: &[ScopedTarget],
    ports: &[u16],
    opts: Options,
    throttle: &Throttle,
    sink: &EventSink,
    cancel: C,
) -> Result<Summary, CoreError> {
    opts.validate()?;
    let total: u64 = targets
        .iter()
        .map(ScopedTarget::host_count)
        .sum::<u64>()
        .saturating_mul(ports.len() as u64);
    if total > opts.max_probes {
        return Err(PortScanError::TooManyProbes {
            total,
            max: opts.max_probes,
        }
        .into());
    }

    tokio::pin!(cancel);
    let timeout = throttle.timeout();
    let step = (total / 100).max(1);
    let mut set: JoinSet<Result<PortState, EventError>> = JoinSet::new();
    let mut summary = Summary::default();
    let mut done = 0u64;

    // Bir görevin sonucunu sayaçlara işler; olay hatasında taramayı durdurur.
    let absorb = |joined: Result<Result<PortState, EventError>, tokio::task::JoinError>,
                      summary: &mut Summary,
                      done: &mut u64|
     -> Result<bool, CoreError> {
        let state = joined.map_err(|e| CoreError::Task(e.to_string()))??;
        summary.probes += 1;
        match state {
            PortState::Open => summary.open += 1,
            PortState::Closed => summary.closed += 1,
            PortState::Filtered => summary.filtered += 1,
        }
        *done += 1;
        Ok(*done % step == 0)
    };

    let pairs = targets
        .iter()
        .flat_map(|t| t.hosts())
        .flat_map(|ip| ports.iter().map(move |&p| (ip, p)));

    for (ip, port) in pairs {
        let permit = tokio::select! {
            biased;
            () = &mut cancel => {
                set.abort_all();
                return Err(CoreError::Interrupted);
            }
            permit = throttle.acquire() => permit?,
        };
        let task_sink = sink.clone();
        let include_closed = opts.include_closed;
        set.spawn(async move {
            let _permit = permit;
            let state = probe(ip.socket_addr(port), timeout).await;
            if state != PortState::Closed || include_closed {
                task_sink.emit(Event::PortResult {
                    ip,
                    port,
                    proto: Proto::Tcp,
                    state,
                    service: None,
                    banner: None,
                })?;
            }
            Ok(state)
        });
        while let Some(joined) = set.try_join_next() {
            if absorb(joined, &mut summary, &mut done)? {
                progress(sink, done, total)?;
            }
        }
    }

    loop {
        let joined = tokio::select! {
            biased;
            () = &mut cancel => {
                set.abort_all();
                return Err(CoreError::Interrupted);
            }
            joined = set.join_next() => joined,
        };
        let Some(joined) = joined else { break };
        if absorb(joined, &mut summary, &mut done)? {
            progress(sink, done, total)?;
        }
    }

    if done % step != 0 || total == 0 {
        progress(sink, done, total)?;
    }
    sink.emit(Event::PortScanSummary {
        probes: summary.probes,
        open: summary.open,
        closed: summary.closed,
        filtered: summary.filtered,
    })?;
    Ok(summary)
}
