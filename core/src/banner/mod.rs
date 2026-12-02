//! M3: banner toplama ve servis tespiti. Yetkisiz çalışır.
//!
//! Akış (uç nokta başına en fazla iki prob): pasif okuma / porta uygun aktif prob / TLS
//! tespiti ➜ imza eşleme ➜ `service_detected`. Yanıt yoksa port numarasından tahmin
//! (`confidence: low`). Olaylar anlık yayınlanır.

pub mod input;
pub mod probe;
pub mod sanitize;
pub mod signature;

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use thiserror::Error;
use tokio::task::JoinSet;

use crate::error::CoreError;
use crate::events::{Confidence, Event, EventError, EventSink, Module, ProbeKind, Proto};
use crate::ratelimit::Throttle;
use crate::scope::ScopedIp;
use probe::Reply;
use signature::{Identified, Signatures};

pub const MAX_ENDPOINTS: u64 = 10_000;
pub const MAX_ENDPOINTS_CEILING: u64 = 100_000;

#[derive(Debug, Error)]
pub enum BannerError {
    #[error("geçersiz uç nokta '{0}' (biçim: ip:port)")]
    InvalidEndpoint(String),
    #[error("geçersiz girdi: {0}")]
    InvalidInput(String),
    #[error("uç nokta verilmedi: --endpoints veya --from-stdin kullanın")]
    NoEndpoints,
    #[error("uç nokta sayısı çok büyük: {total} (en fazla {max})")]
    TooManyEndpoints { total: u64, max: u64 },
    #[error("--max-endpoints en fazla {ceiling} olabilir (verilen {given})")]
    MaxEndpointsTooHigh { given: u64, ceiling: u64 },
    #[error("imza tablosu geçersiz: {0}")]
    Signature(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Endpoint {
    pub ip: ScopedIp,
    pub port: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Options {
    pub max_endpoints: u64,
    /// Sunucunun ilk mesajını bekleme süresi (timeout ile sınırlanır).
    pub passive_wait: Duration,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            max_endpoints: MAX_ENDPOINTS,
            passive_wait: Duration::from_millis(1000),
        }
    }
}

impl Options {
    pub fn validate(&self) -> Result<(), BannerError> {
        if self.max_endpoints > MAX_ENDPOINTS_CEILING {
            return Err(BannerError::MaxEndpointsTooHigh {
                given: self.max_endpoints,
                ceiling: MAX_ENDPOINTS_CEILING,
            });
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Summary {
    pub endpoints: u64,
    /// Ürün veya protokol tanındı (high/medium).
    pub identified: u64,
    /// Veri/yanıt vardı ama tanınmadı ya da yalnızca port tahmini yapıldı.
    pub unidentified: u64,
    /// Hiçbir probda bağlanılamadı; olay yayınlanmadı.
    pub unreachable: u64,
}

#[derive(Debug, Clone, Copy)]
enum Outcome {
    Identified,
    Unidentified,
    Unreachable,
}

fn progress(sink: &EventSink, done: u64, total: u64) -> Result<(), EventError> {
    sink.emit(Event::Progress {
        module: Module::Banner,
        done,
        total,
    })
}

#[allow(clippy::too_many_arguments)]
fn emit_service(
    sink: &EventSink,
    ep: Endpoint,
    id: Option<Identified>,
    fallback_service: Option<String>,
    banner: Option<String>,
    probe: ProbeKind,
    confidence: Confidence,
) -> Result<(), EventError> {
    let (service, product, version) = match id {
        Some(i) => (Some(i.service), i.product, i.version),
        None => (fallback_service, None, None),
    };
    sink.emit(Event::ServiceDetected {
        ip: ep.ip,
        port: ep.port,
        proto: Proto::Tcp,
        service,
        product,
        version,
        banner,
        probe,
        confidence,
    })
}

async fn detect_one(
    ep: Endpoint,
    sigs: Arc<Signatures>,
    throttle: Throttle,
    sink: EventSink,
    opts: Options,
) -> Result<Outcome, CoreError> {
    let addr = ep.ip.socket_addr(ep.port);
    let mut connected = false;
    let mut last: Option<(ProbeKind, Vec<u8>)> = None;

    for kind in probe::plan(ep.port) {
        match probe::run(kind, addr, &throttle, opts.passive_wait).await? {
            Reply::Unreachable => {
                if !connected {
                    break; // ilk bağlantı kurulamadıysa host/port yok
                }
            }
            Reply::Silent => connected = true,
            Reply::Data(data) => {
                connected = true;
                let text = sanitize::sanitize(&data);
                let banner = sanitize::banner_text(&text);
                if probe::looks_like_tls(&data) {
                    let id = Identified {
                        service: "tls".into(),
                        product: None,
                        version: None,
                        confidence: Confidence::High,
                    };
                    emit_service(&sink, ep, Some(id), None, None, kind, Confidence::High)?;
                    return Ok(Outcome::Identified);
                }
                if let Some(id) = sigs.identify(&data, &text) {
                    let conf = id.confidence;
                    emit_service(&sink, ep, Some(id), None, banner, kind, conf)?;
                    return Ok(Outcome::Identified);
                }
                last = Some((kind, data));
            }
        }
    }

    if !connected {
        return Ok(Outcome::Unreachable);
    }
    let hint = sigs.port_hint(ep.port).map(str::to_string);
    let (kind, banner) = match last {
        Some((kind, data)) => (kind, sanitize::banner_text(&sanitize::sanitize(&data))),
        None => (ProbeKind::PortHint, None),
    };
    emit_service(&sink, ep, None, hint, banner, kind, Confidence::Low)?;
    Ok(Outcome::Unidentified)
}

/// Ctrl+C ile iptal edilebilir.
pub async fn detect(
    endpoints: &[Endpoint],
    opts: Options,
    throttle: &Throttle,
    sink: &EventSink,
) -> Result<Summary, CoreError> {
    let cancel = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    detect_with_cancel(endpoints, opts, throttle, sink, cancel).await
}

pub async fn detect_with_cancel<C: Future<Output = ()>>(
    endpoints: &[Endpoint],
    opts: Options,
    throttle: &Throttle,
    sink: &EventSink,
    cancel: C,
) -> Result<Summary, CoreError> {
    opts.validate()?;
    let mut uniq = endpoints.to_vec();
    uniq.sort_unstable();
    uniq.dedup();
    let total = uniq.len() as u64;
    if total > opts.max_endpoints {
        return Err(BannerError::TooManyEndpoints {
            total,
            max: opts.max_endpoints,
        }
        .into());
    }
    let sigs = Arc::new(Signatures::builtin()?);

    tokio::pin!(cancel);
    let mut set: JoinSet<Result<Outcome, CoreError>> = JoinSet::new();
    for ep in uniq {
        set.spawn(detect_one(
            ep,
            Arc::clone(&sigs),
            throttle.clone(),
            sink.clone(),
            opts,
        ));
    }

    let step = (total / 100).max(1);
    let mut summary = Summary::default();
    let mut done = 0u64;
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
        let outcome = joined.map_err(|e| CoreError::Task(e.to_string()))??;
        summary.endpoints += 1;
        match outcome {
            Outcome::Identified => summary.identified += 1,
            Outcome::Unidentified => summary.unidentified += 1,
            Outcome::Unreachable => summary.unreachable += 1,
        }
        done += 1;
        if done % step == 0 {
            progress(sink, done, total)?;
        }
    }
    if done % step != 0 || total == 0 {
        progress(sink, done, total)?;
    }
    Ok(summary)
}
