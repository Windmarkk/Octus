//! M4: TLS el sıkışması, sertifika ve eski protokol (TLS 1.0/1.1) denetimi. Yetkisiz çalışır.
//!
//! Akış: `tokio-rustls` ile TLS 1.2/1.3 el sıkışması ve ham DER sertifika yakalama ➜
//! `x509-parser` ile sertifika denetimi ➜ (opsiyonel) ham ClientHello ile TLS 1.0/1.1 kontrolü ➜
//! anlık `tls_info` olayı ve bitişte `tls_audit_summary`.

pub mod cert;
pub mod handshake;
pub mod input;
pub mod legacy;

use std::future::Future;

use thiserror::Error;
use tokio::task::JoinSet;

use crate::error::CoreError;
use crate::events::{Event, EventError, EventSink, Module};
use crate::ratelimit::Throttle;
use crate::scope::ScopedIp;
use handshake::HandshakeOutcome;

pub const MAX_ENDPOINTS: u64 = 10_000;
pub const MAX_ENDPOINTS_CEILING: u64 = 100_000;

#[derive(Debug, Error)]
pub enum TlsError {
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
    #[error("TLS yapılandırma hatası: {0}")]
    Config(String),
    #[error("sertifika ayrıştırma hatası: {0}")]
    CertParse(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Endpoint {
    pub ip: ScopedIp,
    pub port: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Options {
    pub max_endpoints: u64,
    /// TLS 1.0 ve TLS 1.1 için ek ham ClientHello probu gönderilsin mi?
    pub check_legacy: bool,
    /// İsteğe bağlı SNI alan adı (iç ağ sanal sunucuları için).
    pub sni: Option<String>,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            max_endpoints: MAX_ENDPOINTS,
            check_legacy: true,
            sni: None,
        }
    }
}

impl Options {
    pub fn validate(&self) -> Result<(), TlsError> {
        if self.max_endpoints > MAX_ENDPOINTS_CEILING {
            return Err(TlsError::MaxEndpointsTooHigh {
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
    pub audited: u64,
    pub non_tls: u64,
    pub unreachable: u64,
}

#[derive(Debug, Clone, Copy)]
enum Outcome {
    Audited,
    NonTls,
    Unreachable,
}

fn progress(sink: &EventSink, done: u64, total: u64) -> Result<(), EventError> {
    sink.emit(Event::Progress {
        module: Module::Tls,
        done,
        total,
    })
}

async fn audit_one(
    ep: Endpoint,
    opts: Options,
    throttle: Throttle,
    sink: EventSink,
) -> Result<Outcome, CoreError> {
    let addr = ep.ip.socket_addr(ep.port);
    let hs = handshake::connect(addr, opts.sni.as_deref(), &throttle).await?;

    if matches!(hs, HandshakeOutcome::Unreachable) {
        return Ok(Outcome::Unreachable);
    }

    let legacy_hits = if opts.check_legacy {
        legacy::probe_deprecated(addr, &throttle).await?
    } else {
        Vec::new()
    };
    let deprecated_versions: Vec<String> = legacy_hits
        .iter()
        .map(|h| h.version.as_str().to_string())
        .collect();

    match hs {
        HandshakeOutcome::Audited(data) => {
            let chain_len = u32::try_from(data.certs.len()).unwrap_or(u32::MAX);
            let cert_info = data.certs.first().and_then(|c| cert::parse_leaf(c).ok());
            let (
                subject,
                issuer,
                san,
                not_before,
                not_after,
                expired,
                self_signed,
                sig_alg,
                weak_sig,
                key_type,
                key_bits,
            ) = match cert_info {
                Some(c) => (
                    c.subject,
                    c.issuer,
                    c.san,
                    c.not_before,
                    c.not_after,
                    c.expired,
                    c.self_signed,
                    c.sig_alg,
                    c.weak_sig,
                    c.key_type,
                    c.key_bits,
                ),
                None => (
                    None,
                    None,
                    Vec::new(),
                    0,
                    0,
                    false,
                    false,
                    "unknown".into(),
                    false,
                    None,
                    None,
                ),
            };

            sink.emit(Event::TlsInfo {
                ip: ep.ip,
                port: ep.port,
                version: data.version,
                cipher: data.cipher,
                weak_cipher: data.weak_cipher,
                alpn: data.alpn,
                subject,
                issuer,
                san,
                not_before,
                not_after,
                expired,
                self_signed,
                sig_alg,
                weak_sig,
                key_type,
                key_bits,
                deprecated_versions,
                chain_len,
            })?;
            Ok(Outcome::Audited)
        }
        HandshakeOutcome::NonTls => {
            // Sunucu yalnızca TLS 1.0 veya 1.1 destekliyorsa yine de raporla.
            if let Some(best) = legacy_hits.last() {
                sink.emit(Event::TlsInfo {
                    ip: ep.ip,
                    port: ep.port,
                    version: best.version.as_str().to_string(),
                    cipher: best.cipher.clone(),
                    weak_cipher: handshake::is_weak_cipher(&best.cipher),
                    alpn: None,
                    subject: None,
                    issuer: None,
                    san: Vec::new(),
                    not_before: 0,
                    not_after: 0,
                    expired: false,
                    self_signed: false,
                    sig_alg: "unknown".into(),
                    weak_sig: false,
                    key_type: None,
                    key_bits: None,
                    deprecated_versions,
                    chain_len: 0,
                })?;
                Ok(Outcome::Audited)
            } else {
                Ok(Outcome::NonTls)
            }
        }
        HandshakeOutcome::Unreachable => Ok(Outcome::Unreachable),
    }
}

/// Ctrl+C ile iptal edilebilir TLS denetimi.
pub async fn audit(
    endpoints: &[Endpoint],
    opts: Options,
    throttle: &Throttle,
    sink: &EventSink,
) -> Result<Summary, CoreError> {
    let cancel = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    audit_with_cancel(endpoints, opts, throttle, sink, cancel).await
}

pub async fn audit_with_cancel<C: Future<Output = ()>>(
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
        return Err(TlsError::TooManyEndpoints {
            total,
            max: opts.max_endpoints,
        }
        .into());
    }

    tokio::pin!(cancel);
    let mut set: JoinSet<Result<Outcome, CoreError>> = JoinSet::new();
    for ep in uniq {
        set.spawn(audit_one(
            ep,
            opts.clone(),
            throttle.clone(),
            sink.clone(),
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
            Outcome::Audited => summary.audited += 1,
            Outcome::NonTls => summary.non_tls += 1,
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
    sink.emit(Event::TlsAuditSummary {
        endpoints: summary.endpoints,
        audited: summary.audited,
        non_tls: summary.non_tls,
        unreachable: summary.unreachable,
    })?;
    Ok(summary)
}
