//! M5: Pasif ARP ve DHCP izleme. Ağa tek bir paket bile göndermez.
//!
//! Canlı yakalama `CAP_NET_RAW` (veya root) gerektirir; yetki yoksa çıkış kodu `4`
//! (`CoreError::PermissionDenied`) döner. Ayrıştırıcı ve anomali motoru (`parse`, `detector`)
//! yetkisiz ortamda sentetik çerçevelerle doğrudan test edilebilir.

pub mod capture;
pub mod detector;
pub mod parse;

use std::collections::HashSet;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use thiserror::Error;

use crate::error::CoreError;
use crate::events::{Event, EventSink};
use crate::scope::ScopedIp;
use detector::{DetectorConfig, DEFAULT_DEDUP_WINDOW};

pub const DEFAULT_DURATION_SECS: u64 = 30;

#[derive(Debug, Error)]
pub enum PassiveError {
    #[error("ağ arayüzü bulunamadı: '{name}' (mevcut: {available})")]
    InterfaceNotFound { name: String, available: String },
    #[error("pasif dinleme için uygun (UP, IPv4, loopback olmayan) arayüz bulunamadı")]
    NoSuitableInterface,
    #[error("bu arayüzde Ethernet veri bağı kanalı desteklenmiyor")]
    UnsupportedChannel,
    #[error("geçersiz yapılandırma: {0}")]
    InvalidConfig(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Options {
    pub interface: Option<String>,
    /// `None` ise `Ctrl+C` gelene kadar kesintisiz dinler.
    pub duration: Option<Duration>,
    /// İzlenecek ağ geçidi (verilmezse yetkili DHCP Option 3'ten otomatik öğrenilir).
    pub gateway: Option<ScopedIp>,
    /// Yetkili DHCP sunucuları (boşsa birden fazla farklı DHCP sunucusu uyarı üretir).
    pub allowed_dhcp: Vec<ScopedIp>,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            interface: None,
            duration: Some(Duration::from_secs(DEFAULT_DURATION_SECS)),
            gateway: None,
            allowed_dhcp: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Summary {
    pub interface: String,
    pub frames_processed: u64,
    pub arp_packets: u64,
    pub dhcp_packets: u64,
    pub alerts: u64,
}

fn to_ipv4(ip: ScopedIp, label: &str) -> Result<Ipv4Addr, PassiveError> {
    match ip.addr() {
        IpAddr::V4(v4) => Ok(v4),
        IpAddr::V6(_) => Err(PassiveError::InvalidConfig(format!(
            "{label} IPv4 olmalıdır (verilen: {ip})"
        ))),
    }
}

impl Options {
    pub fn to_detector_config(&self) -> Result<DetectorConfig, PassiveError> {
        let gateway = match self.gateway {
            Some(gw) => Some(to_ipv4(gw, "--gateway")?),
            None => None,
        };
        let mut allowed_dhcp = HashSet::new();
        for ip in &self.allowed_dhcp {
            allowed_dhcp.insert(to_ipv4(*ip, "--allowed-dhcp")?);
        }
        Ok(DetectorConfig {
            gateway,
            allowed_dhcp,
            dedup_window: DEFAULT_DEDUP_WINDOW,
        })
    }
}

/// Ctrl+C ile iptal edilebilir pasif ARP/DHCP izleme.
pub async fn monitor(opts: Options, sink: &EventSink) -> Result<Summary, CoreError> {
    let cancel = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    monitor_with_cancel(opts, sink, cancel).await
}

pub async fn monitor_with_cancel<C: Future<Output = ()>>(
    opts: Options,
    sink: &EventSink,
    cancel: C,
) -> Result<Summary, CoreError> {
    let config = opts.to_detector_config()?;
    let iface = capture::select_interface(opts.interface.as_deref())?;
    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop);
    let sink_bg = sink.clone();
    let duration = opts.duration;

    let mut handle = tokio::task::spawn_blocking(move || {
        capture::run_capture(&iface, config, duration, &stop_bg, &sink_bg)
    });

    tokio::pin!(cancel);
    let summary = tokio::select! {
        biased;
        () = &mut cancel => {
            stop.store(true, Ordering::Relaxed);
            // Okuma dilimi (50ms) içinde döngünün temiz kapanmasını bekle.
            let _ = handle.await;
            return Err(CoreError::Interrupted);
        }
        res = &mut handle => {
            res.map_err(|e| CoreError::Task(e.to_string()))??
        }
    };

    sink.emit(Event::PassiveSummary {
        interface: summary.interface.clone(),
        frames_processed: summary.frames_processed,
        arp_packets: summary.arp_packets,
        dhcp_packets: summary.dhcp_packets,
        alerts: summary.alerts,
    })?;
    Ok(summary)
}
