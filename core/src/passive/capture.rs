//! `pnet::datalink` üzerinden pasif L2 dinleme (yalnızca `rx`, ağa tek paket gitmez).

use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use pnet::datalink::{self, Channel, NetworkInterface};

use super::detector::{Detector, DetectorConfig};
use super::parse::parse_frame;
use super::{PassiveError, Summary};
use crate::error::CoreError;
use crate::events::{Event, EventSink};

/// İptal ve süre denetimi için okuma dilimi.
const READ_SLICE: Duration = Duration::from_millis(50);

/// İstenen arayüzü bulur; isim verilmezse UP + non-loopback + IPv4 olan ilk arayüzü seçer.
pub fn select_interface(name: Option<&str>) -> Result<NetworkInterface, PassiveError> {
    let ifaces = datalink::interfaces();
    match name {
        Some(wanted) => ifaces
            .into_iter()
            .find(|i| i.name == wanted)
            .ok_or_else(|| {
                let avail: Vec<String> = datalink::interfaces()
                    .into_iter()
                    .map(|i| i.name)
                    .collect();
                PassiveError::InterfaceNotFound {
                    name: wanted.to_string(),
                    available: avail.join(", "),
                }
            }),
        None => ifaces
            .into_iter()
            .find(|i| {
                !i.is_loopback()
                    && i.is_up()
                    && i.ips.iter().any(|ip| ip.is_ipv4())
            })
            .ok_or(PassiveError::NoSuitableInterface),
    }
}

/// Bloklayan pasif dinleme döngüsü (`spawn_blocking` içinden çağrılır).
pub fn run_capture(
    iface: &NetworkInterface,
    config: DetectorConfig,
    duration: Option<Duration>,
    cancel: &Arc<AtomicBool>,
    sink: &EventSink,
) -> Result<Summary, CoreError> {
    let cfg = datalink::Config {
        read_timeout: Some(READ_SLICE),
        ..Default::default()
    };
    let mut rx = match datalink::channel(iface, cfg) {
        Ok(Channel::Ethernet(_, rx)) => rx,
        #[allow(unreachable_patterns)]
        Ok(_) => return Err(PassiveError::UnsupportedChannel.into()),
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
            return Err(CoreError::PermissionDenied(format!(
                "{}: {e}",
                iface.name
            )));
        }
        Err(e) => return Err(e.into()),
    };

    let mut detector = Detector::new(config);
    let mut frames_processed = 0u64;
    let deadline = duration.map(|d| Instant::now() + d);

    while !cancel.load(Ordering::Relaxed) {
        if let Some(end) = deadline {
            if Instant::now() >= end {
                break;
            }
        }
        match rx.next() {
            Ok(frame) => {
                frames_processed += 1;
                if let Some(obs) = parse_frame(frame) {
                    let now = Instant::now();
                    for alert in detector.observe(&obs, now) {
                        sink.emit(Event::PassiveAlert {
                            kind: alert.kind,
                            ip: alert.ip,
                            mac: alert.mac,
                            previous_mac: alert.previous_mac,
                            detail: alert.detail,
                        })?;
                    }
                }
            }
            Err(e) if matches!(e.kind(), io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock) => {}
            Err(e) => return Err(e.into()),
        }
    }

    let stats = detector.stats();
    Ok(Summary {
        interface: iface.name.clone(),
        frames_processed,
        arp_packets: stats.arp_packets,
        dhcp_packets: stats.dhcp_packets,
        alerts: stats.alerts,
    })
}
