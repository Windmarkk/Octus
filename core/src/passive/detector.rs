//! Saf pasif anomali tespit durum makinesi (ARP çakışması, gateway MAC değişimi, rogue DHCP).

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr};
use std::time::{Duration, Instant};

use pnet::util::MacAddr;

use super::parse::{ArpFrame, DhcpFrame, ObservedFrame};
use crate::events::PassiveAlertKind;
use crate::scope::ScopedIp;

/// Aynı `(kind, ip, mac)` uyarısının tekrar yayınlanmaması için varsayılan soğuma süresi.
pub const DEFAULT_DEDUP_WINDOW: Duration = Duration::from_secs(60);

#[derive(Debug, Clone)]
pub struct DetectorConfig {
    pub gateway: Option<Ipv4Addr>,
    pub allowed_dhcp: HashSet<Ipv4Addr>,
    pub dedup_window: Duration,
}

impl Default for DetectorConfig {
    fn default() -> Self {
        Self {
            gateway: None,
            allowed_dhcp: HashSet::new(),
            dedup_window: DEFAULT_DEDUP_WINDOW,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Alert {
    pub kind: PassiveAlertKind,
    pub ip: Option<ScopedIp>,
    pub mac: Option<String>,
    pub previous_mac: Option<String>,
    pub detail: String,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DetectorStats {
    pub arp_packets: u64,
    pub dhcp_packets: u64,
    pub alerts: u64,
}

type DedupKey = (PassiveAlertKind, Option<Ipv4Addr>, Option<MacAddr>);

pub struct Detector {
    arp_table: HashMap<Ipv4Addr, MacAddr>,
    gateway: Option<Ipv4Addr>,
    allowed_dhcp: HashSet<Ipv4Addr>,
    seen_dhcp: HashSet<Ipv4Addr>,
    recent: HashMap<DedupKey, Instant>,
    dedup_window: Duration,
    stats: DetectorStats,
}

impl Detector {
    pub fn new(config: DetectorConfig) -> Self {
        Self {
            arp_table: HashMap::new(),
            gateway: config.gateway,
            allowed_dhcp: config.allowed_dhcp,
            seen_dhcp: HashSet::new(),
            recent: HashMap::new(),
            dedup_window: config.dedup_window,
            stats: DetectorStats::default(),
        }
    }

    pub fn stats(&self) -> DetectorStats {
        self.stats
    }

    pub fn gateway(&self) -> Option<Ipv4Addr> {
        self.gateway
    }

    /// Ayrıştırılmış bir çerçeveyi işler; varsa yeni uyarıları döner.
    pub fn observe(&mut self, frame: &ObservedFrame, now: Instant) -> Vec<Alert> {
        match frame {
            ObservedFrame::Arp(arp) => self.observe_arp(*arp, now),
            ObservedFrame::Dhcp(dhcp) => self.observe_dhcp(*dhcp, now),
        }
    }

    fn should_emit(&mut self, key: DedupKey, now: Instant) -> bool {
        if let Some(&last) = self.recent.get(&key) {
            if now.saturating_duration_since(last) < self.dedup_window {
                return false;
            }
        }
        self.recent.insert(key, now);
        true
    }

    fn observe_arp(&mut self, arp: ArpFrame, now: Instant) -> Vec<Alert> {
        self.stats.arp_packets += 1;
        let Ok(scoped) = ScopedIp::try_from(IpAddr::V4(arp.sender_ip)) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        if let Some(&prev_mac) = self.arp_table.get(&arp.sender_ip) {
            if prev_mac != arp.sender_mac {
                let is_gw = self.gateway == Some(arp.sender_ip);
                let kind = if is_gw {
                    PassiveAlertKind::GatewayMacChange
                } else {
                    PassiveAlertKind::ArpConflict
                };
                if self.should_emit((kind, Some(arp.sender_ip), Some(arp.sender_mac)), now) {
                    let detail = if is_gw {
                        format!(
                            "Ağ geçidi {} MAC adresi değişti: {} -> {}",
                            arp.sender_ip, prev_mac, arp.sender_mac
                        )
                    } else {
                        format!(
                            "ARP çakışması: {} için MAC değişti ({} -> {})",
                            arp.sender_ip, prev_mac, arp.sender_mac
                        )
                    };
                    self.stats.alerts += 1;
                    out.push(Alert {
                        kind,
                        ip: Some(scoped),
                        mac: Some(arp.sender_mac.to_string()),
                        previous_mac: Some(prev_mac.to_string()),
                        detail,
                    });
                }
                self.arp_table.insert(arp.sender_ip, arp.sender_mac);
            }
        } else {
            self.arp_table.insert(arp.sender_ip, arp.sender_mac);
        }
        out
    }

    fn observe_dhcp(&mut self, dhcp: DhcpFrame, now: Instant) -> Vec<Alert> {
        self.stats.dhcp_packets += 1;
        let Ok(scoped) = ScopedIp::try_from(IpAddr::V4(dhcp.server_ip)) else {
            return Vec::new();
        };

        let is_rogue = if !self.allowed_dhcp.is_empty() {
            !self.allowed_dhcp.contains(&dhcp.server_ip)
        } else {
            // İzin listesi yoksa ilk görülen sunucu referans alınır; ikinci farklı sunucu uyarı üretir.
            let already_has_other = !self.seen_dhcp.is_empty() && !self.seen_dhcp.contains(&dhcp.server_ip);
            self.seen_dhcp.insert(dhcp.server_ip);
            already_has_other
        };

        // Kullanıcı --gateway vermediyse yetkili/referans DHCP yanıtındaki Option 3 (Router) otomatik öğrenilir.
        if !is_rogue && self.gateway.is_none() {
            if let Some(router) = dhcp.router_ip {
                if ScopedIp::try_from(IpAddr::V4(router)).is_ok() {
                    self.gateway = Some(router);
                }
            }
        }

        if !is_rogue {
            return Vec::new();
        }

        let key = (
            PassiveAlertKind::RogueDhcp,
            Some(dhcp.server_ip),
            Some(dhcp.server_mac),
        );
        if !self.should_emit(key, now) {
            return Vec::new();
        }
        self.stats.alerts += 1;
        vec![Alert {
            kind: PassiveAlertKind::RogueDhcp,
            ip: Some(scoped),
            mac: Some(dhcp.server_mac.to_string()),
            previous_mac: None,
            detail: format!(
                "Yetkisiz DHCP sunucusu: {} ({}) {} ile {} teklif etti",
                dhcp.server_ip,
                dhcp.server_mac,
                dhcp.msg_type.as_str(),
                dhcp.offered_ip
            ),
        }]
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::passive::parse::DhcpMsgType;

    fn arp(ip: &str, mac: [u8; 6]) -> ObservedFrame {
        ObservedFrame::Arp(ArpFrame {
            sender_ip: ip.parse().unwrap(),
            sender_mac: MacAddr::new(mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]),
            is_reply: true,
        })
    }

    fn dhcp(server: &str, mac: [u8; 6], router: Option<&str>) -> ObservedFrame {
        ObservedFrame::Dhcp(DhcpFrame {
            msg_type: DhcpMsgType::Offer,
            server_ip: server.parse().unwrap(),
            server_mac: MacAddr::new(mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]),
            offered_ip: "192.168.1.100".parse().unwrap(),
            router_ip: router.map(|r| r.parse().unwrap()),
        })
    }

    #[test]
    fn detects_arp_conflict_and_deduplicates() {
        let mut d = Detector::new(DetectorConfig::default());
        let t0 = Instant::now();
        assert!(d.observe(&arp("192.168.1.10", [1, 2, 3, 4, 5, 6]), t0).is_empty());

        let alerts = d.observe(&arp("192.168.1.10", [6, 5, 4, 3, 2, 1]), t0);
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].kind, PassiveAlertKind::ArpConflict);
        assert_eq!(alerts[0].previous_mac.as_deref(), Some("01:02:03:04:05:06"));
        assert_eq!(alerts[0].mac.as_deref(), Some("06:05:04:03:02:01"));

        // Aynı çatışma pencere içinde tekrarlanırsa bastırılır.
        let _ = d.observe(&arp("192.168.1.10", [1, 2, 3, 4, 5, 6]), t0);
        assert!(d.observe(&arp("192.168.1.10", [6, 5, 4, 3, 2, 1]), t0).is_empty());
    }

    #[test]
    fn detects_gateway_mac_change_including_auto_learned_router() {
        let mut d = Detector::new(DetectorConfig::default());
        let t0 = Instant::now();
        // DHCP Option 3 üzerinden gateway 192.168.1.1 öğrenilir.
        assert!(d
            .observe(&dhcp("192.168.1.1", [0xaa; 6], Some("192.168.1.1")), t0)
            .is_empty());
        assert_eq!(d.gateway(), Some("192.168.1.1".parse().unwrap()));

        assert!(d.observe(&arp("192.168.1.1", [0xaa; 6]), t0).is_empty());
        let alerts = d.observe(&arp("192.168.1.1", [0xbb; 6]), t0);
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].kind, PassiveAlertKind::GatewayMacChange);
    }

    #[test]
    fn detects_rogue_dhcp_with_allowlist_and_multi_server_fallback() {
        let t0 = Instant::now();

        // 1) Allowlist modu
        let mut cfg = DetectorConfig::default();
        cfg.allowed_dhcp.insert("10.0.0.1".parse().unwrap());
        let mut d = Detector::new(cfg);
        assert!(d.observe(&dhcp("10.0.0.1", [1; 6], None), t0).is_empty());
        let alerts = d.observe(&dhcp("10.0.0.99", [2; 6], None), t0);
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].kind, PassiveAlertKind::RogueDhcp);

        // 2) Allowlist yokken ikinci farklı sunucu -> RogueDhcp
        let mut d2 = Detector::new(DetectorConfig::default());
        assert!(d2.observe(&dhcp("10.0.0.1", [1; 6], None), t0).is_empty());
        let alerts2 = d2.observe(&dhcp("10.0.0.2", [2; 6], None), t0);
        assert_eq!(alerts2.len(), 1);
        assert_eq!(alerts2[0].kind, PassiveAlertKind::RogueDhcp);
    }

    #[test]
    fn ignores_out_of_scope_public_ips() {
        let mut d = Detector::new(DetectorConfig::default());
        let t0 = Instant::now();
        assert!(d.observe(&arp("8.8.8.8", [1; 6]), t0).is_empty());
        assert!(d.observe(&arp("8.8.8.8", [2; 6]), t0).is_empty());
        assert_eq!(d.stats().alerts, 0);
    }
}
