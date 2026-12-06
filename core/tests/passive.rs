#![allow(clippy::unwrap_used, clippy::expect_used)]
//! M5 pasif ARP/DHCP izleme: yetkisiz ortamda sentetik çerçeve akışıyla uçtan uca testler.

mod common;

use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

use common::Buf;
use octus_core::events::Event;
use octus_core::passive::detector::{Detector, DetectorConfig};
use octus_core::passive::parse::parse_frame;
use octus_core::passive::{self, Options, PassiveError};
use octus_core::{CoreError, EventSink, PassiveAlertKind};
use pnet::packet::arp::{ArpHardwareTypes, ArpOperations, MutableArpPacket};
use pnet::packet::ethernet::{EtherTypes, MutableEthernetPacket};
use pnet::packet::ip::IpNextHeaderProtocols;
use pnet::packet::ipv4::MutableIpv4Packet;
use pnet::packet::udp::MutableUdpPacket;
use pnet::util::MacAddr;

fn arp_frame(ip: Ipv4Addr, mac: MacAddr) -> Vec<u8> {
    let mut buf = vec![0u8; 14 + 28];
    {
        let mut arp = MutableArpPacket::new(&mut buf[14..]).unwrap();
        arp.set_hardware_type(ArpHardwareTypes::Ethernet);
        arp.set_protocol_type(EtherTypes::Ipv4);
        arp.set_hw_addr_len(6);
        arp.set_proto_addr_len(4);
        arp.set_operation(ArpOperations::Reply);
        arp.set_sender_hw_addr(mac);
        arp.set_sender_proto_addr(ip);
    }
    {
        let mut eth = MutableEthernetPacket::new(&mut buf).unwrap();
        eth.set_source(mac);
        eth.set_destination(MacAddr::broadcast());
        eth.set_ethertype(EtherTypes::Arp);
    }
    buf
}

fn dhcp_ack_frame(
    src_mac: MacAddr,
    server_ip: Ipv4Addr,
    router_ip: Option<Ipv4Addr>,
    offered_ip: Ipv4Addr,
) -> Vec<u8> {
    let mut bootp = vec![0u8; 236];
    bootp[0] = 2; // BOOTREPLY
    bootp[16..20].copy_from_slice(&offered_ip.octets());
    bootp.extend_from_slice(&[99, 130, 83, 99]); // magic cookie
    bootp.extend_from_slice(&[53, 1, 5]); // DHCPACK
    bootp.extend_from_slice(&[54, 4]);
    bootp.extend_from_slice(&server_ip.octets());
    if let Some(gw) = router_ip {
        bootp.extend_from_slice(&[3, 4]);
        bootp.extend_from_slice(&gw.octets());
    }
    bootp.push(255);

    let udp_len = 8 + bootp.len();
    let ip_len = 20 + udp_len;
    let mut buf = vec![0u8; 14 + ip_len];
    {
        let mut udp = MutableUdpPacket::new(&mut buf[34..]).unwrap();
        udp.set_source(67);
        udp.set_destination(68);
        udp.set_length(udp_len as u16);
        udp.set_payload(&bootp);
    }
    {
        let mut ip = MutableIpv4Packet::new(&mut buf[14..]).unwrap();
        ip.set_version(4);
        ip.set_header_length(5);
        ip.set_total_length(ip_len as u16);
        ip.set_next_level_protocol(IpNextHeaderProtocols::Udp);
        ip.set_source(server_ip);
        ip.set_destination(Ipv4Addr::BROADCAST);
    }
    {
        let mut eth = MutableEthernetPacket::new(&mut buf).unwrap();
        eth.set_source(src_mac);
        eth.set_destination(MacAddr::broadcast());
        eth.set_ethertype(EtherTypes::Ipv4);
    }
    buf
}

#[test]
fn synthetic_frame_stream_emits_all_three_passive_alert_kinds() {
    let buf = Buf::default();
    let sink = EventSink::with_writer("passive-1", buf.clone());

    let mut cfg = DetectorConfig::default();
    cfg.allowed_dhcp.insert("192.168.1.1".parse().unwrap());
    let mut detector = Detector::new(cfg);

    let frames = vec![
        // 1. Yetkili DHCP (gateway 192.168.1.1 otomatik öğrenilir)
        dhcp_ack_frame(
            MacAddr::new(0x00, 0x11, 0x22, 0x33, 0x44, 0x01),
            "192.168.1.1".parse().unwrap(),
            Some("192.168.1.1".parse().unwrap()),
            "192.168.1.50".parse().unwrap(),
        ),
        // 2. Yetkisiz DHCP -> rogue_dhcp
        dhcp_ack_frame(
            MacAddr::new(0xde, 0xad, 0xbe, 0xef, 0x00, 0x02),
            "192.168.1.250".parse().unwrap(),
            None,
            "192.168.1.60".parse().unwrap(),
        ),
        // 3. Gateway ilk ARP
        arp_frame(
            "192.168.1.1".parse().unwrap(),
            MacAddr::new(0x00, 0x11, 0x22, 0x33, 0x44, 0x01),
        ),
        // 4. Gateway MAC değişimi -> gateway_mac_change
        arp_frame(
            "192.168.1.1".parse().unwrap(),
            MacAddr::new(0xde, 0xad, 0xbe, 0xef, 0x00, 0x02),
        ),
        // 5. Normal host ARP + çakışma -> arp_conflict
        arp_frame(
            "192.168.1.20".parse().unwrap(),
            MacAddr::new(0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0x01),
        ),
        arp_frame(
            "192.168.1.20".parse().unwrap(),
            MacAddr::new(0xbb, 0xbb, 0xbb, 0xbb, 0xbb, 0x02),
        ),
    ];

    let now = Instant::now();
    for raw in &frames {
        let obs = parse_frame(raw).expect("geçerli çerçeve");
        for alert in detector.observe(&obs, now) {
            sink.emit(Event::PassiveAlert {
                kind: alert.kind,
                ip: alert.ip,
                mac: alert.mac,
                previous_mac: alert.previous_mac,
                detail: alert.detail,
            })
            .unwrap();
        }
    }

    let stats = detector.stats();
    assert_eq!(stats.arp_packets, 4);
    assert_eq!(stats.dhcp_packets, 2);
    assert_eq!(stats.alerts, 3);

    let events = buf.events();
    let kinds: Vec<&str> = events
        .iter()
        .map(|e| e["kind"].as_str().unwrap())
        .collect();
    assert_eq!(kinds, ["rogue_dhcp", "gateway_mac_change", "arp_conflict"]);
    assert_eq!(events[0]["ip"], "192.168.1.250");
    assert_eq!(events[1]["ip"], "192.168.1.1");
    assert_eq!(events[1]["previous_mac"], "00:11:22:33:44:01");
    assert_eq!(events[2]["ip"], "192.168.1.20");
    // Enum re-export doğrulaması
    let _ = PassiveAlertKind::RogueDhcp;
}

#[tokio::test]
async fn unknown_interface_fails_before_capture() {
    let buf = Buf::default();
    let sink = EventSink::with_writer("passive-bad-if", buf);
    let opts = Options {
        interface: Some("octus_nonexistent_iface_99".into()),
        duration: Some(Duration::from_secs(1)),
        ..Options::default()
    };
    let err = passive::monitor_with_cancel(opts, &sink, std::future::pending())
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        CoreError::Passive(PassiveError::InterfaceNotFound { .. })
    ));
    assert_eq!(err.exit_code(), 2);
}

#[test]
fn ipv6_gateway_is_rejected_in_options() {
    let opts = Options {
        gateway: Some("::1".parse().unwrap()),
        ..Options::default()
    };
    let err = opts.to_detector_config().unwrap_err();
    assert!(matches!(err, PassiveError::InvalidConfig(_)));
}
