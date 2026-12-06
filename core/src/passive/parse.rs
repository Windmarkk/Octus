//! Ham Ethernet çerçevelerinden ARP ve DHCP (RFC 2131) ayrıştırıcısı.
//!
//! Tamamen saf Rust ve bellek güvenlidir (`unsafe` yoktur); bozuk veya kısa çerçeveler
//! sessizce `None` döner.

use std::net::Ipv4Addr;

use pnet::packet::arp::{ArpOperations, ArpPacket};
use pnet::packet::ethernet::{EtherTypes, EthernetPacket};
use pnet::packet::ip::IpNextHeaderProtocols;
use pnet::packet::ipv4::Ipv4Packet;
use pnet::packet::udp::UdpPacket;
use pnet::packet::Packet;
use pnet::util::MacAddr;

/// RFC 2131 DHCP magic cookie (`99.130.83.99`).
const DHCP_MAGIC_COOKIE: [u8; 4] = [99, 130, 83, 99];
const BOOTP_FIXED_LEN: usize = 236;
const BOOTP_REPLY_OP: u8 = 2;
const DHCP_SERVER_PORT: u16 = 67;
const DHCP_CLIENT_PORT: u16 = 68;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DhcpMsgType {
    Offer,
    Ack,
}

impl DhcpMsgType {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Offer => "DHCPOFFER",
            Self::Ack => "DHCPACK",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArpFrame {
    pub sender_ip: Ipv4Addr,
    pub sender_mac: MacAddr,
    pub is_reply: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DhcpFrame {
    pub msg_type: DhcpMsgType,
    pub server_ip: Ipv4Addr,
    pub server_mac: MacAddr,
    pub offered_ip: Ipv4Addr,
    pub router_ip: Option<Ipv4Addr>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObservedFrame {
    Arp(ArpFrame),
    Dhcp(DhcpFrame),
}

/// Ham Ethernet çerçevesini inceler; ilgilenilen ARP veya DHCP sunucu yanıtıysa ayrıştırır.
pub fn parse_frame(frame: &[u8]) -> Option<ObservedFrame> {
    let eth = EthernetPacket::new(frame)?;
    match eth.get_ethertype() {
        EtherTypes::Arp => parse_arp(eth.payload()).map(ObservedFrame::Arp),
        EtherTypes::Ipv4 => parse_dhcp_over_ipv4(eth.get_source(), eth.payload()).map(ObservedFrame::Dhcp),
        _ => None,
    }
}

fn parse_arp(payload: &[u8]) -> Option<ArpFrame> {
    let arp = ArpPacket::new(payload)?;
    let op = arp.get_operation();
    if op != ArpOperations::Request && op != ArpOperations::Reply {
        return None;
    }
    let sender_ip = arp.get_sender_proto_addr();
    let sender_mac = arp.get_sender_hw_addr();
    // RFC 5227 ARP Probe (0.0.0.0) veya geçersiz MAC'leri gürültü olarak yok say.
    if sender_ip.is_unspecified() || sender_mac == MacAddr::zero() || sender_mac == MacAddr::broadcast() {
        return None;
    }
    Some(ArpFrame {
        sender_ip,
        sender_mac,
        is_reply: op == ArpOperations::Reply,
    })
}

fn parse_dhcp_over_ipv4(src_mac: MacAddr, payload: &[u8]) -> Option<DhcpFrame> {
    let ip = Ipv4Packet::new(payload)?;
    if ip.get_next_level_protocol() != IpNextHeaderProtocols::Udp {
        return None;
    }
    let udp = UdpPacket::new(ip.payload())?;
    if udp.get_source() != DHCP_SERVER_PORT || udp.get_destination() != DHCP_CLIENT_PORT {
        return None;
    }
    let bootp = udp.payload();
    if bootp.len() < BOOTP_FIXED_LEN + DHCP_MAGIC_COOKIE.len() {
        return None;
    }
    if bootp[0] != BOOTP_REPLY_OP {
        return None;
    }
    if bootp[BOOTP_FIXED_LEN..BOOTP_FIXED_LEN + 4] != DHCP_MAGIC_COOKIE {
        return None;
    }

    let offered_ip = Ipv4Addr::new(bootp[16], bootp[17], bootp[18], bootp[19]);
    let options = &bootp[BOOTP_FIXED_LEN + 4..];

    let mut msg_type = None;
    let mut server_id = None;
    let mut router_ip = None;

    let mut i = 0usize;
    while i < options.len() {
        match options[i] {
            0 => {
                i += 1;
            }
            255 => break,
            code => {
                if i + 1 >= options.len() {
                    break;
                }
                let len = usize::from(options[i + 1]);
                let val_start = i + 2;
                let val_end = val_start.saturating_add(len);
                if val_end > options.len() {
                    break;
                }
                let val = &options[val_start..val_end];
                match code {
                    53 if len == 1 => {
                        msg_type = match val[0] {
                            2 => Some(DhcpMsgType::Offer),
                            5 => Some(DhcpMsgType::Ack),
                            _ => None,
                        };
                    }
                    54 if len == 4 => {
                        server_id = Some(Ipv4Addr::new(val[0], val[1], val[2], val[3]));
                    }
                    3 if len >= 4 => {
                        router_ip = Some(Ipv4Addr::new(val[0], val[1], val[2], val[3]));
                    }
                    _ => {}
                }
                i = val_end;
            }
        }
    }

    let msg_type = msg_type?;
    let server_ip = server_id.unwrap_or_else(|| ip.get_source());
    if server_ip.is_unspecified() {
        return None;
    }

    Some(DhcpFrame {
        msg_type,
        server_ip,
        server_mac: src_mac,
        offered_ip,
        router_ip,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use pnet::packet::arp::{ArpHardwareTypes, MutableArpPacket};
    use pnet::packet::ethernet::MutableEthernetPacket;
    use pnet::packet::ipv4::MutableIpv4Packet;
    use pnet::packet::udp::MutableUdpPacket;

    fn build_arp_frame(op: pnet::packet::arp::ArpOperation, ip: Ipv4Addr, mac: MacAddr) -> Vec<u8> {
        let mut buf = vec![0u8; 14 + 28];
        {
            let mut arp = MutableArpPacket::new(&mut buf[14..]).unwrap();
            arp.set_hardware_type(ArpHardwareTypes::Ethernet);
            arp.set_protocol_type(EtherTypes::Ipv4);
            arp.set_hw_addr_len(6);
            arp.set_proto_addr_len(4);
            arp.set_operation(op);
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

    fn build_dhcp_frame(
        src_mac: MacAddr,
        src_ip: Ipv4Addr,
        server_id: Option<Ipv4Addr>,
        router: Option<Ipv4Addr>,
        offered: Ipv4Addr,
        msg_type: u8,
    ) -> Vec<u8> {
        let mut bootp = vec![0u8; BOOTP_FIXED_LEN];
        bootp[0] = BOOTP_REPLY_OP;
        bootp[16..20].copy_from_slice(&offered.octets());
        bootp.extend_from_slice(&DHCP_MAGIC_COOKIE);
        bootp.extend_from_slice(&[53, 1, msg_type]);
        if let Some(sid) = server_id {
            bootp.extend_from_slice(&[54, 4]);
            bootp.extend_from_slice(&sid.octets());
        }
        if let Some(gw) = router {
            bootp.extend_from_slice(&[3, 4]);
            bootp.extend_from_slice(&gw.octets());
        }
        bootp.push(255);

        let udp_len = 8 + bootp.len();
        let ip_len = 20 + udp_len;
        let mut buf = vec![0u8; 14 + ip_len];
        {
            let mut udp = MutableUdpPacket::new(&mut buf[34..]).unwrap();
            udp.set_source(DHCP_SERVER_PORT);
            udp.set_destination(DHCP_CLIENT_PORT);
            udp.set_length(udp_len as u16);
            udp.set_payload(&bootp);
        }
        {
            let mut ip = MutableIpv4Packet::new(&mut buf[14..]).unwrap();
            ip.set_version(4);
            ip.set_header_length(5);
            ip.set_total_length(ip_len as u16);
            ip.set_next_level_protocol(IpNextHeaderProtocols::Udp);
            ip.set_source(src_ip);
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
    fn parses_valid_arp_and_ignores_probe() {
        let mac = MacAddr::new(0xaa, 0xbb, 0xcc, 1, 2, 3);
        let frame = build_arp_frame(ArpOperations::Reply, "192.168.1.5".parse().unwrap(), mac);
        assert_eq!(
            parse_frame(&frame),
            Some(ObservedFrame::Arp(ArpFrame {
                sender_ip: "192.168.1.5".parse().unwrap(),
                sender_mac: mac,
                is_reply: true,
            }))
        );
        // 0.0.0.0 ARP probe yok sayılmalı.
        let probe = build_arp_frame(ArpOperations::Request, Ipv4Addr::UNSPECIFIED, mac);
        assert!(parse_frame(&probe).is_none());
    }

    #[test]
    fn parses_dhcp_offer_with_server_id_and_router() {
        let mac = MacAddr::new(0x00, 0x11, 0x22, 0x33, 0x44, 0x55);
        let frame = build_dhcp_frame(
            mac,
            "192.168.1.1".parse().unwrap(),
            Some("192.168.1.2".parse().unwrap()),
            Some("192.168.1.1".parse().unwrap()),
            "192.168.1.50".parse().unwrap(),
            2, // DHCPOFFER
        );
        assert_eq!(
            parse_frame(&frame),
            Some(ObservedFrame::Dhcp(DhcpFrame {
                msg_type: DhcpMsgType::Offer,
                server_ip: "192.168.1.2".parse().unwrap(),
                server_mac: mac,
                offered_ip: "192.168.1.50".parse().unwrap(),
                router_ip: Some("192.168.1.1".parse().unwrap()),
            }))
        );
    }

    #[test]
    fn ignores_non_offer_ack_and_truncated_frames() {
        let mac = MacAddr::new(0x00, 0x11, 0x22, 0x33, 0x44, 0x55);
        // DHCPNAK (6) yok sayılır
        let nak = build_dhcp_frame(
            mac,
            "192.168.1.1".parse().unwrap(),
            None,
            None,
            "0.0.0.0".parse().unwrap(),
            6,
        );
        assert!(parse_frame(&nak).is_none());
        assert!(parse_frame(&[0u8; 10]).is_none());
    }
}
