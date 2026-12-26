use std::fmt;
use std::net::{IpAddr, Ipv4Addr};

use chrono::{DateTime, Utc};
use etherparse::{NetSlice, SlicedPacket, TransportSlice};
use serde::{Deserialize, Serialize};

use crate::analyzer::ethernet::EthernetMeta;
use crate::network::device::MacAddr;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ProtocolKind {
    Arp,
    Icmp,
    Tcp,
    Udp,
    Dns,
    Ipv6,
    Other,
}

impl fmt::Display for ProtocolKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Arp => write!(f, "ARP"),
            Self::Icmp => write!(f, "ICMP"),
            Self::Tcp => write!(f, "TCP"),
            Self::Udp => write!(f, "UDP"),
            Self::Dns => write!(f, "DNS"),
            Self::Ipv6 => write!(f, "IPv6"),
            Self::Other => write!(f, "Other"),
        }
    }
}

/// Decoded ARP frame metadata (Ethernet payload for EtherType 0x0806).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArpFrameMeta {
    pub opcode: u16, // 1 = request, 2 = reply
    pub sender_mac: MacAddr,
    pub sender_ip: Ipv4Addr,
    pub target_mac: MacAddr,
    pub target_ip: Ipv4Addr,
}

impl ArpFrameMeta {
    pub fn parse(payload: &[u8]) -> Option<Self> {
        // Standard Ethernet+IPv4 ARP is 28 bytes: htype(2), ptype(2), hlen(1)=6, plen(1)=4, op(2), sha(6), spa(4), tha(6), tpa(4)
        if payload.len() < 28 {
            return None;
        }
        let htype = u16::from_be_bytes([payload[0], payload[1]]);
        let ptype = u16::from_be_bytes([payload[2], payload[3]]);
        let hlen = payload[4];
        let plen = payload[5];
        if htype != 1 || ptype != 0x0800 || hlen != 6 || plen != 4 {
            return None;
        }
        let opcode = u16::from_be_bytes([payload[6], payload[7]]);
        let sender_mac = MacAddr::new([
            payload[8],
            payload[9],
            payload[10],
            payload[11],
            payload[12],
            payload[13],
        ]);
        let sender_ip = Ipv4Addr::new(payload[14], payload[15], payload[16], payload[17]);
        let target_mac = MacAddr::new([
            payload[18],
            payload[19],
            payload[20],
            payload[21],
            payload[22],
            payload[23],
        ]);
        let target_ip = Ipv4Addr::new(payload[24], payload[25], payload[26], payload[27]);

        Some(Self {
            opcode,
            sender_mac,
            sender_ip,
            target_mac,
            target_ip,
        })
    }
}

/// Safe, metadata-only summary of a captured packet. Never stores application payloads.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PacketSummary {
    pub timestamp: DateTime<Utc>,
    pub length: usize,
    pub src_mac: Option<MacAddr>,
    pub dst_mac: Option<MacAddr>,
    pub src_ip: Option<IpAddr>,
    pub dst_ip: Option<IpAddr>,
    pub src_port: Option<u16>,
    pub dst_port: Option<u16>,
    pub protocol: ProtocolKind,
    pub arp_meta: Option<ArpFrameMeta>,
    pub info: String,
}

/// Parse an Ethernet frame into metadata-only `PacketSummary`.
/// Application payloads are intentionally discarded.
pub fn parse_ethernet_metadata(frame: &[u8]) -> Option<PacketSummary> {
    let (eth, eth_payload) = EthernetMeta::parse(frame)?;
    let now = Utc::now();

    if eth.ethertype == EthernetMeta::ETHERTYPE_ARP {
        let arp = ArpFrameMeta::parse(eth_payload);
        let (src_ip, dst_ip, info) = if let Some(ref a) = arp {
            let op_str = match a.opcode {
                1 => format!("Who has {}? Tell {}", a.target_ip, a.sender_ip),
                2 => format!("{} is at {}", a.sender_ip, a.sender_mac),
                other => format!("ARP opcode {other}"),
            };
            (
                Some(IpAddr::V4(a.sender_ip)),
                Some(IpAddr::V4(a.target_ip)),
                op_str,
            )
        } else {
            (None, None, "Malformed/Non-IPv4 ARP".to_string())
        };
        return Some(PacketSummary {
            timestamp: now,
            length: frame.len(),
            src_mac: Some(eth.src_mac),
            dst_mac: Some(eth.dst_mac),
            src_ip,
            dst_ip,
            src_port: None,
            dst_port: None,
            protocol: ProtocolKind::Arp,
            arp_meta: arp,
            info,
        });
    }

    let sliced = SlicedPacket::from_ethernet(frame).ok()?;

    let (src_ip, dst_ip, is_ipv6) = match sliced.net {
        Some(NetSlice::Ipv4(ref v4)) => {
            let h = v4.header();
            (
                Some(IpAddr::V4(h.source_addr())),
                Some(IpAddr::V4(h.destination_addr())),
                false,
            )
        }
        Some(NetSlice::Ipv6(ref v6)) => {
            let h = v6.header();
            (
                Some(IpAddr::V6(h.source_addr())),
                Some(IpAddr::V6(h.destination_addr())),
                true,
            )
        }
        _ => (None, None, false),
    };

    let (protocol, src_port, dst_port, info) = match sliced.transport {
        Some(TransportSlice::Tcp(ref tcp)) => {
            let sp = tcp.source_port();
            let dp = tcp.destination_port();
            let mut flags = Vec::new();
            if tcp.syn() {
                flags.push("SYN");
            }
            if tcp.ack() {
                flags.push("ACK");
            }
            if tcp.fin() {
                flags.push("FIN");
            }
            if tcp.rst() {
                flags.push("RST");
            }
            let flag_str = if flags.is_empty() {
                String::new()
            } else {
                format!(" [{}]", flags.join(","))
            };
            (
                ProtocolKind::Tcp,
                Some(sp),
                Some(dp),
                format!("{sp} -> {dp}{flag_str}"),
            )
        }
        Some(TransportSlice::Udp(ref udp)) => {
            let sp = udp.source_port();
            let dp = udp.destination_port();
            if sp == 53 || dp == 53 || sp == 5353 || dp == 5353 {
                let qname = extract_dns_qname(udp.payload()).unwrap_or_else(|| "DNS".to_string());
                let kind_label = if sp == 5353 || dp == 5353 {
                    "mDNS"
                } else {
                    "DNS"
                };
                (
                    ProtocolKind::Dns,
                    Some(sp),
                    Some(dp),
                    format!("{kind_label}: {qname}"),
                )
            } else {
                (
                    ProtocolKind::Udp,
                    Some(sp),
                    Some(dp),
                    format!("{sp} -> {dp}"),
                )
            }
        }
        Some(TransportSlice::Icmpv4(_)) => {
            (ProtocolKind::Icmp, None, None, "ICMPv4 message".to_string())
        }
        Some(TransportSlice::Icmpv6(_)) => {
            (ProtocolKind::Icmp, None, None, "ICMPv6 message".to_string())
        }
        None => {
            let proto = if is_ipv6 {
                ProtocolKind::Ipv6
            } else {
                ProtocolKind::Other
            };
            (
                proto,
                None,
                None,
                format!("EtherType 0x{:04x}", eth.ethertype),
            )
        }
    };

    Some(PacketSummary {
        timestamp: now,
        length: frame.len(),
        src_mac: Some(eth.src_mac),
        dst_mac: Some(eth.dst_mac),
        src_ip,
        dst_ip,
        src_port,
        dst_port,
        protocol,
        arp_meta: None,
        info,
    })
}

/// Extract only the first DNS question QNAME from a DNS UDP payload (no full payload retention).
fn extract_dns_qname(payload: &[u8]) -> Option<String> {
    if payload.len() < 13 {
        return None;
    }
    let qdcount = u16::from_be_bytes([payload[4], payload[5]]);
    if qdcount == 0 {
        return None;
    }
    let mut idx = 12usize;
    let mut labels = Vec::new();
    while idx < payload.len() {
        let len = payload[idx] as usize;
        if len == 0 {
            break;
        }
        if len > 63 || idx + 1 + len > payload.len() {
            return None;
        }
        let label = std::str::from_utf8(&payload[idx + 1..idx + 1 + len]).ok()?;
        labels.push(label);
        idx += 1 + len;
        if labels.len() > 16 {
            break;
        }
    }
    if labels.is_empty() {
        None
    } else {
        Some(labels.join("."))
    }
}
