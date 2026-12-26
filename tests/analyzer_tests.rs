use std::net::{IpAddr, Ipv4Addr};

use lanlab::analyzer::protocols::{parse_ethernet_metadata, ProtocolKind};
use lanlab::analyzer::statistics::TrafficMetrics;

#[test]
fn parses_synthetic_arp_frame() {
    let mut frame = Vec::new();
    // Ethernet header: dst=ff:ff:ff:ff:ff:ff, src=00:11:22:33:44:55, ethertype=0x0806 (ARP)
    frame.extend_from_slice(&[0xff; 6]);
    frame.extend_from_slice(&[0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
    frame.extend_from_slice(&0x0806u16.to_be_bytes());
    // ARP payload (28 bytes): Ethernet(1), IPv4(0x0800), hlen=6, plen=4, op=1 (request)
    frame.extend_from_slice(&1u16.to_be_bytes());
    frame.extend_from_slice(&0x0800u16.to_be_bytes());
    frame.push(6);
    frame.push(4);
    frame.extend_from_slice(&1u16.to_be_bytes());
    frame.extend_from_slice(&[0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
    frame.extend_from_slice(&[10, 15, 130, 43]);
    frame.extend_from_slice(&[0x00; 6]);
    frame.extend_from_slice(&[10, 15, 130, 1]);

    let summary = parse_ethernet_metadata(&frame).expect("valid ARP frame");
    assert_eq!(summary.protocol, ProtocolKind::Arp);
    assert_eq!(
        summary.src_ip,
        Some(IpAddr::V4(Ipv4Addr::new(10, 15, 130, 43)))
    );
    assert_eq!(
        summary.dst_ip,
        Some(IpAddr::V4(Ipv4Addr::new(10, 15, 130, 1)))
    );
    assert!(summary.info.contains("Who has 10.15.130.1"));
}

#[test]
fn parses_synthetic_ipv4_udp_dns_metadata_without_payload_leak() {
    // Build a minimal Ethernet + IPv4 + UDP (port 53) + DNS query for example.com
    let dns_qname = [
        7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0,
    ];
    let mut dns = vec![
        0x12, 0x34, // ID
        0x01, 0x00, // Flags
        0x00, 0x01, // QDCOUNT=1
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    dns.extend_from_slice(&dns_qname);
    dns.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]); // QTYPE=A, QCLASS=IN

    let udp_len = (8 + dns.len()) as u16;
    let total_len = (20 + udp_len) as u16;

    let mut frame = Vec::new();
    // Ethernet
    frame.extend_from_slice(&[0x4c, 0x49, 0x68, 0x81, 0xf3, 0xb9]);
    frame.extend_from_slice(&[0x0a, 0xce, 0xea, 0xdb, 0xfb, 0x4c]);
    frame.extend_from_slice(&0x0800u16.to_be_bytes());
    // IPv4 header (20 bytes)
    frame.push(0x45); // version=4, ihl=5
    frame.push(0x00);
    frame.extend_from_slice(&total_len.to_be_bytes());
    frame.extend_from_slice(&[0x00, 0x01, 0x00, 0x00]); // id, flags
    frame.push(64); // ttl
    frame.push(17); // UDP
    frame.extend_from_slice(&[0x00, 0x00]); // checksum (unverified by SlicedPacket)
    frame.extend_from_slice(&[10, 15, 130, 43]);
    frame.extend_from_slice(&[1, 1, 1, 1]);
    // UDP header
    frame.extend_from_slice(&54321u16.to_be_bytes());
    frame.extend_from_slice(&53u16.to_be_bytes());
    frame.extend_from_slice(&udp_len.to_be_bytes());
    frame.extend_from_slice(&[0x00, 0x00]);
    frame.extend_from_slice(&dns);

    let summary = parse_ethernet_metadata(&frame).expect("valid DNS frame");
    assert_eq!(summary.protocol, ProtocolKind::Dns);
    assert_eq!(summary.dst_port, Some(53));
    assert!(summary.info.contains("example.com"));

    let mut metrics = TrafficMetrics::new(10);
    metrics.record(summary);
    assert_eq!(metrics.total_packets, 1);
    assert_eq!(metrics.protocol_percentage(ProtocolKind::Dns), 100.0);
}
