use std::net::Ipv4Addr;

/// Decoded IPv4 header metadata (no payload).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ipv4Meta {
    pub src_ip: Ipv4Addr,
    pub dst_ip: Ipv4Addr,
    pub ttl: u8,
    pub protocol: u8,
    pub total_len: u16,
}
