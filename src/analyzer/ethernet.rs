use crate::network::device::MacAddr;

/// Decoded Ethernet II frame header metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EthernetMeta {
    pub src_mac: MacAddr,
    pub dst_mac: MacAddr,
    pub ethertype: u16,
}

impl EthernetMeta {
    pub const ETHERTYPE_IPV4: u16 = 0x0800;
    pub const ETHERTYPE_ARP: u16 = 0x0806;
    pub const ETHERTYPE_IPV6: u16 = 0x86dd;

    /// Parse a 14-byte Ethernet II header without touching payload.
    pub fn parse(frame: &[u8]) -> Option<(Self, &[u8])> {
        if frame.len() < 14 {
            return None;
        }
        let dst = MacAddr::new([frame[0], frame[1], frame[2], frame[3], frame[4], frame[5]]);
        let src = MacAddr::new([frame[6], frame[7], frame[8], frame[9], frame[10], frame[11]]);
        let ethertype = u16::from_be_bytes([frame[12], frame[13]]);
        Some((
            Self {
                src_mac: src,
                dst_mac: dst,
                ethertype,
            },
            &frame[14..],
        ))
    }
}
