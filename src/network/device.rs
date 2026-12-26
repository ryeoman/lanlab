use std::fmt;
use std::net::Ipv4Addr;
use std::str::FromStr;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::error::{LanlabError, Result};

/// Canonical 6-byte IEEE 802 MAC address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct MacAddr(pub [u8; 6]);

impl MacAddr {
    pub const ZERO: Self = Self([0, 0, 0, 0, 0, 0]);

    pub const fn new(bytes: [u8; 6]) -> Self {
        Self(bytes)
    }

    pub const fn octets(&self) -> [u8; 6] {
        self.0
    }

    /// Returns true if the U/L bit (bit 1 of first octet) indicates a locally administered address
    /// (e.g., macOS/iOS Wi-Fi private address randomization or virtual machine NIC).
    pub const fn is_locally_administered(&self) -> bool {
        (self.0[0] & 0x02) != 0
    }

    /// Returns true if the I/G bit (bit 0 of first octet) indicates multicast/broadcast.
    pub const fn is_multicast(&self) -> bool {
        (self.0[0] & 0x01) != 0
    }

    /// Parse a MAC address from colon- or hyphen-separated hex octets.
    /// Supports non-zero-padded octets emitted by macOS `arp -an` (e.g. `a:57:a9:18:91:8c`).
    pub fn parse(input: &str) -> Result<Self> {
        let trimmed = input.trim();
        let sep = if trimmed.contains(':') {
            ':'
        } else if trimmed.contains('-') {
            '-'
        } else {
            return Err(LanlabError::Network(format!(
                "invalid MAC address '{input}'"
            )));
        };

        let parts: Vec<&str> = trimmed.split(sep).collect();
        if parts.len() != 6 {
            return Err(LanlabError::Network(format!(
                "invalid MAC address '{input}': expected 6 octets"
            )));
        }

        let mut bytes = [0u8; 6];
        for (i, part) in parts.iter().enumerate() {
            if part.is_empty() || part.len() > 2 {
                return Err(LanlabError::Network(format!(
                    "invalid MAC octet '{part}' in '{input}'"
                )));
            }
            bytes[i] = u8::from_str_radix(part, 16).map_err(|_| {
                LanlabError::Network(format!("non-hex MAC octet '{part}' in '{input}'"))
            })?;
        }
        Ok(Self(bytes))
    }

    /// Best-effort vendor identification using a built-in IEEE OUI prefix table
    /// and locally-administered address detection.
    pub fn lookup_vendor(&self) -> Option<&'static str> {
        if *self == Self::ZERO {
            return None;
        }
        let oui = [self.0[0], self.0[1], self.0[2]];
        if let Some(vendor) = lookup_oui(oui) {
            return Some(vendor);
        }
        if self.is_locally_administered() {
            return Some("Locally Administered (Randomized/Virtual)");
        }
        None
    }
}

impl fmt::Display for MacAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            self.0[0], self.0[1], self.0[2], self.0[3], self.0[4], self.0[5]
        )
    }
}

impl FromStr for MacAddr {
    type Err = LanlabError;

    fn from_str(s: &str) -> Result<Self> {
        Self::parse(s)
    }
}

fn lookup_oui(oui: [u8; 3]) -> Option<&'static str> {
    // Curated vendor-neutral IEEE OUI table for common LAN, compute, and virtualization hardware.
    const TABLE: &[([u8; 3], &str)] = &[
        ([0x00, 0x03, 0x93], "Apple"),
        ([0x00, 0x05, 0x02], "Apple"),
        ([0x00, 0x17, 0xf2], "Apple"),
        ([0x00, 0x1b, 0x63], "Apple"),
        ([0x28, 0xcf, 0xe9], "Apple"),
        ([0x3c, 0x22, 0xfb], "Apple"),
        ([0xa4, 0x83, 0xe7], "Apple"),
        ([0xf0, 0x18, 0x98], "Apple"),
        ([0x00, 0x1b, 0x21], "Intel"),
        ([0x00, 0x1e, 0x67], "Intel"),
        ([0x3c, 0xfd, 0xfe], "Intel"),
        ([0x8c, 0x8d, 0x28], "Intel"),
        ([0xb8, 0x27, 0xeb], "Raspberry Pi"),
        ([0xdc, 0xa6, 0x32], "Raspberry Pi"),
        ([0xe4, 0x5f, 0x01], "Raspberry Pi"),
        ([0x2c, 0xcf, 0x67], "Raspberry Pi"),
        ([0x00, 0x0c, 0x29], "VMware"),
        ([0x00, 0x50, 0x56], "VMware"),
        ([0x08, 0x00, 0x27], "VirtualBox"),
        ([0x52, 0x54, 0x00], "QEMU/KVM"),
        ([0x00, 0x15, 0x5d], "Microsoft Hyper-V"),
        ([0x00, 0x16, 0x3e], "Xen"),
        ([0x00, 0x00, 0x0c], "Cisco"),
        ([0x00, 0x1a, 0x2b], "Cisco"),
        ([0x04, 0x18, 0xd6], "Ubiquiti"),
        ([0x18, 0xe8, 0x29], "Ubiquiti"),
        ([0x24, 0x5a, 0x4c], "Ubiquiti"),
        ([0x74, 0x83, 0xc2], "Ubiquiti"),
        ([0xf0, 0x9f, 0xc2], "Ubiquiti"),
        ([0x00, 0x09, 0x5b], "Netgear"),
        ([0x20, 0x4e, 0x7f], "Netgear"),
        ([0x50, 0xc7, 0xbf], "TP-Link"),
        ([0x98, 0xda, 0xc4], "TP-Link"),
        ([0x04, 0xd4, 0xc4], "ASUSTek"),
        ([0x2c, 0xfd, 0xa1], "ASUSTek"),
        ([0x00, 0xe0, 0x4c], "Realtek"),
        ([0x52, 0x54, 0x4c], "Realtek"),
        ([0x4c, 0x49, 0x68], "Network Hardware (IEEE Registered)"),
        ([0x18, 0xfd, 0x74], "MikroTik"),
        ([0x48, 0xa9, 0x8a], "MikroTik"),
        ([0xcc, 0x2d, 0xe0], "MikroTik"),
        ([0x2c, 0x7b, 0xa0], "Intel / Wi-Fi Client"),
        ([0x00, 0x11, 0x32], "Synology"),
    ];

    TABLE
        .iter()
        .find(|(prefix, _)| *prefix == oui)
        .map(|(_, name)| *name)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DeviceStatus {
    Online,
    Offline,
    Unknown,
}

impl fmt::Display for DeviceStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Online => write!(f, "Online"),
            Self::Offline => write!(f, "Offline"),
            Self::Unknown => write!(f, "Unknown"),
        }
    }
}

/// A discovered LAN host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Device {
    pub ip: Ipv4Addr,
    pub mac: Option<MacAddr>,
    pub vendor: Option<String>,
    pub hostname: Option<String>,
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
    pub status: DeviceStatus,
    pub is_gateway: bool,
    pub interface: String,
}

impl Device {
    pub fn display_mac(&self) -> String {
        self.mac
            .map(|m| m.to_string())
            .unwrap_or_else(|| "(incomplete)".to_string())
    }

    pub fn display_vendor(&self) -> &str {
        self.vendor.as_deref().unwrap_or("-")
    }

    pub fn display_hostname(&self) -> &str {
        self.hostname.as_deref().unwrap_or("-")
    }
}
