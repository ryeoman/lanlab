use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use pnet_datalink::interfaces;
use serde::{Deserialize, Serialize};

use crate::network::device::MacAddr;

/// IPv4 CIDR subnet representation and math utilities.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ipv4Subnet {
    pub network: Ipv4Addr,
    pub prefix_len: u8,
}

impl Ipv4Subnet {
    /// Construct a subnet from an IPv4 address and prefix length (0..=32).
    pub fn from_addr_and_prefix(ip: Ipv4Addr, prefix_len: u8) -> Option<Self> {
        if prefix_len > 32 {
            return None;
        }
        let mask = Self::prefix_to_mask(prefix_len);
        let net_u32 = u32::from(ip) & u32::from(mask);
        Some(Self {
            network: Ipv4Addr::from(net_u32),
            prefix_len,
        })
    }

    /// Construct a subnet from an IPv4 address and netmask.
    pub fn from_addr_and_mask(ip: Ipv4Addr, mask: Ipv4Addr) -> Option<Self> {
        let mask_u32 = u32::from(mask);
        let ones = mask_u32.count_ones() as u8;
        // Verify contiguous mask bits.
        let expected = if ones == 0 { 0 } else { !0u32 << (32 - ones) };
        if mask_u32 != expected {
            return None;
        }
        Self::from_addr_and_prefix(ip, ones)
    }

    pub fn prefix_to_mask(prefix_len: u8) -> Ipv4Addr {
        if prefix_len == 0 {
            Ipv4Addr::new(0, 0, 0, 0)
        } else if prefix_len >= 32 {
            Ipv4Addr::new(255, 255, 255, 255)
        } else {
            Ipv4Addr::from(!0u32 << (32 - prefix_len))
        }
    }

    pub fn netmask(&self) -> Ipv4Addr {
        Self::prefix_to_mask(self.prefix_len)
    }

    pub fn broadcast(&self) -> Ipv4Addr {
        let net = u32::from(self.network);
        let mask = u32::from(self.netmask());
        Ipv4Addr::from(net | !mask)
    }

    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        let mask = u32::from(self.netmask());
        (u32::from(ip) & mask) == u32::from(self.network)
    }

    /// Number of usable host addresses (0 for /32 or /31 edge cases, standard 2^(32-p)-2 otherwise).
    pub fn usable_hosts(&self) -> u64 {
        if self.prefix_len >= 31 {
            return 0;
        }
        let total = 1u64 << (32 - self.prefix_len);
        total.saturating_sub(2)
    }

    /// Generate target IPv4 addresses for an opt-in local subnet sweep.
    /// If the subnet exceeds `max_hosts` (e.g. a `/16`), narrows to the `/24` containing `local_ip`
    /// (or `self.network`) so sweeps remain bounded and safe.
    pub fn sweep_targets(&self, local_ip: Option<Ipv4Addr>, max_hosts: usize) -> Vec<Ipv4Addr> {
        let target_subnet = if self.usable_hosts() <= max_hosts as u64 {
            *self
        } else {
            let anchor = local_ip.unwrap_or(self.network);
            match Self::from_addr_and_prefix(anchor, 24) {
                Some(s) => s,
                None => return Vec::new(),
            }
        };

        if target_subnet.prefix_len >= 31 {
            return Vec::new();
        }

        let start = u32::from(target_subnet.network).saturating_add(1);
        let end = u32::from(target_subnet.broadcast());
        let mut targets = Vec::new();
        for addr_u32 in start..end {
            let ip = Ipv4Addr::from(addr_u32);
            if Some(ip) == local_ip {
                continue;
            }
            targets.push(ip);
        }
        targets
    }
}

impl fmt::Display for Ipv4Subnet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.network, self.prefix_len)
    }
}

/// Discovered host network interface.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkInterfaceInfo {
    pub name: String,
    pub mac: Option<MacAddr>,
    pub ipv4: Option<Ipv4Addr>,
    pub ipv4_subnet: Option<Ipv4Subnet>,
    pub ipv6: Vec<Ipv6Addr>,
    pub is_up: bool,
    pub is_loopback: bool,
    pub is_running: bool,
}

impl NetworkInterfaceInfo {
    pub fn is_active_lan(&self) -> bool {
        self.is_up && !self.is_loopback && self.ipv4.is_some()
    }
}

/// Enumerate all network interfaces on the current host.
pub fn list_interfaces() -> Vec<NetworkInterfaceInfo> {
    interfaces()
        .into_iter()
        .map(|iface| {
            let mac = iface.mac.map(|m| MacAddr::new(m.octets()));
            let mut ipv4 = None;
            let mut ipv4_subnet = None;
            let mut ipv6 = Vec::new();

            for ip_net in &iface.ips {
                match ip_net.ip() {
                    IpAddr::V4(v4) => {
                        if ipv4.is_none() {
                            ipv4 = Some(v4);
                            ipv4_subnet = Ipv4Subnet::from_addr_and_prefix(v4, ip_net.prefix());
                        }
                    }
                    IpAddr::V6(v6) => {
                        ipv6.push(v6);
                    }
                }
            }

            let is_up = iface.is_up();
            let is_loopback = iface.is_loopback();
            let is_running = iface.is_running();

            NetworkInterfaceInfo {
                name: iface.name,
                mac,
                ipv4,
                ipv4_subnet,
                ipv6,
                is_up,
                is_loopback,
                is_running,
            }
        })
        .collect()
}

/// Choose the best active interface, preferring an explicit CLI override or the default-route interface.
pub fn select_active_interface<'a>(
    ifaces: &'a [NetworkInterfaceInfo],
    preferred_name: Option<&str>,
    default_route_iface: Option<&str>,
) -> Option<&'a NetworkInterfaceInfo> {
    if let Some(name) = preferred_name {
        if let Some(found) = ifaces.iter().find(|i| i.name == name) {
            return Some(found);
        }
    }
    if let Some(name) = default_route_iface {
        if let Some(found) = ifaces.iter().find(|i| i.name == name && i.is_active_lan()) {
            return Some(found);
        }
    }
    ifaces
        .iter()
        .find(|i| i.is_active_lan() && i.is_running)
        .or_else(|| ifaces.iter().find(|i| i.is_active_lan()))
        .or_else(|| ifaces.iter().find(|i| !i.is_loopback))
}
