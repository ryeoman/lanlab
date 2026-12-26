use std::net::{IpAddr, Ipv4Addr};
#[cfg(target_os = "macos")]
use std::process::Command;

use serde::{Deserialize, Serialize};

use crate::network::device::MacAddr;

/// ISP-agnostic default gateway and DNS resolver summary discovered from the OS.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GatewayInfo {
    pub gateway_ip: Option<Ipv4Addr>,
    pub gateway_mac: Option<MacAddr>,
    pub interface: Option<String>,
    pub dns_servers: Vec<IpAddr>,
}

/// Discover default gateway, egress interface, and configured DNS servers from the OS.
pub fn discover_gateway_and_dns() -> GatewayInfo {
    let (gateway_ip, interface) = discover_default_route();
    let dns_servers = discover_dns_servers();

    GatewayInfo {
        gateway_ip,
        gateway_mac: None,
        interface,
        dns_servers,
    }
}

#[cfg(target_os = "macos")]
fn discover_default_route() -> (Option<Ipv4Addr>, Option<String>) {
    let Ok(output) = Command::new("route")
        .args(["-n", "get", "default"])
        .output()
    else {
        return (None, None);
    };
    if !output.status.success() {
        return (None, None);
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    parse_macos_route_output(&stdout)
}

#[cfg(target_os = "linux")]
fn discover_default_route() -> (Option<Ipv4Addr>, Option<String>) {
    let Ok(contents) = std::fs::read_to_string("/proc/net/route") else {
        return (None, None);
    };
    parse_linux_proc_route(&contents)
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn discover_default_route() -> (Option<Ipv4Addr>, Option<String>) {
    (None, None)
}

#[cfg(target_os = "macos")]
fn discover_dns_servers() -> Vec<IpAddr> {
    if let Ok(output) = Command::new("scutil").arg("--dns").output() {
        if output.status.success() {
            let stdout = String::from_utf8_lossy(&output.stdout);
            let parsed = parse_macos_scutil_dns(&stdout);
            if !parsed.is_empty() {
                return parsed;
            }
        }
    }
    std::fs::read_to_string("/etc/resolv.conf")
        .map(|s| parse_resolv_conf(&s))
        .unwrap_or_default()
}

#[cfg(not(target_os = "macos"))]
fn discover_dns_servers() -> Vec<IpAddr> {
    std::fs::read_to_string("/etc/resolv.conf")
        .map(|s| parse_resolv_conf(&s))
        .unwrap_or_default()
}

/// Parse macOS `route -n get default` output into `(gateway_ip, interface)`.
pub fn parse_macos_route_output(output: &str) -> (Option<Ipv4Addr>, Option<String>) {
    let mut gateway = None;
    let mut iface = None;

    for line in output.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("gateway:") {
            gateway = rest.trim().parse::<Ipv4Addr>().ok();
        } else if let Some(rest) = trimmed.strip_prefix("interface:") {
            let val = rest.trim();
            if !val.is_empty() {
                iface = Some(val.to_string());
            }
        }
    }
    (gateway, iface)
}

/// Parse macOS `scutil --dns` output for primary reachable nameservers.
pub fn parse_macos_scutil_dns(output: &str) -> Vec<IpAddr> {
    let mut servers = Vec::new();
    let mut in_resolver = false;
    let mut is_mdns_or_link_local = false;

    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("resolver #") {
            in_resolver = true;
            is_mdns_or_link_local = false;
            continue;
        }
        if !in_resolver {
            continue;
        }
        if trimmed.starts_with("options") && trimmed.contains("mdns") {
            is_mdns_or_link_local = true;
            continue;
        }
        if is_mdns_or_link_local {
            continue;
        }
        if let Some(pos) = trimmed.find("nameserver[") {
            if let Some((_, rhs)) = trimmed[pos..].split_once(':') {
                if let Ok(ip) = rhs.trim().parse::<IpAddr>() {
                    if !servers.contains(&ip) {
                        servers.push(ip);
                    }
                }
            }
        }
    }
    servers
}

/// Parse Linux `/proc/net/route` for the default route (`Destination == 00000000`).
pub fn parse_linux_proc_route(contents: &str) -> (Option<Ipv4Addr>, Option<String>) {
    for line in contents.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 3 {
            continue;
        }
        if cols[1] == "00000000" {
            if let Ok(raw) = u32::from_str_radix(cols[2], 16) {
                // /proc/net/route stores little-endian hex on x86/ARM little-endian hosts.
                let ip = Ipv4Addr::from(u32::from_be(raw.to_be()));
                let bytes = raw.to_le_bytes();
                let _ = ip;
                let gw = Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]);
                return (Some(gw), Some(cols[0].to_string()));
            }
        }
    }
    (None, None)
}

/// Parse POSIX `/etc/resolv.conf` `nameserver` lines.
pub fn parse_resolv_conf(contents: &str) -> Vec<IpAddr> {
    let mut servers = Vec::new();
    for line in contents.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('#') || trimmed.is_empty() {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        if parts.next() == Some("nameserver") {
            if let Some(addr) = parts.next() {
                if let Ok(ip) = addr.parse::<IpAddr>() {
                    if !servers.contains(&ip) {
                        servers.push(ip);
                    }
                }
            }
        }
    }
    servers
}
