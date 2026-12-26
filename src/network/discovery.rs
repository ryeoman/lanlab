use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

#[cfg(target_os = "macos")]
use std::process::Command;

use chrono::{DateTime, Utc};
use tokio::net::UdpSocket;

use crate::error::{LanlabError, Result};
use crate::network::arp::ArpEntry;
use crate::network::device::{Device, DeviceStatus};
use crate::network::gateway::GatewayInfo;
use crate::network::interface::{Ipv4Subnet, NetworkInterfaceInfo};

/// Summary of an opt-in active subnet discovery sweep.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SweepReport {
    pub subnet: Ipv4Subnet,
    pub probed_hosts: usize,
    pub duration_ms: u128,
}

/// Opt-in, unprivileged active subnet sweep.
/// Sends a 1-byte UDP datagram to each target IP on port 33434 to trigger OS kernel ARP resolution
/// even for hosts that drop ICMP `ping`. Never requires root.
pub async fn active_subnet_sweep(subnet: Ipv4Subnet, local_ip: Option<Ipv4Addr>) -> SweepReport {
    let start = Instant::now();
    let targets = subnet.sweep_targets(local_ip, 1024);
    let probed_hosts = targets.len();

    if let Ok(socket) = UdpSocket::bind("0.0.0.0:0").await {
        for (idx, ip) in targets.into_iter().enumerate() {
            let dest = SocketAddr::new(IpAddr::V4(ip), 33434);
            let _ = socket.send_to(&[0u8; 1], dest).await;
            if idx % 32 == 31 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        }
        // Give LAN peers a brief window to return ARP replies into the OS cache.
        tokio::time::sleep(Duration::from_millis(300)).await;
    }

    SweepReport {
        subnet,
        probed_hosts,
        duration_ms: start.elapsed().as_millis(),
    }
}

/// Merge OS ARP entries, active interface, gateway info, and prior known devices into an updated device list.
/// Never marks a device Offline merely because ICMP does not respond.
pub fn merge_discovered_devices(
    arp_entries: &[ArpEntry],
    active_iface: Option<&NetworkInterfaceInfo>,
    gateway: &GatewayInfo,
    existing: &[Device],
    enable_vendor_lookup: bool,
    stale_after_seconds: u64,
) -> Vec<Device> {
    let now = Utc::now();
    let mut by_ip: HashMap<Ipv4Addr, Device> =
        existing.iter().cloned().map(|d| (d.ip, d)).collect();

    // Ensure local host interface appears if it has an IPv4 address.
    if let Some(iface) = active_iface {
        if let Some(local_ip) = iface.ipv4 {
            let entry = by_ip.entry(local_ip).or_insert_with(|| Device {
                ip: local_ip,
                mac: iface.mac,
                vendor: if enable_vendor_lookup {
                    iface
                        .mac
                        .and_then(|m| m.lookup_vendor().map(str::to_string))
                } else {
                    None
                },
                hostname: Some("localhost (this machine)".to_string()),
                first_seen: now,
                last_seen: now,
                status: DeviceStatus::Online,
                is_gateway: false,
                interface: iface.name.clone(),
            });
            entry.last_seen = now;
            entry.status = DeviceStatus::Online;
            if entry.mac.is_none() {
                entry.mac = iface.mac;
            }
        }
    }

    let filter_iface = active_iface.map(|i| i.name.as_str());

    for arp in arp_entries {
        if let Some(target_iface) = filter_iface {
            if arp.interface != "unknown" && arp.interface != target_iface {
                continue;
            }
        }
        // Skip multicast/broadcast addresses in ARP table.
        if arp.ip.is_multicast() || arp.ip.is_broadcast() {
            continue;
        }
        if let Some(subnet) = active_iface.and_then(|i| i.ipv4_subnet) {
            if arp.ip == subnet.broadcast() {
                continue;
            }
        }

        let is_gw = gateway.gateway_ip == Some(arp.ip);
        let status = if arp.incomplete || arp.mac.is_none() {
            DeviceStatus::Unknown
        } else {
            DeviceStatus::Online
        };
        let vendor = if enable_vendor_lookup {
            arp.mac.and_then(|m| m.lookup_vendor().map(str::to_string))
        } else {
            None
        };

        by_ip
            .entry(arp.ip)
            .and_modify(|dev| {
                if arp.mac.is_some() {
                    dev.mac = arp.mac;
                    if dev.vendor.is_none() {
                        dev.vendor = vendor.clone();
                    }
                }
                dev.last_seen = now;
                dev.status = status;
                dev.is_gateway = is_gw;
                dev.interface = arp.interface.clone();
            })
            .or_insert_with(|| Device {
                ip: arp.ip,
                mac: arp.mac,
                vendor,
                hostname: None,
                first_seen: now,
                last_seen: now,
                status,
                is_gateway: is_gw,
                interface: arp.interface.clone(),
            });
    }

    // Age out devices that haven't been seen in any passive/ARP observation past stale_after_seconds.
    let stale_cutoff = chrono::Duration::seconds(stale_after_seconds as i64);
    for dev in by_ip.values_mut() {
        if now.signed_duration_since(dev.last_seen) > stale_cutoff {
            dev.status = DeviceStatus::Offline;
        }
    }

    let mut result: Vec<Device> = by_ip.into_values().collect();
    result.sort_by_key(|d| d.ip);
    result
}

/// Best-effort reverse DNS hostname lookup with a short timeout.
pub async fn resolve_hostnames(devices: &mut [Device], timeout: Duration) {
    for dev in devices.iter_mut() {
        if dev.hostname.is_some() {
            continue;
        }
        let ip = IpAddr::V4(dev.ip);
        let handle = tokio::task::spawn_blocking(move || reverse_dns_lookup(ip));
        if let Ok(Ok(Some(name))) = tokio::time::timeout(timeout, handle).await {
            dev.hostname = Some(name);
        }
    }
}

fn reverse_dns_lookup(ip: IpAddr) -> Option<String> {
    // Use `host` or `dscacheutil` / `getent` without blocking indefinitely.
    #[cfg(target_os = "macos")]
    {
        if let Ok(output) = Command::new("host")
            .args(["-W", "1", &ip.to_string()])
            .output()
        {
            if output.status.success() {
                let s = String::from_utf8_lossy(&output.stdout);
                if let Some((_, rhs)) = s.split_once("domain name pointer ") {
                    let name = rhs.trim().trim_end_matches('.');
                    if !name.is_empty() {
                        return Some(name.to_string());
                    }
                }
            }
        }
        None
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = ip;
        None
    }
}

/// Export discovered devices as pretty-printed JSON.
pub fn export_devices_json(devices: &[Device]) -> Result<String> {
    serde_json::to_string_pretty(devices)
        .map_err(|e| LanlabError::Serialization(format!("JSON export failed: {e}")))
}

/// Export discovered devices as CSV.
pub fn export_devices_csv(devices: &[Device]) -> String {
    let mut out =
        String::from("ip,mac,vendor,hostname,status,is_gateway,interface,first_seen,last_seen\n");
    for d in devices {
        let vendor = escape_csv(d.vendor.as_deref().unwrap_or(""));
        let host = escape_csv(d.hostname.as_deref().unwrap_or(""));
        out.push_str(&format!(
            "{},{},{},{},{},{},{},{},{}\n",
            d.ip,
            d.display_mac(),
            vendor,
            host,
            d.status,
            d.is_gateway,
            escape_csv(&d.interface),
            format_ts(d.first_seen),
            format_ts(d.last_seen),
        ));
    }
    out
}

fn escape_csv(val: &str) -> String {
    if val.contains(',') || val.contains('"') || val.contains('\n') {
        format!("\"{}\"", val.replace('"', "\"\""))
    } else {
        val.to_string()
    }
}

fn format_ts(ts: DateTime<Utc>) -> String {
    ts.to_rfc3339()
}
