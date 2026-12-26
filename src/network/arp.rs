use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::net::Ipv4Addr;
#[cfg(target_os = "macos")]
use std::process::Command;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::network::device::MacAddr;

/// A single entry in the host's ARP cache.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArpEntry {
    pub ip: Ipv4Addr,
    pub mac: Option<MacAddr>,
    pub interface: String,
    pub incomplete: bool,
    pub observed_at: DateTime<Utc>,
}

/// Observed ARP activity event (from OS ARP table polling or passive packet capture).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArpEvent {
    pub timestamp: DateTime<Utc>,
    pub kind: ArpEventKind,
    pub sender_ip: Ipv4Addr,
    pub sender_mac: Option<MacAddr>,
    pub target_ip: Option<Ipv4Addr>,
    pub detail: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ArpEventKind {
    TableObserved,
    Request,
    Reply,
}

impl fmt::Display for ArpEventKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TableObserved => write!(f, "ARP Cache"),
            Self::Request => write!(f, "ARP Request"),
            Self::Reply => write!(f, "ARP Reply"),
        }
    }
}

/// Detected ARP anomaly for educational and defensive inspection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArpAnomaly {
    pub detected_at: DateTime<Utc>,
    pub kind: ArpAnomalyKind,
    pub ip: Ipv4Addr,
    pub previous_mac: Option<MacAddr>,
    pub new_mac: MacAddr,
    pub explanation: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ArpAnomalyKind {
    DuplicateIpDifferentMac,
    GatewayMacChanged,
    RapidMappingFlip,
}

impl fmt::Display for ArpAnomalyKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DuplicateIpDifferentMac => write!(f, "Duplicate IP / MAC Change"),
            Self::GatewayMacChanged => write!(f, "Gateway MAC Changed"),
            Self::RapidMappingFlip => write!(f, "Rapid MAC Flip"),
        }
    }
}

/// Passive ARP state tracker and anomaly detector.
#[derive(Debug, Default)]
pub struct ArpMonitor {
    known_mappings: HashMap<Ipv4Addr, MacAddr>,
    change_counts: HashMap<Ipv4Addr, usize>,
    pub events: VecDeque<ArpEvent>,
    pub anomalies: VecDeque<ArpAnomaly>,
    max_history: usize,
}

impl ArpMonitor {
    pub fn new(max_history: usize) -> Self {
        Self {
            known_mappings: HashMap::new(),
            change_counts: HashMap::new(),
            events: VecDeque::with_capacity(max_history),
            anomalies: VecDeque::with_capacity(max_history),
            max_history: max_history.max(16),
        }
    }

    /// Record an observed IP -> MAC mapping and flag any suspicious changes.
    pub fn observe(
        &mut self,
        ip: Ipv4Addr,
        mac: MacAddr,
        kind: ArpEventKind,
        gateway_ip: Option<Ipv4Addr>,
        target_ip: Option<Ipv4Addr>,
    ) {
        let now = Utc::now();
        self.push_event(ArpEvent {
            timestamp: now,
            kind,
            sender_ip: ip,
            sender_mac: Some(mac),
            target_ip,
            detail: format!("{ip} -> {mac}"),
        });

        if let Some(&prev_mac) = self.known_mappings.get(&ip) {
            if prev_mac != mac {
                let count = self.change_counts.entry(ip).or_insert(0);
                *count += 1;

                let anomaly_kind = if gateway_ip == Some(ip) {
                    ArpAnomalyKind::GatewayMacChanged
                } else if *count >= 3 {
                    ArpAnomalyKind::RapidMappingFlip
                } else {
                    ArpAnomalyKind::DuplicateIpDifferentMac
                };

                let explanation = match anomaly_kind {
                    ArpAnomalyKind::GatewayMacChanged => format!(
                        "Default gateway {ip} changed MAC from {prev_mac} to {mac}. Could indicate failover, router replacement, or ARP spoofing."
                    ),
                    ArpAnomalyKind::RapidMappingFlip => format!(
                        "IP {ip} flipped MACs {count} times ({prev_mac} -> {mac}). Check for IP conflict or active ARP spoofing."
                    ),
                    ArpAnomalyKind::DuplicateIpDifferentMac => format!(
                        "IP {ip} was previously mapped to {prev_mac}, now observed at {mac}."
                    ),
                };

                self.push_anomaly(ArpAnomaly {
                    detected_at: now,
                    kind: anomaly_kind,
                    ip,
                    previous_mac: Some(prev_mac),
                    new_mac: mac,
                    explanation,
                });
                self.known_mappings.insert(ip, mac);
            }
        } else {
            self.known_mappings.insert(ip, mac);
        }
    }

    pub fn ingest_table(&mut self, entries: &[ArpEntry], gateway_ip: Option<Ipv4Addr>) {
        for entry in entries {
            if let Some(mac) = entry.mac {
                self.observe(entry.ip, mac, ArpEventKind::TableObserved, gateway_ip, None);
            }
        }
    }

    fn push_event(&mut self, ev: ArpEvent) {
        if self.events.len() >= self.max_history {
            self.events.pop_front();
        }
        self.events.push_back(ev);
    }

    fn push_anomaly(&mut self, anomaly: ArpAnomaly) {
        if self.anomalies.len() >= self.max_history {
            self.anomalies.pop_front();
        }
        self.anomalies.push_back(anomaly);
    }

    pub fn known_mappings(&self) -> &HashMap<Ipv4Addr, MacAddr> {
        &self.known_mappings
    }
}

/// Read the OS ARP table.
pub fn read_system_arp_table() -> Vec<ArpEntry> {
    #[cfg(target_os = "macos")]
    {
        if let Ok(output) = Command::new("arp").arg("-an").output() {
            if output.status.success() {
                let stdout = String::from_utf8_lossy(&output.stdout);
                return parse_macos_arp_an(&stdout);
            }
        }
        Vec::new()
    }
    #[cfg(target_os = "linux")]
    {
        if let Ok(contents) = std::fs::read_to_string("/proc/net/arp") {
            return parse_linux_proc_arp(&contents);
        }
        Vec::new()
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        Vec::new()
    }
}

/// Parse macOS `arp -an` output.
/// Example lines:
/// `? (10.15.130.1) at 4c:49:68:81:f3:b9 on en0 ifscope [ethernet]`
/// `? (10.15.130.18) at (incomplete) on en0 ifscope [ethernet]`
/// `? (10.15.130.28) at a:57:a9:18:91:8c on en0 ifscope [ethernet]`
pub fn parse_macos_arp_an(output: &str) -> Vec<ArpEntry> {
    let now = Utc::now();
    let mut entries = Vec::new();

    for line in output.lines() {
        let Some(open_paren) = line.find('(') else {
            continue;
        };
        let Some(close_paren) = line[open_paren..].find(')') else {
            continue;
        };
        let ip_str = &line[open_paren + 1..open_paren + close_paren];
        let Ok(ip) = ip_str.parse::<Ipv4Addr>() else {
            continue;
        };

        let after_paren = &line[open_paren + close_paren + 1..];
        let Some((_, after_at)) = after_paren.split_once(" at ") else {
            continue;
        };
        let tokens: Vec<&str> = after_at.split_whitespace().collect();
        if tokens.is_empty() {
            continue;
        }

        let (mac, incomplete) = if tokens[0] == "(incomplete)" {
            (None, true)
        } else {
            match MacAddr::parse(tokens[0]) {
                Ok(m) => (Some(m), false),
                Err(_) => continue,
            }
        };

        let interface = tokens
            .windows(2)
            .find(|w| w[0] == "on")
            .map(|w| w[1].to_string())
            .unwrap_or_else(|| "unknown".to_string());

        entries.push(ArpEntry {
            ip,
            mac,
            interface,
            incomplete,
            observed_at: now,
        });
    }

    entries
}

/// Parse Linux `/proc/net/arp` table.
pub fn parse_linux_proc_arp(contents: &str) -> Vec<ArpEntry> {
    let now = Utc::now();
    let mut entries = Vec::new();

    for line in contents.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 6 {
            continue;
        }
        let Ok(ip) = cols[0].parse::<Ipv4Addr>() else {
            continue;
        };
        let mac_str = cols[3];
        let incomplete = cols[2] == "0x0" || mac_str == "00:00:00:00:00:00";
        let mac = if incomplete {
            None
        } else {
            MacAddr::parse(mac_str).ok()
        };
        entries.push(ArpEntry {
            ip,
            mac,
            interface: cols[5].to_string(),
            incomplete,
            observed_at: now,
        });
    }

    entries
}

/// Safe educational ARP cache simulator for understanding ARP resolution, TTL expiry, and conflicts.
/// Operates entirely in memory; never emits packets onto the network.
#[derive(Debug, Clone)]
pub struct SimulatedArpRecord {
    pub ip: Ipv4Addr,
    pub mac: MacAddr,
    pub ttl_seconds: u64,
}

#[derive(Debug, Default)]
pub struct ArpCacheSimulator {
    pub cache: HashMap<Ipv4Addr, SimulatedArpRecord>,
    pub log: Vec<String>,
}

impl ArpCacheSimulator {
    pub fn new() -> Self {
        Self::default()
    }

    /// Simulate sending an ARP Who-Has request and receiving an ARP Is-At reply.
    pub fn simulate_resolution(&mut self, ip: Ipv4Addr, mac: MacAddr, ttl_seconds: u64) {
        self.log.push(format!(
            "ARP Request (broadcast ff:ff:ff:ff:ff:ff): Who has {ip}? Tell local host"
        ));
        if let Some(existing) = self.cache.get(&ip) {
            if existing.mac != mac {
                self.log.push(format!(
                    "CONFLICT DETECTED: {ip} previously mapped to {}, new reply claims {mac}",
                    existing.mac
                ));
            }
        }
        self.log.push(format!(
            "ARP Reply (unicast): {ip} is at {mac} (TTL={ttl_seconds}s)"
        ));
        self.cache.insert(
            ip,
            SimulatedArpRecord {
                ip,
                mac,
                ttl_seconds,
            },
        );
    }

    /// Advance simulated time by `elapsed_seconds` and expire stale entries.
    pub fn advance_time(&mut self, elapsed_seconds: u64) {
        let mut expired = Vec::new();
        for (ip, rec) in &mut self.cache {
            if rec.ttl_seconds <= elapsed_seconds {
                expired.push(*ip);
            } else {
                rec.ttl_seconds -= elapsed_seconds;
            }
        }
        for ip in expired {
            self.cache.remove(&ip);
            self.log
                .push(format!("ARP Cache Expiry: entry for {ip} aged out"));
        }
    }
}
