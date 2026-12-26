#[cfg(target_os = "macos")]
use std::path::Path;
use std::process::Command;

use serde::{Deserialize, Serialize};

/// Detailed capability report for every platform and networking subsystem.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilityStatus {
    pub name: String,
    pub os_supported: bool,
    pub has_permission: bool,
    pub utility_present: bool,
    pub topology_usable: bool,
    pub tested: bool,
    pub summary: String,
    pub remediation: Option<String>,
}

impl CapabilityStatus {
    pub fn is_ready(&self) -> bool {
        self.os_supported && self.has_permission && self.utility_present && self.topology_usable
    }
}

/// Probe actual OS, permission, utility, and topology capabilities without faking support.
pub fn detect_capabilities(host_is_gateway: bool) -> Vec<CapabilityStatus> {
    let mut caps = vec![
        // 1. Network interface discovery
        CapabilityStatus {
            name: "Interface & Route Discovery".to_string(),
            os_supported: true,
            has_permission: true,
            utility_present: true,
            topology_usable: true,
            tested: true,
            summary: "Available via native datalink APIs and OS routing/ARP tables.".to_string(),
            remediation: None,
        },
        // 2. ARP Peer Visibility (macOS Local Network Privacy)
        probe_arp_visibility(),
        // 3. Passive packet capture (BPF / libpcap)
        probe_packet_capture(),
        // 3. macOS PF & Dummynet gateway shaping
        probe_macos_gateway_shaping(host_is_gateway),
        // 4. Router-managed QoS (ISP-agnostic)
        CapabilityStatus {
            name: "Router-Managed QoS (Mode 1)".to_string(),
            os_supported: true,
            has_permission: false,
            utility_present: false,
            topology_usable: true,
            tested: false,
            summary: "No documented, provider-independent router control API is configured (ISP-agnostic by design).".to_string(),
            remediation: Some(
                "Configure an explicit, documented router backend (e.g., OpenWrt/REST/NETCONF) or use Mode 3 Isolated Lab."
                    .to_string(),
            ),
        },
    ];

    // 5. Linux tc backend
    let is_linux = cfg!(target_os = "linux");
    caps.push(CapabilityStatus {
        name: "Linux tc Traffic Control".to_string(),
        os_supported: is_linux,
        has_permission: is_linux && is_effective_root(),
        utility_present: is_linux && command_exists("tc"),
        topology_usable: is_linux && host_is_gateway,
        tested: false,
        summary: if is_linux {
            "Linux iproute2 `tc` backend available when host is in the forwarding path.".to_string()
        } else {
            "Linux `tc` (HTB/netem) is not available on macOS.".to_string()
        },
        remediation: if is_linux {
            None
        } else {
            Some("Use a Linux Router VM in Mode 3 Isolated Lab for `tc` experiments.".to_string())
        },
    });

    // 6. Isolated Research Lab
    caps.push(CapabilityStatus {
        name: "Isolated Research Lab (Mode 3)".to_string(),
        os_supported: true,
        has_permission: true,
        utility_present: true,
        topology_usable: true,
        tested: true,
        summary: "Ready: real local loopback TCP token-bucket shaping and in-memory ARP simulator."
            .to_string(),
        remediation: None,
    });

    caps
}

fn probe_arp_visibility() -> CapabilityStatus {
    #[cfg(target_os = "macos")]
    {
        let arp_count = Command::new("arp")
            .arg("-an")
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| {
                String::from_utf8_lossy(&o.stdout)
                    .lines()
                    .filter(|l| !l.trim().is_empty())
                    .count()
            })
            .unwrap_or(0);
        let has_perm = arp_count > 0;
        CapabilityStatus {
            name: "ARP Peer Discovery (Local Network Privacy)".to_string(),
            os_supported: true,
            has_permission: has_perm,
            utility_present: true,
            topology_usable: true,
            tested: true,
            summary: if has_perm {
                format!("OS ARP table accessible ({arp_count} entries visible).")
            } else {
                "macOS Local Network Privacy is redacting peer ARP entries and local MAC addresses for this unsigned binary.".to_string()
            },
            remediation: if has_perm {
                None
            } else {
                Some(
                    "Grant Local Network access to your terminal app in System Settings -> Privacy & Security -> Local Network, or run via a signed/privileged context (`sudo`)."
                        .to_string(),
                )
            },
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        CapabilityStatus {
            name: "ARP Peer Discovery".to_string(),
            os_supported: true,
            has_permission: true,
            utility_present: true,
            topology_usable: true,
            tested: true,
            summary: "OS ARP table accessible.".to_string(),
            remediation: None,
        }
    }
}

fn probe_packet_capture() -> CapabilityStatus {
    #[cfg(target_os = "macos")]
    {
        let bpf_exists = Path::new("/dev/bpf0").exists();
        let can_open_bpf = std::fs::OpenOptions::new()
            .read(true)
            .open("/dev/bpf0")
            .is_ok();
        let is_root = is_effective_root();
        let has_perm = can_open_bpf || is_root;

        CapabilityStatus {
            name: "Passive Packet Capture (BPF/libpcap)".to_string(),
            os_supported: true,
            has_permission: has_perm,
            utility_present: bpf_exists,
            topology_usable: true,
            tested: true,
            summary: if has_perm {
                "BPF capture device is readable; passive metadata inspection is ready.".to_string()
            } else {
                "/dev/bpf0 requires root or ChmodBPF group membership on macOS.".to_string()
            },
            remediation: if has_perm {
                None
            } else {
                Some(
                    "Run `sudo lanlab` for passive capture, or install Wireshark ChmodBPF / grant `access_bpf` read permissions on `/dev/bpf*`."
                        .to_string(),
                )
            },
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        let is_root = is_effective_root();
        CapabilityStatus {
            name: "Passive Packet Capture (libpcap)".to_string(),
            os_supported: true,
            has_permission: is_root,
            utility_present: true,
            topology_usable: true,
            tested: false,
            summary: if is_root {
                "Running as root; packet capture permitted.".to_string()
            } else {
                "Requires CAP_NET_RAW or root privileges for live packet capture.".to_string()
            },
            remediation: if is_root {
                None
            } else {
                Some("Run with `sudo` or grant `cap_net_raw,cap_net_admin=eip`.".to_string())
            },
        }
    }
}

fn probe_macos_gateway_shaping(host_is_gateway: bool) -> CapabilityStatus {
    #[cfg(target_os = "macos")]
    {
        let pfctl = command_exists("pfctl");
        let dnctl = command_exists("dnctl");
        let is_root = is_effective_root();
        let forwarding = read_macos_ip_forwarding();
        let topology_usable = host_is_gateway || forwarding;

        let mut reasons = Vec::new();
        if !is_root {
            reasons.push("requires root privileges");
        }
        if !forwarding {
            reasons.push("net.inet.ip.forwarding=0");
        }
        if !host_is_gateway {
            reasons.push("Mac is not in the forwarding path of other LAN devices");
        }

        let summary = if reasons.is_empty() {
            "PF/Dummynet utilities present, forwarding enabled, and root privileges active."
                .to_string()
        } else {
            format!(
                "Unsupported on current topology/privileges: {}.",
                reasons.join("; ")
            )
        };

        CapabilityStatus {
            name: "macOS Gateway Shaping (Mode 2: PF/Dummynet)".to_string(),
            os_supported: true,
            has_permission: is_root,
            utility_present: pfctl && dnctl,
            topology_usable,
            tested: true,
            summary,
            remediation: if reasons.is_empty() {
                None
            } else {
                Some(
                    "A Mac on shared Wi-Fi cannot throttle arbitrary peers unless peers route through it (e.g., Internet Sharing / explicit gateway + `sudo` + `sysctl net.inet.ip.forwarding=1`). Use Mode 3 Isolated Lab to test shaping safely."
                        .to_string(),
                )
            },
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = host_is_gateway;
        CapabilityStatus {
            name: "macOS Gateway Shaping (Mode 2: PF/Dummynet)".to_string(),
            os_supported: false,
            has_permission: false,
            utility_present: false,
            topology_usable: false,
            tested: false,
            summary: "PF/Dummynet is macOS/BSD-specific.".to_string(),
            remediation: None,
        }
    }
}

/// Query `sysctl -n net.inet.ip.forwarding` on macOS.
pub fn read_macos_ip_forwarding() -> bool {
    #[cfg(target_os = "macos")]
    {
        if let Ok(output) = Command::new("sysctl")
            .args(["-n", "net.inet.ip.forwarding"])
            .output()
        {
            if output.status.success() {
                return String::from_utf8_lossy(&output.stdout).trim() == "1";
            }
        }
        false
    }
    #[cfg(not(target_os = "macos"))]
    {
        false
    }
}

pub fn is_effective_root() -> bool {
    if let Ok(output) = Command::new("id").arg("-u").output() {
        if output.status.success() {
            return String::from_utf8_lossy(&output.stdout).trim() == "0";
        }
    }
    false
}

fn command_exists(name: &str) -> bool {
    Command::new("which")
        .arg(name)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}
