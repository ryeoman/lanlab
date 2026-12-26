use std::net::Ipv4Addr;

use serde::{Deserialize, Serialize};

use crate::network::device::Device;
use crate::network::gateway::GatewayInfo;
use crate::network::interface::{Ipv4Subnet, NetworkInterfaceInfo};

/// ISP-agnostic LAN topology model representing the local host's actual network position.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LanTopology {
    pub interface_name: String,
    pub local_ip: Option<Ipv4Addr>,
    pub subnet: Option<Ipv4Subnet>,
    pub gateway_ip: Option<Ipv4Addr>,
    pub peer_count: usize,
    pub host_is_gateway: bool,
    pub forwarding_note: String,
}

impl LanTopology {
    pub fn build(
        active_iface: Option<&NetworkInterfaceInfo>,
        gateway: &GatewayInfo,
        devices: &[Device],
        ip_forwarding_enabled: bool,
    ) -> Self {
        let interface_name = active_iface
            .map(|i| i.name.clone())
            .unwrap_or_else(|| "none".to_string());
        let local_ip = active_iface.and_then(|i| i.ipv4);
        let subnet = active_iface.and_then(|i| i.ipv4_subnet);
        let gateway_ip = gateway.gateway_ip;
        let host_is_gateway = local_ip.is_some() && local_ip == gateway_ip;

        let peer_count = devices
            .iter()
            .filter(|d| Some(d.ip) != local_ip && Some(d.ip) != gateway_ip)
            .count();

        let forwarding_note = if host_is_gateway {
            "This host is configured as the default gateway.".to_string()
        } else if ip_forwarding_enabled {
            "IP forwarding is enabled, but peer devices must explicitly route through this host to be shaped."
                .to_string()
        } else {
            "Standard LAN client topology: peer traffic flows directly between peers and the default gateway, not through this Mac."
                .to_string()
        };

        Self {
            interface_name,
            local_ip,
            subnet,
            gateway_ip,
            peer_count,
            host_is_gateway,
            forwarding_note,
        }
    }

    /// Render a concise ASCII topology diagram for the TUI and CLI diagnostics.
    pub fn ascii_diagram(&self) -> Vec<String> {
        let gw = self
            .gateway_ip
            .map(|ip| ip.to_string())
            .unwrap_or_else(|| "unknown".to_string());
        let local = self
            .local_ip
            .map(|ip| ip.to_string())
            .unwrap_or_else(|| "unknown".to_string());
        let net = self
            .subnet
            .map(|s| s.to_string())
            .unwrap_or_else(|| "unknown".to_string());

        vec![
            "       [ Upstream Network ]".to_string(),
            "                |".to_string(),
            format!("      [ Default Gateway: {gw} ]"),
            "                |".to_string(),
            format!(
                "      +--- LAN Subnet: {net} ({}) ---+",
                self.interface_name
            ),
            "      |                                   |".to_string(),
            format!(
                "  [ This Host: {local} ]          [ {} LAN Peers ]",
                self.peer_count
            ),
        ]
    }
}
