use std::fmt;
use std::net::IpAddr;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::error::{LanlabError, Result};

/// Operating mode for traffic-control policies.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ShapingMode {
    /// Mode 1: Provider-independent, ISP-agnostic router management interface.
    RouterManaged,
    /// Mode 2: Local host acting as an explicit L3 gateway (macOS PF/Dummynet or Linux tc).
    MacOsGateway,
    /// Mode 3: Isolated loopback/VM research lab environment.
    IsolatedLab,
}

impl fmt::Display for ShapingMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RouterManaged => write!(f, "Router-Managed (ISP-Agnostic)"),
            Self::MacOsGateway => write!(f, "macOS Gateway (PF/Dummynet)"),
            Self::IsolatedLab => write!(f, "Isolated Research Lab"),
        }
    }
}

/// Lifecycle state of a traffic-control policy.
/// Never mark a policy Applied or Verified merely because it was saved.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PolicyStatus {
    Configured,
    Validated,
    Applied,
    Verified,
    Unsupported,
}

impl fmt::Display for PolicyStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Configured => write!(f, "Configured"),
            Self::Validated => write!(f, "Validated"),
            Self::Applied => write!(f, "Applied"),
            Self::Verified => write!(f, "Verified"),
            Self::Unsupported => write!(f, "Unsupported"),
        }
    }
}

/// Per-target bandwidth policy.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TrafficPolicy {
    pub id: String,
    pub name: String,
    pub target: IpAddr,
    pub download_limit_bps: u64,
    pub upload_limit_bps: u64,
    pub mode: ShapingMode,
    pub status: PolicyStatus,
    pub created_at: DateTime<Utc>,
    pub verified_download_bps: Option<f64>,
    pub verified_upload_bps: Option<f64>,
    pub notes: String,
}

impl TrafficPolicy {
    pub fn new(
        id: impl Into<String>,
        name: impl Into<String>,
        target: IpAddr,
        download_limit_bps: u64,
        upload_limit_bps: u64,
        mode: ShapingMode,
    ) -> Self {
        Self {
            id: id.into(),
            name: name.into(),
            target,
            download_limit_bps,
            upload_limit_bps,
            mode,
            status: PolicyStatus::Configured,
            created_at: Utc::now(),
            verified_download_bps: None,
            verified_upload_bps: None,
            notes: String::new(),
        }
    }

    /// Validate policy bounds and target address.
    pub fn validate(&mut self) -> Result<()> {
        if self.name.trim().is_empty() {
            return Err(LanlabError::Policy(
                "policy name cannot be empty".to_string(),
            ));
        }
        if self.download_limit_bps == 0 || self.upload_limit_bps == 0 {
            return Err(LanlabError::Policy(
                "download and upload limits must be > 0 bps".to_string(),
            ));
        }
        // Cap at 100 Gbps to catch unit typos.
        const MAX_BPS: u64 = 100_000_000_000;
        if self.download_limit_bps > MAX_BPS || self.upload_limit_bps > MAX_BPS {
            return Err(LanlabError::Policy(
                "bandwidth limit exceeds 100 Gbps sanity ceiling".to_string(),
            ));
        }
        if self.target.is_unspecified() || self.target.is_multicast() {
            return Err(LanlabError::Policy(format!(
                "invalid target IP address '{}'",
                self.target
            )));
        }
        self.status = PolicyStatus::Validated;
        Ok(())
    }
}

/// Parse human-readable rate strings (e.g. `"1 Mbps"`, `"256 Kbps"`, `"500kbps"`, `"1000000"`).
pub fn parse_rate_bps(input: &str) -> Result<u64> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err(LanlabError::Policy("empty rate string".to_string()));
    }

    let split_idx = trimmed
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .unwrap_or(trimmed.len());
    let num_part = trimmed[..split_idx].trim();
    let unit_part = trimmed[split_idx..].trim().to_lowercase();

    let value: f64 = num_part
        .parse()
        .map_err(|_| LanlabError::Policy(format!("invalid numeric rate in '{input}'")))?;
    if value <= 0.0 || !value.is_finite() {
        return Err(LanlabError::Policy(format!(
            "rate must be positive in '{input}'"
        )));
    }

    let multiplier: f64 = match unit_part.as_str() {
        "" | "bps" | "b/s" => 1.0,
        "kbps" | "kb/s" => 1_000.0,
        "mbps" | "mb/s" => 1_000_000.0,
        "gbps" | "gb/s" => 1_000_000_000.0,
        "kibps" => 1_024.0,
        "mibps" => 1_048_576.0,
        other => {
            return Err(LanlabError::Policy(format!(
                "unknown bandwidth unit '{other}' in '{input}'"
            )))
        }
    };

    Ok((value * multiplier).round() as u64)
}

/// Format bits-per-second into a clean human-readable string.
pub fn format_rate_bps(bps: f64) -> String {
    if bps >= 1_000_000_000.0 {
        format!("{:.2} Gbps", bps / 1_000_000_000.0)
    } else if bps >= 1_000_000.0 {
        format!("{:.2} Mbps", bps / 1_000_000.0)
    } else if bps >= 1_000.0 {
        format!("{:.1} Kbps", bps / 1_000.0)
    } else {
        format!("{:.0} bps", bps)
    }
}
