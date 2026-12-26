use serde::{Deserialize, Serialize};

/// Pre-built educational and verification scenarios for the Isolated Research Lab.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LabScenario {
    pub id: &'static str,
    pub title: &'static str,
    pub description: &'static str,
    pub download_limit_bps: u64,
    pub upload_limit_bps: u64,
    pub transfer_bytes: usize,
}

pub fn builtin_scenarios() -> Vec<LabScenario> {
    vec![
        LabScenario {
            id: "cap-1mbps",
            title: "1 Mbps Token-Bucket Cap",
            description: "Compares unshaped loopback TCP throughput against a 1 Mbps token-bucket cap (128 KB transfer).",
            download_limit_bps: 1_000_000,
            upload_limit_bps: 500_000,
            transfer_bytes: 128 * 1024,
        },
        LabScenario {
            id: "cap-512kbps",
            title: "512 Kbps Constrained Link",
            description: "Demonstrates tight bandwidth throttling at 512 Kbps (96 KB transfer) to observe pacing latency.",
            download_limit_bps: 512_000,
            upload_limit_bps: 256_000,
            transfer_bytes: 96 * 1024,
        },
        LabScenario {
            id: "cap-2mbps",
            title: "2 Mbps Asymmetric Policy",
            description: "Tests 2 Mbps download / 256 Kbps upload policy validation and real loopback measurement (256 KB transfer).",
            download_limit_bps: 2_000_000,
            upload_limit_bps: 256_000,
            transfer_bytes: 256 * 1024,
        },
    ]
}
