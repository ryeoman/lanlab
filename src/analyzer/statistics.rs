use std::collections::{HashMap, VecDeque};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::analyzer::protocols::{PacketSummary, ProtocolKind};

/// Aggregated passive traffic statistics.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrafficMetrics {
    pub started_at: Option<DateTime<Utc>>,
    pub total_packets: u64,
    pub total_bytes: u64,
    pub protocol_counts: HashMap<ProtocolKind, u64>,
    pub recent_packets: VecDeque<PacketSummary>,
    pub max_recent: usize,
    pub bytes_last_window: u64,
    pub last_rate_bps: f64,
    last_window_at: Option<DateTime<Utc>>,
}

impl Default for TrafficMetrics {
    fn default() -> Self {
        Self::new(500)
    }
}

impl TrafficMetrics {
    pub fn new(max_recent: usize) -> Self {
        Self {
            started_at: None,
            total_packets: 0,
            total_bytes: 0,
            protocol_counts: HashMap::new(),
            recent_packets: VecDeque::with_capacity(max_recent),
            max_recent: max_recent.max(10),
            bytes_last_window: 0,
            last_rate_bps: 0.0,
            last_window_at: None,
        }
    }

    pub fn record(&mut self, pkt: PacketSummary) {
        let now = pkt.timestamp;
        if self.started_at.is_none() {
            self.started_at = Some(now);
            self.last_window_at = Some(now);
        }

        self.total_packets += 1;
        self.total_bytes += pkt.length as u64;
        self.bytes_last_window += pkt.length as u64;
        *self.protocol_counts.entry(pkt.protocol).or_insert(0) += 1;

        if let Some(prev) = self.last_window_at {
            let elapsed_ms = now.signed_duration_since(prev).num_milliseconds();
            if elapsed_ms >= 1000 {
                let secs = (elapsed_ms as f64) / 1000.0;
                self.last_rate_bps = (self.bytes_last_window as f64 * 8.0) / secs;
                self.bytes_last_window = 0;
                self.last_window_at = Some(now);
            }
        }

        if self.recent_packets.len() >= self.max_recent {
            self.recent_packets.pop_front();
        }
        self.recent_packets.push_back(pkt);
    }

    pub fn duration_seconds(&self) -> f64 {
        match self.started_at {
            Some(start) => {
                let ms = Utc::now()
                    .signed_duration_since(start)
                    .num_milliseconds()
                    .max(0);
                (ms as f64) / 1000.0
            }
            None => 0.0,
        }
    }

    pub fn average_bps(&self) -> f64 {
        let secs = self.duration_seconds();
        if secs <= 0.001 {
            0.0
        } else {
            (self.total_bytes as f64 * 8.0) / secs
        }
    }

    pub fn protocol_percentage(&self, kind: ProtocolKind) -> f64 {
        if self.total_packets == 0 {
            return 0.0;
        }
        let count = self.protocol_counts.get(&kind).copied().unwrap_or(0);
        (count as f64 / self.total_packets as f64) * 100.0
    }

    pub fn filtered_packets(
        &self,
        filter: Option<ProtocolKind>,
        query: &str,
    ) -> Vec<&PacketSummary> {
        let q = query.trim().to_lowercase();
        self.recent_packets
            .iter()
            .rev()
            .filter(|p| {
                if let Some(proto) = filter {
                    if p.protocol != proto {
                        return false;
                    }
                }
                if q.is_empty() {
                    return true;
                }
                let src = p.src_ip.map(|ip| ip.to_string()).unwrap_or_default();
                let dst = p.dst_ip.map(|ip| ip.to_string()).unwrap_or_default();
                src.to_lowercase().contains(&q)
                    || dst.to_lowercase().contains(&q)
                    || p.info.to_lowercase().contains(&q)
                    || p.protocol.to_string().to_lowercase().contains(&q)
            })
            .collect()
    }
}
