use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use crate::error::{LanlabError, Result};

/// Real measured throughput comparison for a traffic-shaping experiment.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ThroughputMeasurement {
    pub target_bps: u64,
    pub unshaped_bps: f64,
    pub shaped_bps: f64,
    pub bytes_transferred: usize,
    pub unshaped_duration_ms: u128,
    pub shaped_duration_ms: u128,
    pub error_pct: f64,
    pub verified: bool,
}

/// Async token-bucket rate limiter operating in bytes per second.
#[derive(Debug)]
pub struct TokenBucket {
    bytes_per_sec: f64,
    capacity_bytes: f64,
    tokens: f64,
    last_refill: Instant,
}

impl TokenBucket {
    pub fn new(bits_per_sec: u64) -> Self {
        let bytes_per_sec = (bits_per_sec as f64 / 8.0).max(1024.0);
        // Small burst capacity (~4 KB or 50 ms of rate) for smooth, accurate pacing.
        let capacity_bytes = (bytes_per_sec * 0.05).clamp(2048.0, 32768.0);
        Self {
            bytes_per_sec,
            capacity_bytes,
            tokens: capacity_bytes,
            last_refill: Instant::now(),
        }
    }

    pub async fn consume(&mut self, bytes: usize) {
        let needed = bytes as f64;
        loop {
            let now = Instant::now();
            let elapsed = now.duration_since(self.last_refill).as_secs_f64();
            self.tokens = (self.tokens + elapsed * self.bytes_per_sec).min(self.capacity_bytes);
            self.last_refill = now;

            if self.tokens >= needed {
                self.tokens -= needed;
                return;
            }
            let deficit = needed - self.tokens;
            let wait_secs = (deficit / self.bytes_per_sec).max(0.001);
            tokio::time::sleep(Duration::from_secs_f64(wait_secs)).await;
        }
    }
}

/// Run a real loopback TCP transfer: first unshaped, then shaped through `TokenBucket`.
/// Measures actual wall-clock throughput for both runs.
pub async fn run_loopback_shaping_benchmark(
    target_bps: u64,
    transfer_bytes: usize,
) -> Result<ThroughputMeasurement> {
    if target_bps == 0 {
        return Err(LanlabError::Policy("target_bps must be > 0".to_string()));
    }
    let payload_size = transfer_bytes.max(32 * 1024);

    let (unshaped_bps, unshaped_ms) = measure_tcp_transfer(payload_size, None).await?;
    let (shaped_bps, shaped_ms) = measure_tcp_transfer(payload_size, Some(target_bps)).await?;

    let target_f = target_bps as f64;
    let error_pct = ((shaped_bps - target_f).abs() / target_f) * 100.0;
    // Verified if shaped is significantly slower than unshaped (or within 35% of target rate).
    let verified = error_pct <= 35.0 && shaped_bps <= unshaped_bps;

    Ok(ThroughputMeasurement {
        target_bps,
        unshaped_bps,
        shaped_bps,
        bytes_transferred: payload_size,
        unshaped_duration_ms: unshaped_ms,
        shaped_duration_ms: shaped_ms,
        error_pct,
        verified,
    })
}

async fn measure_tcp_transfer(total_bytes: usize, limit_bps: Option<u64>) -> Result<(f64, u128)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;

    let server_task = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await?;
        let mut buf = [0u8; 8192];
        let mut received = 0usize;
        while received < total_bytes {
            let n = socket.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            received += n;
        }
        Ok::<usize, std::io::Error>(received)
    });

    let mut client = TcpStream::connect(addr).await?;
    let chunk = vec![0xABu8; 4096];
    let mut bucket = limit_bps.map(TokenBucket::new);

    let start = Instant::now();
    let mut sent = 0usize;
    while sent < total_bytes {
        let to_send = (total_bytes - sent).min(chunk.len());
        if let Some(ref mut b) = bucket {
            b.consume(to_send).await;
        }
        client.write_all(&chunk[..to_send]).await?;
        sent += to_send;
    }
    client.shutdown().await?;

    let received = server_task
        .await
        .map_err(|e| LanlabError::Network(format!("loopback server task failed: {e}")))??;
    let elapsed = start.elapsed();
    let secs = elapsed.as_secs_f64().max(0.0001);
    let bps = (received as f64 * 8.0) / secs;

    Ok((bps, elapsed.as_millis()))
}
