use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use pcap::Capture;
use tokio::sync::mpsc;

use crate::analyzer::protocols::{parse_ethernet_metadata, PacketSummary};
use crate::error::{LanlabError, Result};

/// Handle for stopping an active passive packet capture session.
#[derive(Debug, Clone)]
pub struct CaptureHandle {
    stop_flag: Arc<AtomicBool>,
}

impl CaptureHandle {
    pub fn stop(&self) {
        self.stop_flag.store(true, Ordering::SeqCst);
    }

    pub fn is_running(&self) -> bool {
        !self.stop_flag.load(Ordering::SeqCst)
    }
}

/// Start a passive, metadata-only libpcap capture on `interface_name`.
/// Uses a small snaplen (128 bytes) by default when `capture_payloads` is false so application
/// payloads are never captured into user space.
pub fn start_passive_capture(
    interface_name: String,
    capture_payloads: bool,
    tx: mpsc::UnboundedSender<PacketSummary>,
) -> Result<CaptureHandle> {
    let snaplen = if capture_payloads { 1500 } else { 128 };
    let cap = Capture::from_device(interface_name.as_str())
        .map_err(|e| {
            LanlabError::Capture(format!("failed to open device '{interface_name}': {e}"))
        })?
        .promisc(true)
        .snaplen(snaplen)
        .timeout(200)
        .open()
        .map_err(|e| map_pcap_open_error(&interface_name, &e.to_string()))?;

    let stop_flag = Arc::new(AtomicBool::new(false));
    let thread_stop = Arc::clone(&stop_flag);

    tokio::task::spawn_blocking(move || {
        let mut cap = cap;
        while !thread_stop.load(Ordering::SeqCst) {
            match cap.next_packet() {
                Ok(packet) => {
                    if let Some(summary) = parse_ethernet_metadata(packet.data) {
                        if tx.send(summary).is_err() {
                            break;
                        }
                    }
                }
                Err(pcap::Error::TimeoutExpired) => continue,
                Err(pcap::Error::NoMorePackets) => break,
                Err(_) => break,
            }
        }
    });

    Ok(CaptureHandle { stop_flag })
}

fn map_pcap_open_error(iface: &str, msg: &str) -> LanlabError {
    let lower = msg.to_lowercase();
    if lower.contains("permission")
        || lower.contains("bpf")
        || lower.contains("operation not permitted")
    {
        LanlabError::PermissionDenied(format!(
            "BPF capture permission denied on '{iface}' ({msg}). On macOS, run with `sudo` or grant read/write access to `/dev/bpf*` (e.g., Wireshark ChmodBPF / `access_bpf` group)."
        ))
    } else {
        LanlabError::Capture(format!("failed to start capture on '{iface}': {msg}"))
    }
}
