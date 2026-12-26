# LANLAB Architecture

![LANLAB modular architecture](assets/architecture.svg)

LANLAB separates networking, packet analysis, traffic shaping, persistence, application state, and terminal rendering into independent modules:

- `src/network/`: OS interface discovery (`pnet_datalink`), CIDR subnet math (`Ipv4Subnet`), ISP-agnostic gateway/DNS discovery (`route -n get default`, `scutil --dns`, `/proc/net/route`, `/etc/resolv.conf`), ARP table parsing, passive `ArpMonitor`, safe `ArpCacheSimulator`, and `LanTopology`.
- `src/analyzer/`: Metadata-only `libpcap` capture on a dedicated blocking task (`tokio::task::spawn_blocking`), `etherparse` + ARP header decoding, and `TrafficMetrics`.
- `src/shaping/`: Policy lifecycle (`Configured -> Validated -> Applied -> Verified | Unsupported`), OS/permission/topology capability probing, `TrafficControlBackend` trait, ISP-agnostic `RouterControlBackend`, `MacOsGatewayBackend`, and `IsolatedLabBackend`.
- `src/lab/`: Real local loopback TCP transfer benchmark with an async `TokenBucket` rate limiter and pre-built research scenarios.
- `src/storage/`: SQLite persistence (`devices`, `device_observations`, `policies`, `lab_runs`, `diagnostics_runs`).
- `src/app.rs` & `src/tui/`: Non-blocking Ratatui event loop with 7 screens, modal confirmations, search/filter, and panic-safe terminal restoration.
