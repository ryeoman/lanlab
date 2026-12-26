# Changelog

All notable changes to **LANLAB** will be documented in this file.

## [0.1.1] - 2026-12-26

### Added
- Opt-in, unprivileged active subnet discovery sweep (`--active-scan` in CLI and `X` with confirmation in Device Explorer) to trigger OS ARP resolution for quiet/idle LAN peers.
- Visual SVG diagrams (`docs/assets/`) and expanded networking fundamentals, macOS privacy notes, and disclaimer/purpose documentation.

### Fixed
- Gated macOS-only imports behind `#[cfg(target_os = "macos")]` so `ubuntu-latest` Clippy `-D warnings` passes cleanly.
- Synced TUI header version with `CARGO_PKG_VERSION`.

## [0.1.0] - 2026-12-26

### Added
- Initial open-source release of LANLAB (Rust TUI + CLI diagnostics).
- ISP-agnostic interface, CIDR subnet, default gateway, and DNS resolver discovery (macOS & Linux parsers).
- Device Explorer with normalized MAC parsing, IEEE OUI + locally-administered detection, and JSON/CSV export.
- Passive metadata-only Protocol Analyzer using `libpcap` and `etherparse`.
- ARP Research tab with passive anomaly detection and an in-memory ARP cache simulator.
- Three-mode Traffic Control architecture with real loopback TCP token-bucket shaping verification in Mode 3.
- SQLite persistence, TOML configuration, documentation, tests, and GitHub Actions CI.
