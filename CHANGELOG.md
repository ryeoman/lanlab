# Changelog

All notable changes to **LANLAB** will be documented in this file.

## [0.1.0] - 2026-12-26

### Added
- Initial open-source release of LANLAB (Rust TUI + CLI diagnostics).
- ISP-agnostic interface, CIDR subnet, default gateway, and DNS resolver discovery (macOS & Linux parsers).
- Device Explorer with normalized MAC parsing, IEEE OUI + locally-administered detection, and JSON/CSV export.
- Passive metadata-only Protocol Analyzer using `libpcap` and `etherparse`.
- ARP Research tab with passive anomaly detection and an in-memory ARP cache simulator.
- Three-mode Traffic Control architecture with real loopback TCP token-bucket shaping verification in Mode 3.
- SQLite persistence, TOML configuration, documentation, tests, and GitHub Actions CI.
