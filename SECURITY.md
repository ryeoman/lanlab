# Security Policy

## Scope & Ethical Boundaries

LANLAB is an educational and administrative networking research toolkit.

### Explicitly Excluded Capabilities

LANLAB **does not** and **will not** implement:
- Automatic ARP cache poisoning against real LAN devices
- Unauthorized man-in-the-middle (MITM) traffic interception
- Application payload or credential harvesting
- Stealth or hidden background capture

### Privacy by Default

- `analyzer.capture_payloads` defaults to `false` and `libpcap` uses a 128-byte header snaplen.
- SQLite persistence stores only device metadata, policy definitions, lab measurements, and diagnostic summaries — never packet payloads.

## Reporting a Vulnerability

If you discover a security issue (e.g., unsafe privilege handling, parser panic on malformed packets, or command injection), please open a private security advisory on `ryeoman/lanlab` or contact the maintainer before public disclosure.
