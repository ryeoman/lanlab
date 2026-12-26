# Traffic Shaping Modes

![LANLAB traffic control modes and policy lifecycle](assets/shaping-modes.svg)

LANLAB distinguishes three traffic-control modes:

1. **Mode 1 — Router-Managed (ISP-Agnostic)**:
   Defined behind a provider-independent `RouterControlBackend` trait. LANLAB never hardcodes ISP-specific router models or credentials. Without a configured, documented router API, Mode 1 reports `Unsupported`.
2. **Mode 2 — macOS Gateway (`pfctl` / `dnctl`)**:
   Validates root privileges, `net.inet.ip.forwarding=1`, and gateway topology before permitting rule application.
3. **Mode 3 — Isolated Research Lab**:
   Uses a real async **Token Bucket** rate limiter over an ephemeral `127.0.0.1` TCP connection, comparing unshaped vs. shaped throughput and transitioning policy status to `Verified` only when measured throughput matches the configured cap.
