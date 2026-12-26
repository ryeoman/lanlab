# macOS Support & Platform Notes

LANLAB targets **macOS on Apple Silicon (`arm64`) and Intel (`x86_64`)**.

## Discovered macOS Behaviors

- **Local Network Privacy & MAC Redaction**: On modern macOS releases, unsigned/ad-hoc binaries without Local Network privacy permission may have `AF_LINK` interface MAC addresses redacted to `02:00:00:00:00:00` and peer `arp -an` entries hidden. Grant Local Network access to your terminal app in *System Settings -> Privacy & Security -> Local Network* (or run with `sudo` when authorized).
- **BPF Permissions (`/dev/bpf*`)**: By default on macOS, `/dev/bpf0` is owned by `root:wheel` with mode `0600`. Non-root users cannot open live `libpcap` captures unless they run `sudo lanlab` or install Wireshark's `ChmodBPF` / `access_bpf` group permissions.
- **`arp -an` Formatting**: macOS omits leading zeros in MAC octets (e.g., `a:57:a9:18:91:8c`). LANLAB's `MacAddr::parse` normalizes all octets to canonical `0a:57:a9:18:91:8c` format.
- **IP Forwarding (`net.inet.ip.forwarding`)**: Defaults to `0` on macOS.
- **PF & Dummynet (`pfctl`, `dnctl`)**: Present on macOS (`/sbin/pfctl`, `/usr/sbin/dnctl`), but require root privileges and an actual forwarding topology (such as Internet Sharing) to shape peer traffic. LANLAB refuses to report `Applied` when these preconditions are not met.
