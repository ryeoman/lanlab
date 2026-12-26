# LANLAB

**LANLAB** is an open-source, terminal-first (**TUI**) Rust toolkit for **local network (LAN) discovery, passive protocol inspection, ARP research, and isolated traffic-control experimentation** — built with **macOS (Apple Silicon & Intel)** as its primary platform and engineered to be **completely ISP-agnostic**.

> **Important:** LANLAB is a **transparent, educational, and technically honest** systems networking tool. It will **never** pretend your Mac can throttle arbitrary devices on shared Wi-Fi, and it will **never** perform automatic ARP poisoning or hidden traffic interception.

---

## Purpose & Disclaimer

### Purpose
LANLAB exists to help developers, students, and network administrators:
1. Understand how devices discover each other on a LAN (interfaces, CIDR subnets, default gateways, DNS, and ARP).
2. Observe passive network metadata (Ethernet, ARP, IPv4/IPv6, TCP, UDP, DNS/mDNS) without inspecting private payloads.
3. Learn why bandwidth management only works when the shaping node is **in the packet forwarding path**.
4. Experiment safely with real rate-limiting algorithms (**Token Bucket**) in an isolated local research lab.

### Disclaimer
- **Authorized Use Only:** Use LANLAB only on networks you own or have explicit permission to administer.
- **No Offensive / Disruptive Features:** LANLAB intentionally excludes automatic ARP cache poisoning, unauthorized man-in-the-middle (MITM) interception, stealth capture, and credential/payload harvesting.
- **No Warranty (MIT License):** This software is provided *"as is"*, without warranty of any kind. The authors and contributors are not liable for any network disruption, misconfiguration, or misuse.

---

## How It Works (Visual Overview)

### 1. Why a Mac on Shared Wi-Fi Cannot Throttle Other Devices

![Why a Mac on shared Wi-Fi cannot throttle arbitrary peers](docs/assets/lan-forwarding-path.svg)

When two devices share a Wi-Fi network, frames between a peer device and the router travel through the **Access Point** directly to the **Default Gateway**. They **never pass through your Mac's kernel**. Therefore, running `pfctl` or `dnctl` on your Mac has **zero effect** on other devices unless traffic is explicitly routed through your Mac (or shaped on the router itself, or tested in LANLAB's Isolated Lab).

### 2. How ARP Discovery & Passive Monitoring Work

![How ARP resolution and LANLAB passive monitoring work](docs/assets/arp-resolution.svg)

### 3. Traffic Control Modes & Honest Policy Lifecycle

![LANLAB traffic control modes and policy lifecycle](docs/assets/shaping-modes.svg)

---

## Why It Works — and When It Does NOT Work

LANLAB probes your real OS state and topology and tells you **why** each capability works or why it is limited.

| Feature | Why It Works | When It Does NOT Work (Possible Reasons & Fixes) |
|---|---|---|
| **Interface, Gateway & DNS Discovery** | Queries OS datalink APIs (`pnet_datalink`), `route -n get default`, and `scutil --dns` dynamically — **no hardcoded ISP routers or subnets**. | • **No active network / Wi-Fi disconnected**: Interface has no IPv4 lease.<br>• **VPN / custom split-tunnel**: Default route points to a tunnel interface (`utun*`) rather than your LAN interface (`en0`). Pass `--interface en0` to override. |
| **LAN Device Discovery (`--discover`)** | Reads the OS ARP cache (`arp -an` on macOS, `/proc/net/arp` on Linux), normalizes MACs (`a:57:...` → `0a:57:...`), and looks up IEEE OUI vendors / locally-administered bits. | • **macOS Local Network Privacy**: On modern macOS, unsigned binaries without Local Network permission have `AF_LINK` MACs redacted to `02:00:00:00:00:00` and peer `arp -an` entries hidden. *Fix:* Grant Local Network access to your terminal in *System Settings → Privacy & Security → Local Network* or run with `sudo`.<br>• **AP / Client Isolation**: Public/guest/enterprise Wi-Fi often blocks peer-to-peer ARP and broadcast traffic.<br>• **Quiet / Idle Peers**: Devices that haven't communicated with your Mac recently are not in your host's ARP cache (LANLAB does not mark a device `Offline` just because it ignores ICMP `ping`). |
| **Passive Protocol Analyzer** | Uses `libpcap` with a 128-byte header snaplen and `etherparse` to decode Ethernet, ARP, IPv4/IPv6, TCP flags, UDP, and DNS QNAMEs in a non-blocking Tokio thread. | • **macOS `/dev/bpf*` Permissions**: `/dev/bpf0` is `0600 root:wheel` by default. *Fix:* Run `sudo lanlab` or install Wireshark's `ChmodBPF` (`access_bpf` group).<br>• **Switched / Encrypted Wi-Fi**: On a switched LAN or Wi-Fi without monitor mode, your NIC only sees broadcast/multicast frames and unicast traffic to/from your own host. |
| **Mode 1: Router-Managed QoS** | Defines a provider-independent, **ISP-agnostic** `RouterControlBackend` trait so external router drivers can plug in cleanly. | • **Always `Unsupported` by default**: LANLAB refuses to hardcode ISP router models, private endpoints, or default credentials. Requires an explicit, documented router API driver. |
| **Mode 2: macOS Gateway Shaping** | Validates `pfctl`, `dnctl`, root privileges, `net.inet.ip.forwarding`, and whether your Mac is in the forwarding path. | • **`net.inet.ip.forwarding = 0`** (macOS default).<br>• **Not root (`uid != 0`)**.<br>• **Not in forwarding path**: Standard shared Wi-Fi peers talk directly to the router, not through your Mac. *Fix:* Use Internet Sharing / explicit gateway routing, or test in **Mode 3 Isolated Lab**. |
| **Mode 3: Isolated Research Lab (`--lab-demo`)** | Spins up an ephemeral `127.0.0.1` TCP server/client transfer, measures unshaped baseline throughput, then enforces a real async **Token Bucket** rate limiter and verifies measured bps. | • **Target rate higher than host loopback speed** or **severe CPU contention** can cause rate error > 35%. Normal loopback runs verify within ~5%. |

---

## Architecture

![LANLAB modular architecture](docs/assets/architecture.svg)

See [docs/architecture.md](docs/architecture.md) for module boundaries and data flow.

---

## Installation & Quick Start

### Prerequisites (macOS)

- **Rust stable** (`rustc` & `cargo`)
- **Xcode Command Line Tools** (`xcode-select --install`) for `libpcap` SDK headers

### Build from Source

```bash
git clone https://github.com/ryeoman/lanlab.git
cd lanlab
cargo build --release
```

### Run Interactive TUI

```bash
./target/release/lanlab
```

### Run Non-Interactive CLI Modes

```bash
# 1. Print ISP-agnostic network & capability diagnostics
./target/release/lanlab --diagnostics

# 2. One-shot LAN device discovery table (passive OS ARP cache)
./target/release/lanlab --discover

# 2b. Opt-in active subnet sweep (probes quiet/idle peers on your LAN)
./target/release/lanlab --discover --active-scan

# 3. Run real loopback TCP token-bucket shaping verification (1 Mbps cap)
./target/release/lanlab --lab-demo
```

---

## Keyboard Shortcuts (TUI)

| Key | Action |
|---|---|
| `TAB` | Switch focus between Panels and Content |
| `1`–`7` | Jump directly to a screen |
| `D` / `A` / `P` / `L` / `I` | Devices / Analyzer / Policies / Lab / Diagnostics |
| `↑` / `↓` | Navigate rows |
| `R` | Refresh discovery & capabilities |
| `X` | Opt-in Active Subnet Scan (Device Explorer) |
| `/` | Search / filter (Devices & Analyzer) |
| `S` | Sort (Devices) or Start/Stop (Analyzer/Lab) |
| `E` | Export devices to JSON & CSV |
| `ENTER` / `V` | Apply / Verify policy or run Lab scenario |
| `?` | Toggle help modal |
| `ESC` | Close modal or return to Dashboard |
| `Q` | Quit cleanly (restores terminal state) |

---

## Configuration (TOML)

LANLAB reads `~/.config/lanlab/config.toml` (or `--config <path>`):

```toml
[general]
refresh_interval_seconds = 5
database_path = "~/.config/lanlab/lanlab.db"

[discovery]
enable_hostname_resolution = true
enable_vendor_lookup = true

[analyzer]
default_capture_duration_seconds = 30
capture_payloads = false

[shaping]
default_mode = "lab"
require_confirmation = true
```

---

## Documentation

- [Networking Fundamentals](docs/networking-fundamentals.md) — Why forwarding paths, ARP, and ICMP behave the way they do.
- [Architecture](docs/architecture.md) — Module layout and thread/async model.
- [macOS Support & Limitations](docs/macos-support.md) — Local Network Privacy, `/dev/bpf*`, `arp -an` quirks, and PF/Dummynet.
- [Traffic Shaping Modes](docs/traffic-shaping.md) — Mode 1 (Router), Mode 2 (Gateway), Mode 3 (Isolated Lab).
- [Isolated Lab Guide](docs/lab-guide.md) — Running loopback Token-Bucket experiments and Linux Router VM topology.
- [Security Policy](SECURITY.md) & [Contributing](CONTRIBUTING.md).

---

## License

This project is licensed under the **MIT License** — see [LICENSE](LICENSE) for full text.
