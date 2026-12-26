# Networking Fundamentals

![Why a Mac on shared Wi-Fi cannot throttle arbitrary peers](assets/lan-forwarding-path.svg)

## 1. Why a Mac on Shared Wi-Fi Cannot Throttle Other Peers

On a switched Ethernet LAN or Wi-Fi network, frames between a peer device (for example `10.15.130.25`) and the default gateway (`10.15.130.1`) are forwarded by the Access Point or switch directly to the gateway's MAC address. They **do not** pass through your Mac's network interface or kernel.

For bandwidth shaping to work legitimately, the shaping device must be **in the forwarding path**:
1. **The Router Enforces It (Mode 1)**: The gateway/router itself applies QoS/HTB/queues on its forwarding plane.
2. **Your Host Is the Gateway (Mode 2)**: IP forwarding is enabled (`net.inet.ip.forwarding = 1`) and participating devices route their traffic through your host.
3. **Isolated Lab (Mode 3)**: Traffic flows through a controlled local or virtual topology where the shaper sits directly between sender and receiver.

## 2. How ARP Resolution Works

![How ARP resolution and LANLAB passive monitoring work](assets/arp-resolution.svg)

ARP (Address Resolution Protocol) maps IPv4 addresses to 48-bit MAC addresses on the local Layer-2 broadcast domain:
- **ARP Request (Broadcast `ff:ff:ff:ff:ff:ff`)**: *"Who has `10.x.x.1`? Tell `10.x.x.43`."*
- **ARP Reply (Unicast)**: *"10.x.x.1 is at `4c:49:68:81:f3:b9`."*
- **ARP Cache**: The OS caches this mapping temporarily so it doesn't broadcast before every packet.

LANLAB's `ArpMonitor` passively observes these mappings and flags anomalies:
- **Duplicate IP / MAC Change**: An IP suddenly resolves to a different MAC.
- **Gateway MAC Changed**: The default gateway IP changes its link-layer address.
- **Rapid MAC Flip**: Repeated mapping oscillations indicating an IP conflict or active ARP spoofing.

## 3. Why "No Ping Reply" Does Not Mean "Offline"

Many modern devices (macOS with Stealth Mode, Windows Defender Firewall, iOS/Android, IoT devices) drop ICMP Echo Requests (`ping`) by default. LANLAB therefore treats devices with resolved ARP entries as `Online`, `(incomplete)` ARP entries as `Unknown`, and only marks a device `Offline` after it ages out past `stale_after_seconds` without any observed activity.
