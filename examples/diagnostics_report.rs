use lanlab::network::gateway::discover_gateway_and_dns;
use lanlab::network::interface::{list_interfaces, select_active_interface};
use lanlab::shaping::capabilities::{detect_capabilities, read_macos_ip_forwarding};

fn main() {
    let ifaces = list_interfaces();
    let gw = discover_gateway_and_dns();
    let active = select_active_interface(&ifaces, None, gw.interface.as_deref());
    let forwarding = read_macos_ip_forwarding();
    let host_is_gw = active.and_then(|i| i.ipv4) == gw.gateway_ip && gw.gateway_ip.is_some();

    println!(
        "Active interface: {}",
        active.map(|i| i.name.as_str()).unwrap_or("none")
    );
    println!("Default gateway : {:?}", gw.gateway_ip);
    println!("DNS servers     : {:?}", gw.dns_servers);
    println!("IP forwarding   : {forwarding}");
    println!("\nCapabilities:");
    for cap in detect_capabilities(host_is_gw) {
        println!(
            "  - {} (ready={}): {}",
            cap.name,
            cap.is_ready(),
            cap.summary
        );
    }
}
