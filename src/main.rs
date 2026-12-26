use std::fs::{self, OpenOptions};
use std::path::PathBuf;

use anyhow::Result;
use clap::Parser;
use tracing_subscriber::EnvFilter;

use lanlab::app::App;
use lanlab::config::Config;
use lanlab::lab::simulator::run_loopback_shaping_benchmark;
use lanlab::network::arp::read_system_arp_table;
use lanlab::network::discovery::{
    active_subnet_sweep, merge_active_probe_ips, merge_discovered_devices,
};
use lanlab::network::gateway::discover_gateway_and_dns;
use lanlab::network::interface::{list_interfaces, select_active_interface};
use lanlab::network::topology::LanTopology;
use lanlab::shaping::capabilities::{detect_capabilities, read_macos_ip_forwarding};
use lanlab::shaping::policies::format_rate_bps;
use lanlab::tui::run_tui;

#[derive(Debug, Parser)]
#[command(
    name = "lanlab",
    version,
    about = "Open-source Rust TUI LAN networking research, passive inspection, and isolated traffic-control toolkit"
)]
struct Cli {
    /// Optional path to TOML configuration file.
    #[arg(long)]
    config: Option<PathBuf>,

    /// Preferred network interface name (e.g. en0).
    #[arg(short, long)]
    interface: Option<String>,

    /// Print network & capability diagnostics to stdout and exit.
    #[arg(long)]
    diagnostics: bool,

    /// Run one-shot LAN device discovery from OS tables and exit.
    #[arg(long)]
    discover: bool,

    /// Opt-in active subnet sweep (UDP/ARP trigger) before listing discovered devices.
    #[arg(long)]
    active_scan: bool,

    /// Run an isolated loopback traffic-shaping verification demo and exit.
    #[arg(long)]
    lab_demo: bool,
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let cfg = Config::load_or_default(cli.config.as_deref())?;
    init_file_logging(&cfg);

    if cli.diagnostics {
        run_diagnostics_cli(cli.interface.as_deref());
        return Ok(());
    }

    if cli.discover || cli.active_scan {
        run_discover_cli(&cfg, cli.interface.as_deref(), cli.active_scan).await;
        return Ok(());
    }

    if cli.lab_demo {
        run_lab_demo_cli().await?;
        return Ok(());
    }

    let app = App::new(cfg, cli.interface);
    run_tui(app)?;
    Ok(())
}

fn init_file_logging(cfg: &Config) {
    let log_path = cfg.resolved_log_path();
    if let Some(parent) = log_path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    if let Ok(file) = OpenOptions::new().create(true).append(true).open(&log_path) {
        let _ = tracing_subscriber::fmt()
            .with_env_filter(
                EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
            )
            .with_writer(file)
            .with_ansi(false)
            .try_init();
    }
}

fn run_diagnostics_cli(preferred_iface: Option<&str>) {
    let ifaces = list_interfaces();
    let gw = discover_gateway_and_dns();
    let active = select_active_interface(&ifaces, preferred_iface, gw.interface.as_deref());
    let arp_entries = read_system_arp_table();
    let devices = merge_discovered_devices(&arp_entries, active, &gw, &[], true, 300);
    let forwarding = read_macos_ip_forwarding();
    let topo = LanTopology::build(active, &gw, &devices, forwarding);
    let caps = detect_capabilities(topo.host_is_gateway);

    println!("LANLAB Diagnostics Report (ISP-Agnostic)");
    println!("========================================");
    println!("Active Interface : {}", topo.interface_name);
    println!(
        "Local IPv4       : {}",
        topo.local_ip
            .map(|ip| ip.to_string())
            .unwrap_or_else(|| "-".to_string())
    );
    println!(
        "Subnet           : {}",
        topo.subnet
            .map(|s| s.to_string())
            .unwrap_or_else(|| "-".to_string())
    );
    println!(
        "Default Gateway  : {}",
        gw.gateway_ip
            .map(|ip| ip.to_string())
            .unwrap_or_else(|| "-".to_string())
    );
    println!(
        "DNS Resolvers    : {}",
        if gw.dns_servers.is_empty() {
            "-".to_string()
        } else {
            gw.dns_servers
                .iter()
                .map(|ip| ip.to_string())
                .collect::<Vec<_>>()
                .join(", ")
        }
    );
    println!(
        "IP Forwarding    : {}",
        if forwarding {
            "enabled (1)"
        } else {
            "disabled (0)"
        }
    );
    println!("\nTopology:");
    for line in topo.ascii_diagram() {
        println!("  {line}");
    }
    println!("\nTopology Note: {}", topo.forwarding_note);
    println!("\nPlatform Capabilities:");
    for c in caps {
        println!(
            "  - {} [{}]: {}",
            c.name,
            if c.is_ready() { "READY" } else { "LIMITED" },
            c.summary
        );
        if let Some(rem) = c.remediation {
            println!("    Remediation: {rem}");
        }
    }
}

async fn run_discover_cli(cfg: &Config, preferred_iface: Option<&str>, active_scan: bool) {
    let ifaces = list_interfaces();
    let gw = discover_gateway_and_dns();
    let active = select_active_interface(&ifaces, preferred_iface, gw.interface.as_deref());

    let mut probed_ips = Vec::new();
    if active_scan {
        if let Some(subnet) = active.and_then(|i| i.ipv4_subnet) {
            let local_ip = active.and_then(|i| i.ipv4);
            let report = active_subnet_sweep(subnet, local_ip).await;
            println!(
                "Active subnet sweep: probed {} hosts on {} in {} ms ({} alive via L3/L4)\n",
                report.probed_hosts,
                report.subnet,
                report.duration_ms,
                report.discovered_ips.len()
            );
            probed_ips = report.discovered_ips;
        } else {
            eprintln!("Active scan skipped: no active IPv4 subnet detected.");
        }
    }

    let arp_entries = read_system_arp_table();
    let mut devices = merge_discovered_devices(
        &arp_entries,
        active,
        &gw,
        &[],
        cfg.discovery.enable_vendor_lookup,
        cfg.discovery.stale_after_seconds,
    );
    if !probed_ips.is_empty() {
        merge_active_probe_ips(&mut devices, &probed_ips, active, &gw);
    }

    if cfg!(target_os = "macos") && arp_entries.is_empty() {
        if active_scan {
            println!("Note: macOS Local Network Privacy is hiding peer MACs in `arp -an` for unsigned binaries; showing L3/L4-discovered IPs. Run with `sudo` or grant Local Network permission for MAC/vendor details.\n");
        } else {
            println!("Note: macOS Local Network Privacy returned 0 `arp -an` entries. Re-run with `--active-scan` or `sudo` to discover LAN peers.\n");
        }
    }

    println!(
        "{:<16} {:<19} {:<36} {:<10} ROLE",
        "IP", "MAC", "VENDOR", "STATUS"
    );
    println!("{}", "-".repeat(92));
    for d in devices {
        let role = if d.is_gateway {
            "Default Gateway"
        } else if active.and_then(|i| i.ipv4) == Some(d.ip) {
            "Local Host"
        } else {
            "LAN Peer"
        };
        println!(
            "{:<16} {:<19} {:<36} {:<10} {}",
            d.ip,
            d.display_mac(),
            d.display_vendor(),
            d.status,
            role
        );
    }
}

async fn run_lab_demo_cli() -> Result<()> {
    let target_bps = 1_000_000; // 1 Mbps
    let bytes = 128 * 1024;
    println!(
        "Running Isolated Lab loopback benchmark (target: {}, payload: {} KB)...",
        format_rate_bps(target_bps as f64),
        bytes / 1024
    );
    let m = run_loopback_shaping_benchmark(target_bps, bytes).await?;
    println!(
        "Unshaped TCP : {} ({} ms)",
        format_rate_bps(m.unshaped_bps),
        m.unshaped_duration_ms
    );
    println!(
        "Shaped TCP   : {} ({} ms, error {:.1}%)",
        format_rate_bps(m.shaped_bps),
        m.shaped_duration_ms,
        m.error_pct
    );
    println!("Verified     : {}", m.verified);
    Ok(())
}
