use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

use tokio::sync::mpsc;

use crate::analyzer::capture::{start_passive_capture, CaptureHandle};
use crate::analyzer::protocols::{PacketSummary, ProtocolKind};
use crate::analyzer::statistics::TrafficMetrics;
use crate::config::Config;
use crate::lab::scenarios::{builtin_scenarios, LabScenario};
use crate::lab::simulator::{run_loopback_shaping_benchmark, ThroughputMeasurement};
use crate::network::arp::{
    read_system_arp_table, ArpCacheSimulator, ArpEntry, ArpEventKind, ArpMonitor,
};
use crate::network::device::{Device, MacAddr};
use crate::network::discovery::{
    active_subnet_sweep, export_devices_csv, export_devices_json, merge_active_probe_ips,
    merge_discovered_devices, resolve_hostnames, SweepReport,
};
use crate::network::gateway::{discover_gateway_and_dns, GatewayInfo};
use crate::network::interface::{list_interfaces, select_active_interface, NetworkInterfaceInfo};
use crate::network::topology::LanTopology;
use crate::shaping::capabilities::{
    detect_capabilities, read_macos_ip_forwarding, CapabilityStatus,
};
use crate::shaping::engine::ShapingEngine;
use crate::shaping::policies::{ShapingMode, TrafficPolicy};
use crate::storage::sqlite::Storage;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tab {
    Dashboard,
    Devices,
    Analyzer,
    Arp,
    Policies,
    Lab,
    Diagnostics,
}

impl Tab {
    pub const ALL: [Tab; 7] = [
        Tab::Dashboard,
        Tab::Devices,
        Tab::Analyzer,
        Tab::Arp,
        Tab::Policies,
        Tab::Lab,
        Tab::Diagnostics,
    ];

    pub fn title(&self) -> &'static str {
        match self {
            Tab::Dashboard => "1 Dashboard",
            Tab::Devices => "2 Devices",
            Tab::Analyzer => "3 Analyzer",
            Tab::Arp => "4 ARP Lab",
            Tab::Policies => "5 Policies",
            Tab::Lab => "6 Lab",
            Tab::Diagnostics => "7 Diagnostics",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FocusArea {
    Nav,
    Content,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceSort {
    Ip,
    Status,
    LastSeen,
}

impl DeviceSort {
    pub fn next(self) -> Self {
        match self {
            Self::Ip => Self::Status,
            Self::Status => Self::LastSeen,
            Self::LastSeen => Self::Ip,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Ip => "IP",
            Self::Status => "Status",
            Self::LastSeen => "Last Seen",
        }
    }
}

/// Async events sent from background tasks back to the TUI loop.
pub enum AppEvent {
    DevicesUpdated(Vec<Device>),
    ActiveScanCompleted(Vec<Device>, Vec<ArpEntry>, SweepReport),
    LabCompleted(String, Result<ThroughputMeasurement, String>),
}

pub struct App {
    pub config: Config,
    pub storage: Option<Storage>,
    pub active_tab: Tab,
    pub focus: FocusArea,
    pub should_quit: bool,
    pub show_help: bool,
    pub confirm_action: Option<PendingConfirmation>,
    pub search_mode: bool,
    pub search_query: String,
    pub status_message: String,

    // Network & Discovery
    pub interfaces: Vec<NetworkInterfaceInfo>,
    pub active_interface: Option<NetworkInterfaceInfo>,
    pub gateway: GatewayInfo,
    pub topology: LanTopology,
    pub devices: Vec<Device>,
    pub selected_device: usize,
    pub device_sort: DeviceSort,

    // Analyzer
    pub metrics: TrafficMetrics,
    pub proto_filter: Option<ProtocolKind>,
    pub capture_handle: Option<CaptureHandle>,
    pub capture_rx: Option<mpsc::UnboundedReceiver<PacketSummary>>,
    pub capture_error: Option<String>,

    // ARP Research
    pub arp_entries: Vec<ArpEntry>,
    pub arp_monitor: ArpMonitor,
    pub arp_simulator: ArpCacheSimulator,

    // Shaping & Lab
    pub shaping_engine: ShapingEngine,
    pub selected_policy: usize,
    pub capabilities: Vec<CapabilityStatus>,
    pub lab_scenarios: Vec<LabScenario>,
    pub selected_scenario: usize,
    pub last_lab_measurement: Option<ThroughputMeasurement>,
    pub lab_running: bool,

    // Async event channel
    pub event_tx: mpsc::UnboundedSender<AppEvent>,
    pub event_rx: mpsc::UnboundedReceiver<AppEvent>,
}

#[derive(Debug, Clone)]
pub enum PendingConfirmation {
    ApplyPolicy(usize),
    ActiveSubnetScan,
}

impl App {
    pub fn new(config: Config, preferred_iface: Option<String>) -> Self {
        let storage = Storage::open(&config.resolved_database_path()).ok();
        let interfaces = list_interfaces();
        let mut gateway = discover_gateway_and_dns();
        let active_interface = select_active_interface(
            &interfaces,
            preferred_iface.as_deref(),
            gateway.interface.as_deref(),
        )
        .cloned();

        let arp_entries = read_system_arp_table();
        if let Some(gw_ip) = gateway.gateway_ip {
            gateway.gateway_mac = arp_entries
                .iter()
                .find(|e| e.ip == gw_ip)
                .and_then(|e| e.mac);
        }

        let stored_devices = storage
            .as_ref()
            .and_then(|s| s.load_devices().ok())
            .unwrap_or_default();

        let devices = merge_discovered_devices(
            &arp_entries,
            active_interface.as_ref(),
            &gateway,
            &stored_devices,
            config.discovery.enable_vendor_lookup,
            config.discovery.stale_after_seconds,
        );

        let ip_forwarding = read_macos_ip_forwarding();
        let topology =
            LanTopology::build(active_interface.as_ref(), &gateway, &devices, ip_forwarding);

        let mut arp_monitor = ArpMonitor::new(200);
        arp_monitor.ingest_table(&arp_entries, gateway.gateway_ip);

        let capabilities = detect_capabilities(topology.host_is_gateway);
        let mut shaping_engine = ShapingEngine::new(
            topology.host_is_gateway,
            config.shaping.require_confirmation,
        );

        if let Some(ref s) = storage {
            if let Ok(loaded_policies) = s.load_policies() {
                shaping_engine.policies = loaded_policies;
            }
        }
        if shaping_engine.policies.is_empty() {
            let sample_target = gateway
                .gateway_ip
                .map(IpAddr::V4)
                .unwrap_or_else(|| IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)));
            let mut default_policy = TrafficPolicy::new(
                "lab-sample-1",
                "Sample 1 Mbps Lab Cap",
                sample_target,
                1_000_000,
                256_000,
                ShapingMode::IsolatedLab,
            );
            let _ = default_policy.validate();
            shaping_engine.policies.push(default_policy);
        }

        let (event_tx, event_rx) = mpsc::unbounded_channel();

        let mut app = Self {
            config,
            storage,
            active_tab: Tab::Dashboard,
            focus: FocusArea::Content,
            should_quit: false,
            show_help: false,
            confirm_action: None,
            search_mode: false,
            search_query: String::new(),
            status_message:
                "Ready. Press '?' for help, 'D' Devices, 'A' Analyzer, 'L' Lab, 'Q' Quit."
                    .to_string(),
            interfaces,
            active_interface,
            gateway,
            topology,
            devices,
            selected_device: 0,
            device_sort: DeviceSort::Ip,
            metrics: TrafficMetrics::default(),
            proto_filter: None,
            capture_handle: None,
            capture_rx: None,
            capture_error: None,
            arp_entries,
            arp_monitor,
            arp_simulator: ArpCacheSimulator::new(),
            shaping_engine,
            selected_policy: 0,
            capabilities,
            lab_scenarios: builtin_scenarios(),
            selected_scenario: 0,
            last_lab_measurement: None,
            lab_running: false,
            event_tx,
            event_rx,
        };

        if let Some(ref s) = app.storage {
            let _ = s.upsert_devices(&app.devices);
        }
        app.seed_arp_simulator();
        app
    }

    fn seed_arp_simulator(&mut self) {
        let gw_ip = self
            .gateway
            .gateway_ip
            .unwrap_or(Ipv4Addr::new(10, 0, 0, 1));
        self.arp_simulator.simulate_resolution(
            gw_ip,
            MacAddr::new([0x02, 0x00, 0x5e, 0x10, 0x00, 0x01]),
            120,
        );
    }

    pub fn refresh_discovery(&mut self) {
        self.interfaces = list_interfaces();
        self.gateway = discover_gateway_and_dns();
        let preferred = self.active_interface.as_ref().map(|i| i.name.clone());
        self.active_interface = select_active_interface(
            &self.interfaces,
            preferred.as_deref(),
            self.gateway.interface.as_deref(),
        )
        .cloned();

        self.arp_entries = read_system_arp_table();
        if let Some(gw_ip) = self.gateway.gateway_ip {
            self.gateway.gateway_mac = self
                .arp_entries
                .iter()
                .find(|e| e.ip == gw_ip)
                .and_then(|e| e.mac);
        }

        self.devices = merge_discovered_devices(
            &self.arp_entries,
            self.active_interface.as_ref(),
            &self.gateway,
            &self.devices,
            self.config.discovery.enable_vendor_lookup,
            self.config.discovery.stale_after_seconds,
        );

        let ip_forwarding = read_macos_ip_forwarding();
        self.topology = LanTopology::build(
            self.active_interface.as_ref(),
            &self.gateway,
            &self.devices,
            ip_forwarding,
        );
        self.arp_monitor
            .ingest_table(&self.arp_entries, self.gateway.gateway_ip);
        self.capabilities = detect_capabilities(self.topology.host_is_gateway);

        if let Some(ref s) = self.storage {
            let _ = s.upsert_devices(&self.devices);
        }

        if self.config.discovery.enable_hostname_resolution {
            let mut devs = self.devices.clone();
            let tx = self.event_tx.clone();
            tokio::spawn(async move {
                resolve_hostnames(&mut devs, Duration::from_millis(600)).await;
                let _ = tx.send(AppEvent::DevicesUpdated(devs));
            });
        }

        self.status_message = format!(
            "Refreshed discovery: {} devices observed on {}.",
            self.devices.len(),
            self.topology.interface_name
        );
    }

    pub fn toggle_capture(&mut self) {
        if let Some(handle) = self.capture_handle.take() {
            handle.stop();
            self.capture_rx = None;
            self.status_message = "Passive packet capture stopped.".to_string();
            return;
        }

        let Some(ref iface) = self.active_interface else {
            self.capture_error = Some("No active network interface selected.".to_string());
            self.status_message = "Cannot start capture: no active interface.".to_string();
            return;
        };

        let (tx, rx) = mpsc::unbounded_channel();
        match start_passive_capture(
            iface.name.clone(),
            self.config.analyzer.capture_payloads,
            tx,
        ) {
            Ok(handle) => {
                self.capture_handle = Some(handle);
                self.capture_rx = Some(rx);
                self.capture_error = None;
                self.status_message = format!(
                    "Passive metadata capture started on {} (payloads disabled).",
                    iface.name
                );
            }
            Err(e) => {
                self.capture_error = Some(e.to_string());
                self.status_message = format!("Capture unavailable: {e}");
            }
        }
    }

    pub fn drain_background_events(&mut self) {
        if let Some(ref mut rx) = self.capture_rx {
            let mut count = 0;
            while let Ok(pkt) = rx.try_recv() {
                if let Some(ref arp) = pkt.arp_meta {
                    self.arp_monitor.observe(
                        arp.sender_ip,
                        arp.sender_mac,
                        if arp.opcode == 1 {
                            ArpEventKind::Request
                        } else {
                            ArpEventKind::Reply
                        },
                        self.gateway.gateway_ip,
                        Some(arp.target_ip),
                    );
                }
                self.metrics.record(pkt);
                count += 1;
                if count >= 200 {
                    break;
                }
            }
        }

        while let Ok(ev) = self.event_rx.try_recv() {
            match ev {
                AppEvent::DevicesUpdated(devs) => {
                    self.devices = devs;
                    if let Some(ref s) = self.storage {
                        let _ = s.upsert_devices(&self.devices);
                    }
                }
                AppEvent::ActiveScanCompleted(devs, arp_entries, report) => {
                    self.arp_entries = arp_entries;
                    self.devices = devs;
                    self.arp_monitor
                        .ingest_table(&self.arp_entries, self.gateway.gateway_ip);
                    let ip_forwarding = read_macos_ip_forwarding();
                    self.topology = LanTopology::build(
                        self.active_interface.as_ref(),
                        &self.gateway,
                        &self.devices,
                        ip_forwarding,
                    );
                    if let Some(ref s) = self.storage {
                        let _ = s.upsert_devices(&self.devices);
                    }
                    self.status_message = format!(
                        "Active scan complete ({} hosts on {} in {} ms): {} devices discovered.",
                        report.probed_hosts,
                        report.subnet,
                        report.duration_ms,
                        self.devices.len()
                    );
                }
                AppEvent::LabCompleted(title, result) => {
                    self.lab_running = false;
                    match result {
                        Ok(m) => {
                            if let Some(ref s) = self.storage {
                                let _ = s.record_lab_run(&title, &m);
                            }
                            self.status_message = format!(
                                "Lab '{title}' complete: unshaped {:.2} Mbps -> shaped {:.2} Mbps (verified: {}).",
                                m.unshaped_bps / 1_000_000.0,
                                m.shaped_bps / 1_000_000.0,
                                m.verified
                            );
                            self.last_lab_measurement = Some(m);
                        }
                        Err(e) => {
                            self.status_message = format!("Lab '{title}' failed: {e}");
                        }
                    }
                }
            }
        }
    }

    pub fn run_selected_lab_scenario(&mut self) {
        if self.lab_running {
            self.status_message = "A lab benchmark is already running...".to_string();
            return;
        }
        let Some(scenario) = self.lab_scenarios.get(self.selected_scenario).cloned() else {
            return;
        };
        self.lab_running = true;
        self.status_message = format!("Running '{}' on loopback TCP...", scenario.title);
        let tx = self.event_tx.clone();
        tokio::spawn(async move {
            let res = run_loopback_shaping_benchmark(
                scenario.download_limit_bps,
                scenario.transfer_bytes,
            )
            .await
            .map_err(|e| e.to_string());
            let _ = tx.send(AppEvent::LabCompleted(scenario.title.to_string(), res));
        });
    }

    pub fn filtered_devices(&self) -> Vec<&Device> {
        let q = self.search_query.trim().to_lowercase();
        let mut list: Vec<&Device> = self
            .devices
            .iter()
            .filter(|d| {
                if q.is_empty() {
                    return true;
                }
                d.ip.to_string().contains(&q)
                    || d.display_mac().to_lowercase().contains(&q)
                    || d.display_vendor().to_lowercase().contains(&q)
                    || d.display_hostname().to_lowercase().contains(&q)
            })
            .collect();

        match self.device_sort {
            DeviceSort::Ip => list.sort_by_key(|d| d.ip),
            DeviceSort::Status => list.sort_by_key(|d| format!("{}", d.status)),
            DeviceSort::LastSeen => list.sort_by_key(|a| std::cmp::Reverse(a.last_seen)),
        }
        list
    }

    pub fn export_devices_to_files(&mut self) {
        let dir = self
            .config
            .resolved_database_path()
            .parent()
            .map(|p| p.to_path_buf())
            .unwrap_or_else(|| std::path::PathBuf::from("."));
        let _ = std::fs::create_dir_all(&dir);
        let json_path = dir.join("devices_export.json");
        let csv_path = dir.join("devices_export.csv");

        match export_devices_json(&self.devices) {
            Ok(json) => {
                let _ = std::fs::write(&json_path, json);
                let _ = std::fs::write(&csv_path, export_devices_csv(&self.devices));
                self.status_message = format!(
                    "Exported {} devices to {} and {}",
                    self.devices.len(),
                    json_path.display(),
                    csv_path.display()
                );
            }
            Err(e) => {
                self.status_message = format!("Export failed: {e}");
            }
        }
    }

    pub fn request_active_scan(&mut self) {
        if self
            .active_interface
            .as_ref()
            .and_then(|i| i.ipv4_subnet)
            .is_none()
        {
            self.status_message = "Cannot run active scan: no active IPv4 subnet.".to_string();
            return;
        }
        if self.config.shaping.require_confirmation {
            self.confirm_action = Some(PendingConfirmation::ActiveSubnetScan);
        } else {
            self.start_active_scan();
        }
    }

    pub fn start_active_scan(&mut self) {
        let Some(ref active_iface) = self.active_interface else {
            self.status_message = "Cannot run active scan: no active interface.".to_string();
            return;
        };
        let Some(subnet) = active_iface.ipv4_subnet else {
            self.status_message = "Cannot run active scan: no IPv4 subnet.".to_string();
            return;
        };

        let local_ip = active_iface.ipv4;
        let iface_clone = active_iface.clone();
        let gw_clone = self.gateway.clone();
        let existing = self.devices.clone();
        let enable_vendor = self.config.discovery.enable_vendor_lookup;
        let stale_secs = self.config.discovery.stale_after_seconds;
        let resolve_dns = self.config.discovery.enable_hostname_resolution;
        let tx = self.event_tx.clone();

        self.status_message = format!("Running active subnet sweep on {subnet}...");
        tokio::spawn(async move {
            let report = active_subnet_sweep(subnet, local_ip).await;
            let arp_entries = read_system_arp_table();
            let mut devs = merge_discovered_devices(
                &arp_entries,
                Some(&iface_clone),
                &gw_clone,
                &existing,
                enable_vendor,
                stale_secs,
            );
            merge_active_probe_ips(
                &mut devs,
                &report.discovered_ips,
                Some(&iface_clone),
                &gw_clone,
            );
            if resolve_dns {
                resolve_hostnames(&mut devs, Duration::from_millis(500)).await;
            }
            let _ = tx.send(AppEvent::ActiveScanCompleted(devs, arp_entries, report));
        });
    }

    pub fn request_apply_selected_policy(&mut self) {
        if self.shaping_engine.policies.is_empty() {
            return;
        }
        if self.config.shaping.require_confirmation {
            self.confirm_action = Some(PendingConfirmation::ApplyPolicy(self.selected_policy));
        } else {
            self.execute_apply_policy(self.selected_policy, true);
        }
    }

    pub fn execute_apply_policy(&mut self, index: usize, confirmed: bool) {
        // Run synchronously via tokio block_in_place / handle or spawn?
        // Our IsolatedLabBackend::apply is instant; MacOsGateway/Router return Unsupported immediately.
        let rt = tokio::runtime::Handle::current();
        let res = tokio::task::block_in_place(|| {
            rt.block_on(self.shaping_engine.apply_policy(index, confirmed))
        });
        if let Some(p) = self.shaping_engine.policies.get(index) {
            if let Some(ref s) = self.storage {
                let _ = s.save_policy(p);
            }
        }
        match res {
            Ok(()) => {
                self.status_message =
                    "Policy applied in Isolated Lab. Press 'V' to verify throughput.".to_string();
            }
            Err(e) => {
                self.status_message = format!("Policy not applied: {e}");
            }
        }
    }

    pub fn verify_selected_policy(&mut self) {
        let index = self.selected_policy;
        if index >= self.shaping_engine.policies.len() {
            return;
        }
        let rt = tokio::runtime::Handle::current();
        let res =
            tokio::task::block_in_place(|| rt.block_on(self.shaping_engine.verify_policy(index)));
        if let Some(p) = self.shaping_engine.policies.get(index) {
            if let Some(ref s) = self.storage {
                let _ = s.save_policy(p);
            }
        }
        match res {
            Ok(Some(m)) => {
                self.last_lab_measurement = Some(m.clone());
                self.status_message = format!(
                    "Policy verified: shaped {:.2} Mbps (unshaped {:.2} Mbps)",
                    m.shaped_bps / 1_000_000.0,
                    m.unshaped_bps / 1_000_000.0
                );
            }
            Ok(None) => {
                self.status_message = "Verification completed.".to_string();
            }
            Err(e) => {
                self.status_message = format!("Verification failed/unsupported: {e}");
            }
        }
    }
}
