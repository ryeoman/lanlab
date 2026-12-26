use std::net::{IpAddr, Ipv4Addr};

use lanlab::network::arp::{
    parse_linux_proc_arp, parse_macos_arp_an, ArpCacheSimulator, ArpEventKind, ArpMonitor,
};
use lanlab::network::device::{DeviceStatus, MacAddr};
use lanlab::network::discovery::{
    export_devices_csv, export_devices_json, merge_active_probe_ips, merge_discovered_devices,
};
use lanlab::network::gateway::{
    parse_linux_proc_route, parse_macos_route_output, parse_macos_scutil_dns, parse_resolv_conf,
    GatewayInfo,
};
use lanlab::network::interface::Ipv4Subnet;
use lanlab::network::topology::LanTopology;

#[test]
fn mac_normalization_and_oui_lookup() {
    let mac = MacAddr::parse("a:57:a9:18:91:8c").expect("valid mac");
    assert_eq!(mac.to_string(), "0a:57:a9:18:91:8c");
    assert!(mac.is_locally_administered());
    assert_eq!(
        mac.lookup_vendor(),
        Some("Locally Administered (Randomized/Virtual)")
    );

    let rpi = MacAddr::parse("dc-a6-32-11-22-33").expect("valid hyphen mac");
    assert_eq!(rpi.lookup_vendor(), Some("Raspberry Pi"));
}

#[test]
fn subnet_calculations() {
    let subnet = Ipv4Subnet::from_addr_and_prefix(Ipv4Addr::new(10, 15, 130, 43), 24).unwrap();
    assert_eq!(subnet.to_string(), "10.15.130.0/24");
    assert_eq!(subnet.netmask(), Ipv4Addr::new(255, 255, 255, 0));
    assert_eq!(subnet.broadcast(), Ipv4Addr::new(10, 15, 130, 255));
    assert_eq!(subnet.usable_hosts(), 254);
    assert!(subnet.contains(Ipv4Addr::new(10, 15, 130, 1)));
    assert!(!subnet.contains(Ipv4Addr::new(10, 15, 131, 1)));

    let targets_24 = subnet.sweep_targets(Some(Ipv4Addr::new(10, 15, 130, 43)), 1024);
    assert_eq!(targets_24.len(), 253);
    assert!(!targets_24.contains(&Ipv4Addr::new(10, 15, 130, 43)));

    // Large /16 subnet should safely narrow to the local /24
    let subnet_16 = Ipv4Subnet::from_addr_and_prefix(Ipv4Addr::new(10, 15, 130, 43), 16).unwrap();
    let targets_16 = subnet_16.sweep_targets(Some(Ipv4Addr::new(10, 15, 130, 43)), 1024);
    assert_eq!(targets_16.len(), 253);
}

#[test]
fn parses_macos_and_linux_gateway_and_dns_fixtures() {
    let mac_route = r#"
   route to: default
destination: default
       mask: default
    gateway: 10.15.130.1
  interface: en0
"#;
    let (gw, iface) = parse_macos_route_output(mac_route);
    assert_eq!(gw, Some(Ipv4Addr::new(10, 15, 130, 1)));
    assert_eq!(iface.as_deref(), Some("en0"));

    let scutil = r#"
resolver #1
  search domain[0] : lan
  nameserver[0] : 1.1.1.1
  nameserver[1] : 1.0.0.1
resolver #2
  domain   : local
  options  : mdns
  nameserver[0] : 224.0.0.251
"#;
    let dns = parse_macos_scutil_dns(scutil);
    assert_eq!(
        dns,
        vec![
            "1.1.1.1".parse::<IpAddr>().unwrap(),
            "1.0.0.1".parse::<IpAddr>().unwrap()
        ]
    );

    let linux_route = "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\neth0\t00000000\t0100A8C0\t0003\t0\t0\t100\t00000000\n";
    let (lgw, lif) = parse_linux_proc_route(linux_route);
    assert_eq!(lgw, Some(Ipv4Addr::new(192, 168, 0, 1)));
    assert_eq!(lif.as_deref(), Some("eth0"));

    let resolv = "# comment\nnameserver 9.9.9.9\nnameserver 8.8.8.8\n";
    assert_eq!(
        parse_resolv_conf(resolv),
        vec![
            "9.9.9.9".parse::<IpAddr>().unwrap(),
            "8.8.8.8".parse::<IpAddr>().unwrap()
        ]
    );
}

#[test]
fn parses_macos_and_linux_arp_tables_and_detects_anomalies() {
    let mac_arp = r#"
? (10.15.130.1) at 4c:49:68:81:f3:b9 on en0 ifscope [ethernet]
? (10.15.130.18) at (incomplete) on en0 ifscope [ethernet]
? (10.15.130.28) at a:57:a9:18:91:8c on en0 ifscope [ethernet]
"#;
    let entries = parse_macos_arp_an(mac_arp);
    assert_eq!(entries.len(), 3);
    assert!(!entries[0].incomplete);
    assert!(entries[1].incomplete);
    assert_eq!(entries[2].mac.unwrap().to_string(), "0a:57:a9:18:91:8c");

    let linux_arp = "IP address       HW type     Flags       HW address            Mask     Device\n10.0.0.1         0x1         0x2         aa:bb:cc:dd:ee:ff     *        eth0\n";
    let l_entries = parse_linux_proc_arp(linux_arp);
    assert_eq!(l_entries.len(), 1);
    assert_eq!(l_entries[0].interface, "eth0");

    let mut monitor = ArpMonitor::new(32);
    let gw = Some(Ipv4Addr::new(10, 15, 130, 1));
    monitor.observe(
        Ipv4Addr::new(10, 15, 130, 1),
        MacAddr::parse("4c:49:68:81:f3:b9").unwrap(),
        ArpEventKind::Reply,
        gw,
        None,
    );
    monitor.observe(
        Ipv4Addr::new(10, 15, 130, 1),
        MacAddr::parse("00:11:22:33:44:55").unwrap(),
        ArpEventKind::Reply,
        gw,
        None,
    );
    assert_eq!(monitor.anomalies.len(), 1);
}

#[test]
fn discovery_merge_export_and_topology() {
    let mac_arp = r#"
? (10.15.130.1) at 4c:49:68:81:f3:b9 on en0 ifscope [ethernet]
? (10.15.130.18) at (incomplete) on en0 ifscope [ethernet]
"#;
    let entries = parse_macos_arp_an(mac_arp);
    let gw = GatewayInfo {
        gateway_ip: Some(Ipv4Addr::new(10, 15, 130, 1)),
        gateway_mac: None,
        interface: Some("en0".to_string()),
        dns_servers: vec![],
    };
    let mut devs = merge_discovered_devices(&entries, None, &gw, &[], true, 300);
    assert_eq!(devs.len(), 2);
    assert!(devs[0].is_gateway);
    assert_eq!(devs[0].status, DeviceStatus::Online);
    assert_eq!(devs[1].status, DeviceStatus::Unknown);

    // Active L3/L4 probe merge should add newly discovered peers without dropping existing ones
    merge_active_probe_ips(
        &mut devs,
        &[
            Ipv4Addr::new(10, 15, 130, 1),
            Ipv4Addr::new(10, 15, 130, 99),
        ],
        None,
        &gw,
    );
    assert_eq!(devs.len(), 3);
    assert!(devs
        .iter()
        .any(|d| d.ip == Ipv4Addr::new(10, 15, 130, 99) && d.status == DeviceStatus::Online));

    let json = export_devices_json(&devs).unwrap();
    assert!(json.contains("10.15.130.1"));
    let csv = export_devices_csv(&devs);
    assert!(csv.contains("ip,mac,vendor"));

    let topo = LanTopology::build(None, &gw, &devs, false);
    assert!(!topo.host_is_gateway);
    assert!(!topo.ascii_diagram().is_empty());

    let mut sim = ArpCacheSimulator::new();
    sim.simulate_resolution(
        Ipv4Addr::new(10, 0, 0, 5),
        MacAddr::new([0x02, 0x00, 0x00, 0x00, 0x00, 0x05]),
        30,
    );
    assert_eq!(sim.cache.len(), 1);
    sim.advance_time(30);
    assert!(sim.cache.is_empty());
}
