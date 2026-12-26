use std::net::{IpAddr, Ipv4Addr};

use lanlab::lab::simulator::run_loopback_shaping_benchmark;
use lanlab::shaping::capabilities::detect_capabilities;
use lanlab::shaping::engine::ShapingEngine;
use lanlab::shaping::policies::{parse_rate_bps, PolicyStatus, ShapingMode, TrafficPolicy};
use lanlab::storage::sqlite::Storage;

#[test]
fn rate_parsing_and_policy_validation() {
    assert_eq!(parse_rate_bps("1 Mbps").unwrap(), 1_000_000);
    assert_eq!(parse_rate_bps("256 Kbps").unwrap(), 256_000);
    assert!(parse_rate_bps("0 Mbps").is_err());

    let mut policy = TrafficPolicy::new(
        "p1",
        "Test Cap",
        IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
        1_000_000,
        256_000,
        ShapingMode::IsolatedLab,
    );
    assert_eq!(policy.status, PolicyStatus::Configured);
    policy.validate().unwrap();
    assert_eq!(policy.status, PolicyStatus::Validated);
}

#[tokio::test]
async fn isolated_lab_policy_lifecycle_and_real_loopback_shaping() {
    let mut engine = ShapingEngine::new(false, true);
    let p_lab = TrafficPolicy::new(
        "lab-1",
        "Loopback 2 Mbps Cap",
        IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
        2_000_000,
        1_000_000,
        ShapingMode::IsolatedLab,
    );
    engine.add_policy(p_lab).unwrap();

    // Confirmation required
    assert!(engine.apply_policy(0, false).await.is_err());
    engine.apply_policy(0, true).await.unwrap();
    assert_eq!(engine.policies[0].status, PolicyStatus::Applied);

    let m = engine.verify_policy(0).await.unwrap().expect("measurement");
    assert!(m.unshaped_bps > m.shaped_bps);
    assert!(m.verified);
    assert_eq!(engine.policies[0].status, PolicyStatus::Verified);

    // Direct loopback benchmark check
    let bench = run_loopback_shaping_benchmark(1_500_000, 96 * 1024)
        .await
        .unwrap();
    assert!(bench.unshaped_bps > bench.shaped_bps);
    assert!(bench.verified);
}

#[tokio::test]
async fn router_and_gateway_modes_refuse_to_fake_support() {
    let mut engine = ShapingEngine::new(false, false);
    engine
        .add_policy(TrafficPolicy::new(
            "r1",
            "Router Cap",
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 20)),
            1_000_000,
            500_000,
            ShapingMode::RouterManaged,
        ))
        .unwrap();
    engine
        .add_policy(TrafficPolicy::new(
            "g1",
            "Gateway Cap",
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 21)),
            1_000_000,
            500_000,
            ShapingMode::MacOsGateway,
        ))
        .unwrap();

    assert!(engine.apply_policy(0, true).await.is_err());
    assert_eq!(engine.policies[0].status, PolicyStatus::Unsupported);

    assert!(engine.apply_policy(1, true).await.is_err());
    assert_eq!(engine.policies[1].status, PolicyStatus::Unsupported);
}

#[test]
fn capability_detection_and_sqlite_roundtrip() {
    let caps = detect_capabilities(false);
    assert!(caps
        .iter()
        .any(|c| c.name.contains("Isolated Research Lab") && c.is_ready()));

    let store = Storage::open_in_memory().unwrap();
    let mut p = TrafficPolicy::new(
        "db-1",
        "Persisted Lab Policy",
        IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
        1_000_000,
        500_000,
        ShapingMode::IsolatedLab,
    );
    p.validate().unwrap();
    store.save_policy(&p).unwrap();

    let loaded = store.load_policies().unwrap();
    assert_eq!(loaded.len(), 1);
    assert_eq!(loaded[0].name, "Persisted Lab Policy");
    assert_eq!(loaded[0].status, PolicyStatus::Validated);
}
