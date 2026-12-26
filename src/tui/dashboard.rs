use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Paragraph, Wrap};
use ratatui::Frame;

use crate::app::App;
use crate::shaping::policies::{format_rate_bps, PolicyStatus};

pub fn render(frame: &mut Frame, app: &App, area: Rect) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(11), Constraint::Min(8)])
        .split(area);

    let top = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(55), Constraint::Percentage(45)])
        .split(chunks[0]);

    render_network_summary(frame, app, top[0]);
    render_runtime_summary(frame, app, top[1]);
    render_topology_and_caps(frame, app, chunks[1]);
}

fn render_network_summary(frame: &mut Frame, app: &App, area: Rect) {
    let iface = app
        .active_interface
        .as_ref()
        .map(|i| i.name.as_str())
        .unwrap_or("none");
    let local_ip = app
        .active_interface
        .as_ref()
        .and_then(|i| i.ipv4)
        .map(|ip| ip.to_string())
        .unwrap_or_else(|| "-".to_string());
    let subnet = app
        .active_interface
        .as_ref()
        .and_then(|i| i.ipv4_subnet)
        .map(|s| s.to_string())
        .unwrap_or_else(|| "-".to_string());
    let gw = app
        .gateway
        .gateway_ip
        .map(|ip| ip.to_string())
        .unwrap_or_else(|| "-".to_string());
    let dns = if app.gateway.dns_servers.is_empty() {
        "-".to_string()
    } else {
        app.gateway
            .dns_servers
            .iter()
            .map(|ip| ip.to_string())
            .collect::<Vec<_>>()
            .join(", ")
    };
    let conn_status = if app
        .active_interface
        .as_ref()
        .is_some_and(|i| i.is_active_lan())
    {
        "Connected (Active)"
    } else {
        "Disconnected / No IPv4"
    };

    let lines = vec![
        Line::from(format!("Active Interface : {iface}")),
        Line::from(format!("Local IPv4       : {local_ip}")),
        Line::from(format!("Subnet           : {subnet}")),
        Line::from(format!("Default Gateway  : {gw}")),
        Line::from(format!("DNS Resolvers    : {dns}")),
        Line::from(format!("Connection       : {conn_status}")),
    ];

    let block = Block::default()
        .borders(Borders::ALL)
        .title("Active Network (ISP-Agnostic)");
    frame.render_widget(Paragraph::new(lines).block(block), area);
}

fn render_runtime_summary(frame: &mut Frame, app: &App, area: Rect) {
    let active_policies = app
        .shaping_engine
        .policies
        .iter()
        .filter(|p| matches!(p.status, PolicyStatus::Applied | PolicyStatus::Verified))
        .count();
    let ready_caps = app.capabilities.iter().filter(|c| c.is_ready()).count();
    let cap_state = if app.capture_handle.is_some() {
        "Running (metadata only)"
    } else {
        "Idle"
    };

    let lines = vec![
        Line::from(format!("Discovered Devices : {}", app.devices.len())),
        Line::from(format!(
            "ARP Anomalies      : {}",
            app.arp_monitor.anomalies.len()
        )),
        Line::from(format!("Packet Capture     : {cap_state}")),
        Line::from(format!(
            "Observed Rate      : {}",
            format_rate_bps(app.metrics.last_rate_bps)
        )),
        Line::from(format!(
            "Active Policies    : {active_policies} / {}",
            app.shaping_engine.policies.len()
        )),
        Line::from(format!(
            "Ready Capabilities : {ready_caps} / {}",
            app.capabilities.len()
        )),
    ];

    let block = Block::default()
        .borders(Borders::ALL)
        .title("Telemetry & Capabilities");
    frame.render_widget(Paragraph::new(lines).block(block), area);
}

fn render_topology_and_caps(frame: &mut Frame, app: &App, area: Rect) {
    let mut lines: Vec<Line> = app
        .topology
        .ascii_diagram()
        .into_iter()
        .map(Line::from)
        .collect();

    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        format!("Topology Note: {}", app.topology.forwarding_note),
        Style::default()
            .fg(Color::Yellow)
            .add_modifier(Modifier::ITALIC),
    )));

    let block = Block::default()
        .borders(Borders::ALL)
        .title("Local Network Topology");
    frame.render_widget(
        Paragraph::new(lines)
            .block(block)
            .wrap(Wrap { trim: false }),
        area,
    );
}
