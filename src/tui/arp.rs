use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::Line;
use ratatui::widgets::{Block, Borders, Cell, List, ListItem, Paragraph, Row, Table, Wrap};
use ratatui::Frame;

use crate::app::App;

pub fn render(frame: &mut Frame, app: &App, area: Rect) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Min(10), Constraint::Length(9)])
        .split(area);

    let top = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(55), Constraint::Percentage(45)])
        .split(chunks[0]);

    let header = Row::new(["IP", "MAC", "Interface", "State"]).style(
        Style::default()
            .fg(Color::Cyan)
            .add_modifier(Modifier::BOLD),
    );
    let rows = app.arp_entries.iter().map(|e| {
        Row::new(vec![
            Cell::from(e.ip.to_string()),
            Cell::from(
                e.mac
                    .map(|m| m.to_string())
                    .unwrap_or_else(|| "(incomplete)".to_string()),
            ),
            Cell::from(e.interface.clone()),
            Cell::from(if e.incomplete {
                "Incomplete"
            } else {
                "Resolved"
            }),
        ])
    });
    let arp_table = Table::new(
        rows,
        [
            Constraint::Length(16),
            Constraint::Length(19),
            Constraint::Length(10),
            Constraint::Min(10),
        ],
    )
    .header(header)
    .block(
        Block::default()
            .borders(Borders::ALL)
            .title(format!("OS ARP Table ({} entries)", app.arp_entries.len())),
    );
    frame.render_widget(arp_table, top[0]);

    let mut anomaly_items: Vec<ListItem> = app
        .arp_monitor
        .anomalies
        .iter()
        .rev()
        .map(|a| {
            ListItem::new(Line::from(format!(
                "[{}] {} -> {} ({})",
                a.kind,
                a.ip,
                a.new_mac,
                a.detected_at.format("%H:%M:%S")
            )))
        })
        .collect();
    if anomaly_items.is_empty() {
        anomaly_items.push(ListItem::new("No ARP anomalies detected."));
    }

    let anomalies = List::new(anomaly_items).block(
        Block::default()
            .borders(Borders::ALL)
            .title("ARP Anomaly & Conflict Monitor (Passive)"),
    );
    frame.render_widget(anomalies, top[1]);

    let gw_mac = app
        .gateway
        .gateway_mac
        .map(|m| m.to_string())
        .unwrap_or_else(|| "unknown".to_string());
    let mut sim_lines = vec![
        Line::from(format!(
            "Gateway: {} (MAC: {gw_mac}) | Safe Educational ARP Simulator ('T': Tick +30s | 'N': Simulate Resolution)",
            app.gateway
                .gateway_ip
                .map(|ip| ip.to_string())
                .unwrap_or_else(|| "-".to_string())
        )),
        Line::from("Note: LANLAB does not perform automatic ARP poisoning or unauthorized interception."),
    ];
    for entry in app.arp_simulator.log.iter().rev().take(4) {
        sim_lines.push(Line::from(format!("  {entry}")));
    }

    frame.render_widget(
        Paragraph::new(sim_lines)
            .block(
                Block::default()
                    .borders(Borders::ALL)
                    .title("ARP Fundamentals & Safe Cache Simulator"),
            )
            .wrap(Wrap { trim: true }),
        chunks[1],
    );
}
