use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::Line;
use ratatui::widgets::{Block, Borders, Cell, Paragraph, Row, Table, Wrap};
use ratatui::Frame;

use crate::analyzer::protocols::ProtocolKind;
use crate::app::App;
use crate::shaping::policies::format_rate_bps;

pub fn render(frame: &mut Frame, app: &App, area: Rect) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(7), Constraint::Min(10)])
        .split(area);

    let status_text = if let Some(ref err) = app.capture_error {
        vec![
            Line::from("Capture State: Unavailable / Permission Required"),
            Line::from(err.clone()),
        ]
    } else {
        vec![
            Line::from(format!(
                "Capture: {} | Packets: {} | Bytes: {} | Duration: {:.1}s | Avg Rate: {}",
                if app.capture_handle.is_some() {
                    "RUNNING (Press S to stop)"
                } else {
                    "STOPPED (Press S to start)"
                },
                app.metrics.total_packets,
                app.metrics.total_bytes,
                app.metrics.duration_seconds(),
                format_rate_bps(app.metrics.average_bps()),
            )),
            Line::from(format!(
                "Distribution: ARP {:.1}% | TCP {:.1}% | UDP {:.1}% | DNS {:.1}% | ICMP {:.1}%",
                app.metrics.protocol_percentage(ProtocolKind::Arp),
                app.metrics.protocol_percentage(ProtocolKind::Tcp),
                app.metrics.protocol_percentage(ProtocolKind::Udp),
                app.metrics.protocol_percentage(ProtocolKind::Dns),
                app.metrics.protocol_percentage(ProtocolKind::Icmp),
            )),
            Line::from("Privacy: Metadata-only mode (application payloads and credentials are not captured)."),
        ]
    };

    frame.render_widget(
        Paragraph::new(status_text)
            .block(
                Block::default()
                    .borders(Borders::ALL)
                    .title("Protocol Analyzer Summary"),
            )
            .wrap(Wrap { trim: true }),
        chunks[0],
    );

    let packets = app
        .metrics
        .filtered_packets(app.proto_filter, &app.search_query);
    let header = Row::new([
        "Time",
        "Proto",
        "Source",
        "Destination",
        "Len",
        "Metadata Info",
    ])
    .style(
        Style::default()
            .fg(Color::Cyan)
            .add_modifier(Modifier::BOLD),
    );

    let rows = packets.iter().take(50).map(|p| {
        let src = p
            .src_ip
            .map(|ip| ip.to_string())
            .or_else(|| p.src_mac.map(|m| m.to_string()))
            .unwrap_or_else(|| "-".to_string());
        let dst = p
            .dst_ip
            .map(|ip| ip.to_string())
            .or_else(|| p.dst_mac.map(|m| m.to_string()))
            .unwrap_or_else(|| "-".to_string());
        Row::new(vec![
            Cell::from(p.timestamp.format("%H:%M:%S").to_string()),
            Cell::from(p.protocol.to_string()),
            Cell::from(src),
            Cell::from(dst),
            Cell::from(p.length.to_string()),
            Cell::from(p.info.clone()),
        ])
    });

    let table = Table::new(
        rows,
        [
            Constraint::Length(10),
            Constraint::Length(7),
            Constraint::Length(18),
            Constraint::Length(18),
            Constraint::Length(6),
            Constraint::Min(20),
        ],
    )
    .header(header)
    .block(
        Block::default()
            .borders(Borders::ALL)
            .title("Observed Packets ('S': Start/Stop | '/': Filter | 'F': Cycle Proto)"),
    );

    frame.render_widget(table, chunks[1]);
}
