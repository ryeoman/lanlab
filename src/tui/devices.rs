use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::Line;
use ratatui::widgets::{Block, Borders, Cell, Paragraph, Row, Table};
use ratatui::Frame;

use crate::app::App;
use crate::tui::widgets::device_status_style;

pub fn render(frame: &mut Frame, app: &App, area: Rect) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Min(10), Constraint::Length(6)])
        .split(area);

    let filtered = app.filtered_devices();
    let header_cells = ["IP", "MAC", "Vendor", "Hostname", "Status", "Last Seen"]
        .iter()
        .map(|h| {
            Cell::from(*h).style(
                Style::default()
                    .fg(Color::Cyan)
                    .add_modifier(Modifier::BOLD),
            )
        });
    let header = Row::new(header_cells).height(1);

    let rows = filtered.iter().enumerate().map(|(idx, d)| {
        let ip_label = if d.is_gateway {
            format!("{} (GW)", d.ip)
        } else {
            d.ip.to_string()
        };
        let row_style = if idx == app.selected_device {
            Style::default().bg(Color::DarkGray)
        } else {
            Style::default()
        };
        Row::new(vec![
            Cell::from(ip_label),
            Cell::from(d.display_mac()),
            Cell::from(d.display_vendor().to_string()),
            Cell::from(d.display_hostname().to_string()),
            Cell::from(d.status.to_string()).style(device_status_style(d.status)),
            Cell::from(d.last_seen.format("%H:%M:%S").to_string()),
        ])
        .style(row_style)
    });

    let title = format!(
        "Device Explorer ({} shown | Sort: {} | 'X': Active Scan | '/': Filter | 'S': Sort | 'E': Export | 'R': Refresh)",
        filtered.len(),
        app.device_sort.label()
    );
    let table = Table::new(
        rows,
        [
            Constraint::Length(18),
            Constraint::Length(19),
            Constraint::Length(24),
            Constraint::Min(16),
            Constraint::Length(10),
            Constraint::Length(10),
        ],
    )
    .header(header)
    .block(Block::default().borders(Borders::ALL).title(title));

    frame.render_widget(table, chunks[0]);

    let detail = if let Some(dev) = filtered.get(app.selected_device) {
        vec![
            Line::from(format!(
                "Selected: {} | MAC: {} | Interface: {} | Gateway: {}",
                dev.ip,
                dev.display_mac(),
                dev.interface,
                dev.is_gateway
            )),
            Line::from(format!(
                "Vendor: {} | Hostname: {}",
                dev.display_vendor(),
                dev.display_hostname()
            )),
            Line::from(format!(
                "First Seen: {} | Last Seen: {}",
                dev.first_seen.to_rfc3339(),
                dev.last_seen.to_rfc3339()
            )),
        ]
    } else {
        vec![Line::from("No devices match the current filter.")]
    };

    frame.render_widget(
        Paragraph::new(detail).block(
            Block::default()
                .borders(Borders::ALL)
                .title("Device Details"),
        ),
        chunks[1],
    );
}
