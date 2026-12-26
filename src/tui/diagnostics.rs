use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::Line;
use ratatui::widgets::{Block, Borders, Cell, Paragraph, Row, Table, Wrap};
use ratatui::Frame;

use crate::app::App;

pub fn render(frame: &mut Frame, app: &App, area: Rect) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Min(10), Constraint::Length(7)])
        .split(area);

    let header = Row::new(["Capability", "OS", "Perm", "Tool", "Topo", "Status"]).style(
        Style::default()
            .fg(Color::Cyan)
            .add_modifier(Modifier::BOLD),
    );

    let rows = app.capabilities.iter().map(|c| {
        let yn = |b: bool| if b { "Yes" } else { "No" };
        let status = if c.is_ready() { "Ready" } else { "Limited" };
        let style = if c.is_ready() {
            Style::default().fg(Color::Green)
        } else {
            Style::default().fg(Color::Yellow)
        };
        Row::new(vec![
            Cell::from(c.name.clone()),
            Cell::from(yn(c.os_supported)),
            Cell::from(yn(c.has_permission)),
            Cell::from(yn(c.utility_present)),
            Cell::from(yn(c.topology_usable)),
            Cell::from(status).style(style),
        ])
    });

    let table = Table::new(
        rows,
        [
            Constraint::Min(30),
            Constraint::Length(5),
            Constraint::Length(6),
            Constraint::Length(6),
            Constraint::Length(6),
            Constraint::Length(9),
        ],
    )
    .header(header)
    .block(
        Block::default()
            .borders(Borders::ALL)
            .title("Platform & Network Capability Matrix ('R': Re-probe)"),
    );
    frame.render_widget(table, chunks[0]);

    let mut notes = Vec::new();
    for c in &app.capabilities {
        if !c.is_ready() {
            if let Some(ref rem) = c.remediation {
                notes.push(Line::from(format!("• {}: {}", c.name, rem)));
            }
        }
    }
    if notes.is_empty() {
        notes.push(Line::from("All probed capabilities are ready."));
    }

    frame.render_widget(
        Paragraph::new(notes)
            .block(
                Block::default()
                    .borders(Borders::ALL)
                    .title("Recommendations & Platform Notes"),
            )
            .wrap(Wrap { trim: true }),
        chunks[1],
    );
}
