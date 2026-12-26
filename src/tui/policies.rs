use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::Line;
use ratatui::widgets::{Block, Borders, Cell, Paragraph, Row, Table, Wrap};
use ratatui::Frame;

use crate::app::App;
use crate::shaping::policies::format_rate_bps;
use crate::tui::widgets::policy_status_style;

pub fn render(frame: &mut Frame, app: &App, area: Rect) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Min(10), Constraint::Length(8)])
        .split(area);

    let header = Row::new(["Name", "Target", "Down Limit", "Up Limit", "Mode", "Status"]).style(
        Style::default()
            .fg(Color::Cyan)
            .add_modifier(Modifier::BOLD),
    );

    let rows = app
        .shaping_engine
        .policies
        .iter()
        .enumerate()
        .map(|(i, p)| {
            let style = if i == app.selected_policy {
                Style::default().bg(Color::DarkGray)
            } else {
                Style::default()
            };
            Row::new(vec![
                Cell::from(p.name.clone()),
                Cell::from(p.target.to_string()),
                Cell::from(format_rate_bps(p.download_limit_bps as f64)),
                Cell::from(format_rate_bps(p.upload_limit_bps as f64)),
                Cell::from(p.mode.to_string()),
                Cell::from(p.status.to_string()).style(policy_status_style(p.status)),
            ])
            .style(style)
        });

    let table = Table::new(
        rows,
        [
            Constraint::Length(22),
            Constraint::Length(16),
            Constraint::Length(12),
            Constraint::Length(12),
            Constraint::Min(24),
            Constraint::Length(12),
        ],
    )
    .header(header)
    .block(
        Block::default()
            .borders(Borders::ALL)
            .title("Traffic Control Policies (ENTER: Apply | 'V': Verify | 'N': New Lab Policy)"),
    );
    frame.render_widget(table, chunks[0]);

    let detail = if let Some(p) = app.shaping_engine.policies.get(app.selected_policy) {
        vec![
            Line::from(format!(
                "Policy: {} | Status: {} | Mode: {}",
                p.name, p.status, p.mode
            )),
            Line::from(format!(
                "Verified Down: {} | Verified Up: {}",
                p.verified_download_bps
                    .map(format_rate_bps)
                    .unwrap_or_else(|| "Not yet verified".to_string()),
                p.verified_upload_bps
                    .map(format_rate_bps)
                    .unwrap_or_else(|| "Not yet verified".to_string()),
            )),
            Line::from(format!(
                "Notes: {}",
                if p.notes.is_empty() { "-" } else { &p.notes }
            )),
        ]
    } else {
        vec![Line::from(
            "No policies configured. Press 'N' to add a lab policy.",
        )]
    };

    frame.render_widget(
        Paragraph::new(detail)
            .block(
                Block::default()
                    .borders(Borders::ALL)
                    .title("Policy Lifecycle & Honest Status"),
            )
            .wrap(Wrap { trim: true }),
        chunks[1],
    );
}
