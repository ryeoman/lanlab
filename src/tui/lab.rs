use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::Line;
use ratatui::widgets::{Block, Borders, List, ListItem, Paragraph, Wrap};
use ratatui::Frame;

use crate::app::App;
use crate::shaping::policies::format_rate_bps;

pub fn render(frame: &mut Frame, app: &App, area: Rect) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Min(9), Constraint::Length(10)])
        .split(area);

    let items: Vec<ListItem> = app
        .lab_scenarios
        .iter()
        .enumerate()
        .map(|(i, s)| {
            let prefix = if i == app.selected_scenario { ">" } else { " " };
            let style = if i == app.selected_scenario {
                Style::default()
                    .fg(Color::Cyan)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default()
            };
            ListItem::new(vec![
                Line::from(format!(
                    "{prefix} {} (Target: {})",
                    s.title,
                    format_rate_bps(s.download_limit_bps as f64)
                )),
                Line::from(format!("    {}", s.description)),
            ])
            .style(style)
        })
        .collect();

    let list = List::new(items).block(
        Block::default()
            .borders(Borders::ALL)
            .title("Isolated Research Lab Scenarios (ENTER or 'S': Run Real Loopback Benchmark)"),
    );
    frame.render_widget(list, chunks[0]);

    let result_lines = if app.lab_running {
        vec![Line::from(
            "Running real loopback TCP transfer (unshaped vs token-bucket shaped)...",
        )]
    } else if let Some(ref m) = app.last_lab_measurement {
        vec![
            Line::from(format!(
                "Target Rate       : {}",
                format_rate_bps(m.target_bps as f64)
            )),
            Line::from(format!(
                "Unshaped TCP      : {} ({} ms for {} KB)",
                format_rate_bps(m.unshaped_bps),
                m.unshaped_duration_ms,
                m.bytes_transferred / 1024
            )),
            Line::from(format!(
                "Shaped TCP        : {} ({} ms, error {:.1}%)",
                format_rate_bps(m.shaped_bps),
                m.shaped_duration_ms,
                m.error_pct
            )),
            Line::from(format!(
                "Verified Shaping  : {}",
                if m.verified {
                    "YES (measurable rate enforcement confirmed)"
                } else {
                    "NO (outside tolerance)"
                }
            )),
        ]
    } else {
        vec![
            Line::from("No lab benchmark run yet in this session."),
            Line::from("Press ENTER or 'S' to measure real unshaped vs token-bucket shaped TCP throughput."),
        ]
    };

    frame.render_widget(
        Paragraph::new(result_lines)
            .block(
                Block::default()
                    .borders(Borders::ALL)
                    .title("Throughput Verification Results"),
            )
            .wrap(Wrap { trim: true }),
        chunks[1],
    );
}
