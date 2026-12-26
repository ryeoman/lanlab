use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, List, ListItem, Paragraph, Wrap};
use ratatui::Frame;

use crate::app::{App, FocusArea, PendingConfirmation, Tab};
use crate::tui::widgets::centered_rect;
use crate::tui::{analyzer, arp, dashboard, devices, diagnostics, lab, policies};

pub fn render(frame: &mut Frame, app: &App) {
    let root = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Min(10),
            Constraint::Length(3),
        ])
        .split(frame.area());

    render_header(frame, app, root[0]);

    let body = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Length(20), Constraint::Min(30)])
        .split(root[1]);

    render_nav(frame, app, body[0]);
    render_main(frame, app, body[1]);
    render_footer(frame, app, root[2]);

    if app.show_help {
        render_help_modal(frame, frame.area());
    } else if let Some(ref pending) = app.confirm_action {
        render_confirm_modal(frame, pending, app, frame.area());
    }
}

fn render_header(frame: &mut Frame, app: &App, area: Rect) {
    let iface = app
        .active_interface
        .as_ref()
        .map(|i| i.name.as_str())
        .unwrap_or("none");
    let net = app
        .active_interface
        .as_ref()
        .and_then(|i| i.ipv4_subnet)
        .map(|s| s.to_string())
        .unwrap_or_else(|| "no subnet".to_string());
    let cap_status = if app.capture_handle.is_some() {
        "CAPTURE: ON"
    } else {
        "CAPTURE: OFF"
    };

    let header_line = Line::from(vec![
        Span::styled(
            format!(" LANLAB v{} ", env!("CARGO_PKG_VERSION")),
            Style::default()
                .fg(Color::Black)
                .bg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw(format!("  Interface: {iface}  |  Network: {net}  |  ")),
        Span::styled(
            cap_status,
            if app.capture_handle.is_some() {
                Style::default()
                    .fg(Color::Green)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(Color::DarkGray)
            },
        ),
        Span::raw("  |  ISP-Agnostic Research Toolkit"),
    ]);

    let block = Block::default()
        .borders(Borders::ALL)
        .title("Network Header");
    frame.render_widget(Paragraph::new(header_line).block(block), area);
}

fn render_nav(frame: &mut Frame, app: &App, area: Rect) {
    let items: Vec<ListItem> = Tab::ALL
        .iter()
        .map(|tab| {
            let style = if *tab == app.active_tab {
                Style::default()
                    .fg(Color::Cyan)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(Color::White)
            };
            ListItem::new(Line::from(Span::styled(tab.title(), style)))
        })
        .collect();

    let border_style = if app.focus == FocusArea::Nav {
        Style::default().fg(Color::Cyan)
    } else {
        Style::default().fg(Color::DarkGray)
    };

    let list = List::new(items).block(
        Block::default()
            .borders(Borders::ALL)
            .border_style(border_style)
            .title("Panels"),
    );
    frame.render_widget(list, area);
}

fn render_main(frame: &mut Frame, app: &App, area: Rect) {
    match app.active_tab {
        Tab::Dashboard => dashboard::render(frame, app, area),
        Tab::Devices => devices::render(frame, app, area),
        Tab::Analyzer => analyzer::render(frame, app, area),
        Tab::Arp => arp::render(frame, app, area),
        Tab::Policies => policies::render(frame, app, area),
        Tab::Lab => lab::render(frame, app, area),
        Tab::Diagnostics => diagnostics::render(frame, app, area),
    }
}

fn render_footer(frame: &mut Frame, app: &App, area: Rect) {
    let msg = if app.search_mode {
        format!(
            "Search (/): {}_  (ENTER to apply, ESC to cancel)",
            app.search_query
        )
    } else {
        format!(
            "{}  |  TAB: Panel | ↑/↓: Move | R: Refresh | ?: Help | Q: Quit",
            app.status_message
        )
    };
    let block = Block::default().borders(Borders::ALL).title("Status");
    frame.render_widget(Paragraph::new(msg).block(block), area);
}

fn render_help_modal(frame: &mut Frame, area: Rect) {
    let rect = centered_rect(70, 70, area);
    frame.render_widget(Clear, rect);

    let text = vec![
        Line::from(Span::styled(
            "LANLAB Keyboard Shortcuts",
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        )),
        Line::from(""),
        Line::from("  TAB / Shift+TAB : Switch focus / cycle panels"),
        Line::from("  1..7            : Jump directly to screen 1-7"),
        Line::from("  D / A / P / L   : Devices / Analyzer / Policies / Lab"),
        Line::from("  ↑ / ↓           : Navigate list items"),
        Line::from("  R               : Refresh network discovery & ARP table"),
        Line::from("  X               : Opt-in Active Subnet Scan (Device Explorer)"),
        Line::from("  /               : Search / filter (Devices & Analyzer)"),
        Line::from("  S               : Sort (Devices) or Start/Stop (Analyzer/Lab)"),
        Line::from("  E               : Export devices (JSON & CSV)"),
        Line::from("  ENTER / V       : Apply / Verify policy or run Lab scenario"),
        Line::from("  ESC             : Close modal or return to Dashboard"),
        Line::from("  Q               : Quit LANLAB cleanly"),
        Line::from(""),
        Line::from("Press ESC or ? to close this help window."),
    ];

    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::Cyan))
        .title("Help");
    frame.render_widget(
        Paragraph::new(text).block(block).wrap(Wrap { trim: false }),
        rect,
    );
}

fn render_confirm_modal(frame: &mut Frame, pending: &PendingConfirmation, app: &App, area: Rect) {
    let rect = centered_rect(60, 30, area);
    frame.render_widget(Clear, rect);

    let msg = match pending {
        PendingConfirmation::ApplyPolicy(idx) => {
            if let Some(p) = app.shaping_engine.policies.get(*idx) {
                format!(
                    "Confirm applying policy '{}' ({}) targeting {}?\n\nPress Y / ENTER to confirm, N / ESC to cancel.",
                    p.name, p.mode, p.target
                )
            } else {
                "Policy not found. Press ESC to close.".to_string()
            }
        }
        PendingConfirmation::ActiveSubnetScan => {
            let net = app
                .active_interface
                .as_ref()
                .and_then(|i| i.ipv4_subnet)
                .map(|s| s.to_string())
                .unwrap_or_else(|| "active subnet".to_string());
            format!(
                "Confirm opt-in active UDP/ARP discovery sweep on {net}?\nOnly run on networks you own or administer.\n\nPress Y / ENTER to confirm, N / ESC to cancel."
            )
        }
    };

    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::Yellow))
        .title("Explicit Confirmation Required");
    frame.render_widget(
        Paragraph::new(msg).block(block).wrap(Wrap { trim: true }),
        rect,
    );
}
