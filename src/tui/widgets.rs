use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Style};

use crate::network::device::DeviceStatus;
use crate::shaping::policies::PolicyStatus;

pub fn centered_rect(percent_x: u16, percent_y: u16, r: Rect) -> Rect {
    let popup_layout = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Percentage((100 - percent_y) / 2),
            Constraint::Percentage(percent_y),
            Constraint::Percentage((100 - percent_y) / 2),
        ])
        .split(r);

    Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage((100 - percent_x) / 2),
            Constraint::Percentage(percent_x),
            Constraint::Percentage((100 - percent_x) / 2),
        ])
        .split(popup_layout[1])[1]
}

pub fn device_status_style(status: DeviceStatus) -> Style {
    match status {
        DeviceStatus::Online => Style::default().fg(Color::Green),
        DeviceStatus::Offline => Style::default().fg(Color::Red),
        DeviceStatus::Unknown => Style::default().fg(Color::Yellow),
    }
}

pub fn policy_status_style(status: PolicyStatus) -> Style {
    match status {
        PolicyStatus::Configured => Style::default().fg(Color::Gray),
        PolicyStatus::Validated => Style::default().fg(Color::Cyan),
        PolicyStatus::Applied => Style::default().fg(Color::Yellow),
        PolicyStatus::Verified => Style::default().fg(Color::Green),
        PolicyStatus::Unsupported => Style::default().fg(Color::Red),
    }
}
