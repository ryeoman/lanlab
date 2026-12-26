pub mod analyzer;
pub mod arp;
pub mod dashboard;
pub mod devices;
pub mod diagnostics;
pub mod lab;
pub mod layout;
pub mod policies;
pub mod widgets;

use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyModifiers};
use crossterm::execute;
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use ratatui::backend::CrosstermBackend;
use ratatui::Terminal;

use crate::analyzer::protocols::ProtocolKind;
use crate::app::{App, FocusArea, PendingConfirmation, Tab};
use crate::error::Result;
use crate::network::device::MacAddr;
use crate::shaping::policies::{ShapingMode, TrafficPolicy};

/// Run the interactive TUI loop, guaranteeing terminal restoration on normal exit or panic.
pub fn run_tui(mut app: App) -> Result<()> {
    let original_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let _ = disable_raw_mode();
        let _ = execute!(io::stdout(), LeaveAlternateScreen);
        original_hook(info);
    }));

    enable_raw_mode()?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen)?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;

    let run_res = event_loop(&mut terminal, &mut app);

    if let Some(handle) = app.capture_handle.take() {
        handle.stop();
    }
    let _ = disable_raw_mode();
    let _ = execute!(terminal.backend_mut(), LeaveAlternateScreen);
    let _ = terminal.show_cursor();

    run_res
}

fn event_loop(terminal: &mut Terminal<CrosstermBackend<io::Stdout>>, app: &mut App) -> Result<()> {
    while !app.should_quit {
        app.drain_background_events();
        terminal.draw(|f| layout::render(f, app))?;

        if event::poll(Duration::from_millis(120))? {
            if let Event::Key(key) = event::read()? {
                handle_key(app, key);
            }
        }
    }
    Ok(())
}

fn handle_key(app: &mut App, key: KeyEvent) {
    if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
        app.should_quit = true;
        return;
    }

    if app.show_help {
        if matches!(
            key.code,
            KeyCode::Esc | KeyCode::Char('?') | KeyCode::Char('q')
        ) {
            app.show_help = false;
        }
        return;
    }

    if let Some(pending) = app.confirm_action.clone() {
        match key.code {
            KeyCode::Char('y') | KeyCode::Char('Y') | KeyCode::Enter => {
                app.confirm_action = None;
                match pending {
                    PendingConfirmation::ApplyPolicy(idx) => app.execute_apply_policy(idx, true),
                    PendingConfirmation::ActiveSubnetScan => app.start_active_scan(),
                }
            }
            KeyCode::Char('n') | KeyCode::Char('N') | KeyCode::Esc => {
                app.confirm_action = None;
                app.status_message = "Action cancelled.".to_string();
            }
            _ => {}
        }
        return;
    }

    if app.search_mode {
        match key.code {
            KeyCode::Esc => {
                app.search_mode = false;
                app.search_query.clear();
            }
            KeyCode::Enter => {
                app.search_mode = false;
            }
            KeyCode::Backspace => {
                app.search_query.pop();
            }
            KeyCode::Char(c) => {
                app.search_query.push(c);
            }
            _ => {}
        }
        return;
    }

    match key.code {
        KeyCode::Char('q') | KeyCode::Char('Q') => app.should_quit = true,
        KeyCode::Char('?') => app.show_help = true,
        KeyCode::Tab => {
            app.focus = match app.focus {
                FocusArea::Nav => FocusArea::Content,
                FocusArea::Content => FocusArea::Nav,
            };
        }
        KeyCode::Char('1') => app.active_tab = Tab::Dashboard,
        KeyCode::Char('2') | KeyCode::Char('d') | KeyCode::Char('D') => {
            app.active_tab = Tab::Devices;
        }
        KeyCode::Char('3') | KeyCode::Char('a') | KeyCode::Char('A') => {
            app.active_tab = Tab::Analyzer;
        }
        KeyCode::Char('4') => app.active_tab = Tab::Arp,
        KeyCode::Char('5') | KeyCode::Char('p') | KeyCode::Char('P') => {
            app.active_tab = Tab::Policies;
        }
        KeyCode::Char('6') | KeyCode::Char('l') | KeyCode::Char('L') => {
            app.active_tab = Tab::Lab;
        }
        KeyCode::Char('7') | KeyCode::Char('i') | KeyCode::Char('I') => {
            app.active_tab = Tab::Diagnostics;
        }
        KeyCode::Esc => {
            app.active_tab = Tab::Dashboard;
        }
        KeyCode::Char('r') | KeyCode::Char('R') => {
            app.refresh_discovery();
        }
        KeyCode::Char('/') => {
            if matches!(app.active_tab, Tab::Devices | Tab::Analyzer) {
                app.search_mode = true;
            }
        }
        KeyCode::Up => handle_up(app),
        KeyCode::Down => handle_down(app),
        KeyCode::Char('s') | KeyCode::Char('S') => match app.active_tab {
            Tab::Devices => {
                app.device_sort = app.device_sort.next();
                app.status_message = format!("Sorted devices by {}", app.device_sort.label());
            }
            Tab::Analyzer => app.toggle_capture(),
            Tab::Lab => app.run_selected_lab_scenario(),
            _ => {}
        },
        KeyCode::Char('e') | KeyCode::Char('E') => {
            if app.active_tab == Tab::Devices {
                app.export_devices_to_files();
            }
        }
        KeyCode::Char('x') | KeyCode::Char('X') => {
            if app.active_tab == Tab::Devices {
                app.request_active_scan();
            }
        }
        KeyCode::Char('f') | KeyCode::Char('F') => {
            if app.active_tab == Tab::Analyzer {
                app.proto_filter = match app.proto_filter {
                    None => Some(ProtocolKind::Arp),
                    Some(ProtocolKind::Arp) => Some(ProtocolKind::Tcp),
                    Some(ProtocolKind::Tcp) => Some(ProtocolKind::Udp),
                    Some(ProtocolKind::Udp) => Some(ProtocolKind::Dns),
                    Some(ProtocolKind::Dns) => Some(ProtocolKind::Icmp),
                    _ => None,
                };
            }
        }
        KeyCode::Char('t') | KeyCode::Char('T') => {
            if app.active_tab == Tab::Arp {
                app.arp_simulator.advance_time(30);
            }
        }
        KeyCode::Char('n') | KeyCode::Char('N') => {
            if app.active_tab == Tab::Arp {
                app.arp_simulator.simulate_resolution(
                    Ipv4Addr::new(10, 0, 0, 42),
                    MacAddr::new([0x02, 0x11, 0x22, 0x33, 0x44, 0x55]),
                    60,
                );
            } else if app.active_tab == Tab::Policies {
                let idx = app.shaping_engine.policies.len() + 1;
                let p = TrafficPolicy::new(
                    format!("lab-policy-{idx}"),
                    format!("Lab Cap #{idx}"),
                    IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
                    512_000,
                    256_000,
                    ShapingMode::IsolatedLab,
                );
                let _ = app.shaping_engine.add_policy(p);
                app.status_message = "Added new Isolated Lab policy.".to_string();
            }
        }
        KeyCode::Char('v') | KeyCode::Char('V') => {
            if app.active_tab == Tab::Policies {
                app.verify_selected_policy();
            }
        }
        KeyCode::Enter => match app.active_tab {
            Tab::Policies => app.request_apply_selected_policy(),
            Tab::Lab => app.run_selected_lab_scenario(),
            _ => {}
        },
        _ => {}
    }
}

fn handle_up(app: &mut App) {
    if app.focus == FocusArea::Nav {
        let idx = Tab::ALL
            .iter()
            .position(|t| *t == app.active_tab)
            .unwrap_or(0);
        let prev = if idx == 0 {
            Tab::ALL.len() - 1
        } else {
            idx - 1
        };
        app.active_tab = Tab::ALL[prev];
        return;
    }
    match app.active_tab {
        Tab::Devices => app.selected_device = app.selected_device.saturating_sub(1),
        Tab::Policies => app.selected_policy = app.selected_policy.saturating_sub(1),
        Tab::Lab => app.selected_scenario = app.selected_scenario.saturating_sub(1),
        _ => {}
    }
}

fn handle_down(app: &mut App) {
    if app.focus == FocusArea::Nav {
        let idx = Tab::ALL
            .iter()
            .position(|t| *t == app.active_tab)
            .unwrap_or(0);
        app.active_tab = Tab::ALL[(idx + 1) % Tab::ALL.len()];
        return;
    }
    match app.active_tab {
        Tab::Devices => {
            let max = app.filtered_devices().len().saturating_sub(1);
            app.selected_device = (app.selected_device + 1).min(max);
        }
        Tab::Policies => {
            let max = app.shaping_engine.policies.len().saturating_sub(1);
            app.selected_policy = (app.selected_policy + 1).min(max);
        }
        Tab::Lab => {
            let max = app.lab_scenarios.len().saturating_sub(1);
            app.selected_scenario = (app.selected_scenario + 1).min(max);
        }
        _ => {}
    }
}
