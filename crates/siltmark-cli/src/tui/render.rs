use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Cell, Clear, Paragraph, Row, Table, Wrap};
use siltmark_core::DormancyBand;

use crate::output::format_bytes;
use crate::tui::state::{AppState, UiMode};

pub fn draw(frame: &mut Frame<'_>, app: &mut AppState) {
    let area = frame.area();
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Min(5),
            Constraint::Length(2),
        ])
        .split(area);

    if let Some(&header_area) = chunks.first() {
        draw_header(frame, app, header_area);
    }
    if let Some(&body_area) = chunks.get(1) {
        draw_table(frame, app, body_area);
    }
    if let Some(&footer_area) = chunks.get(2) {
        draw_footer(frame, app, footer_area);
    }

    match &app.mode {
        UiMode::Scanning {
            roots_scanned,
            artifacts_found,
            latest,
        } => {
            let lines = vec![
                Line::from(format!(
                    "Roots scanned: {roots_scanned} | Artifacts found: {artifacts_found}"
                )),
                Line::from(if latest.is_empty() {
                    "Enumerating directories...".to_owned()
                } else {
                    latest.clone()
                }),
                Line::from(""),
                Line::from("Press Esc to cancel scan or q to quit."),
            ];
            draw_modal(frame, "Scanning", Color::Cyan, lines, 72, 8);
        }
        UiMode::Confirm {
            action,
            targets,
            estimated_bytes,
        } => {
            let is_perm = action.is_permanent();
            let prompt = if is_perm {
                "Press 'y' to PERMANENTLY DELETE (cannot undo), or 'n'/Esc to cancel."
            } else {
                "Press 'y'/Enter to proceed, or 'n'/Esc to cancel."
            };
            let mut lines = vec![
                Line::from(Span::styled(
                    format!(
                        "Action: {} ({} target{}, est. {})",
                        action.label(),
                        targets.len(),
                        if targets.len() == 1 { "" } else { "s" },
                        format_bytes(*estimated_bytes)
                    ),
                    Style::default().add_modifier(Modifier::BOLD),
                )),
                Line::from(""),
            ];
            for target in targets.iter().take(5) {
                let (display, _) = target.display_dos_lossy();
                lines.push(Line::from(format!("  - {display}")));
            }
            if targets.len() > 5 {
                lines.push(Line::from(format!("  ... and {} more", targets.len() - 5)));
            }
            lines.push(Line::from(""));
            lines.push(Line::from(prompt));
            let color = if is_perm { Color::Red } else { Color::Yellow };
            let height = u16::try_from(lines.len().saturating_add(3))
                .unwrap_or(14)
                .min(18);
            draw_modal(frame, "Confirm Action", color, lines, 78, height);
        }
        UiMode::Running {
            label,
            completed,
            total,
            current,
        } => {
            let lines = vec![
                Line::from(format!("{label}: {completed}/{total}")),
                Line::from(current.clone()),
                Line::from(""),
                Line::from("Press Esc to request cooperative cancellation."),
            ];
            draw_modal(frame, "Executing", Color::Yellow, lines, 76, 8);
        }
        UiMode::ResultSummary {
            title,
            lines,
            should_refresh,
        } => {
            let mut content: Vec<Line<'_>> = lines.iter().map(|l| Line::from(l.clone())).collect();
            content.push(Line::from(""));
            content.push(Line::from(if *should_refresh {
                "Press Enter, Space, or Esc to refresh & continue."
            } else {
                "Press Enter, Space, or Esc to return."
            }));
            let height = u16::try_from(content.len().saturating_add(3))
                .unwrap_or(14)
                .min(20);
            draw_modal(frame, title, Color::Green, content, 78, height);
        }
        UiMode::Help => {
            let lines = vec![
                Line::from("j/k, Up/Down  Move   | g/G, Home/End  Jump | PgUp/PgDn  Page"),
                Line::from("Space         Toggle | a / n          Select all / Clear"),
                Line::from("s             Sort   | f              Filter ecosystem"),
                Line::from("c             Algo   | i              Inspect (read-only)"),
                Line::from("x             Compact| u              Decompress"),
                Line::from("d             Trash  | D (Shift+D)    Permanent delete"),
                Line::from("r             Rescan | ?              Help | q/Esc  Quit"),
                Line::from(""),
                Line::from("Press Esc, ?, q, or Enter to close."),
            ];
            draw_modal(frame, "Keybindings", Color::Cyan, lines, 78, 13);
        }
        UiMode::Browse => {}
    }
}

fn draw_header(frame: &mut Frame<'_>, app: &AppState, area: Rect) {
    let mode_label = if app.use_mft { "$MFT" } else { "Walk" };
    let filter_label = app.ecosystem_filter.map_or("all", |e| e.as_str());
    let line1 = Line::from(vec![
        Span::styled(
            " Siltmark ",
            Style::default()
                .fg(Color::Black)
                .bg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw(format!(
            "  Mode: {mode_label} | Algo: {} | Filter: {filter_label} | Sort: {}",
            app.algo.as_str(),
            app.sort.label()
        )),
    ]);
    let totals = &app.snapshot.total_sizes;
    let total_count = app.snapshot.artifacts.len();
    let count_display = if app.ecosystem_filter.is_some() {
        format!("{}/{total_count}", app.filtered_indices.len())
    } else {
        total_count.to_string()
    };
    let line2 = Line::from(format!(
        " Artifacts: {count_display} | Alloc: {} | Unique: {} | Shared: {} | Selected: {} ({})",
        format_bytes(totals.allocated_bytes),
        format_bytes(totals.unique_allocated_bytes),
        format_bytes(totals.shared_hardlink_bytes),
        app.selected.len(),
        format_bytes(app.selected_bytes()),
    ));
    let header =
        Paragraph::new(vec![line1, line2]).block(Block::default().borders(Borders::BOTTOM));
    frame.render_widget(header, area);
}

fn draw_table(frame: &mut Frame<'_>, app: &mut AppState, area: Rect) {
    if app.filtered_indices.is_empty() {
        let msg = if matches!(app.mode, UiMode::Scanning { .. }) {
            "Scanning..."
        } else {
            "No matching build artifacts found. Press 'r' to rescan or 'f' to change filter."
        };
        let empty =
            Paragraph::new(msg).block(Block::default().borders(Borders::ALL).title("Artifacts"));
        frame.render_widget(empty, area);
        return;
    }

    let header = Row::new(vec![
        "SEL",
        "ECOSYSTEM",
        "ALLOC",
        "UNIQUE",
        "BAND",
        "AGE",
        "PATH",
    ])
    .style(
        Style::default()
            .fg(Color::Cyan)
            .add_modifier(Modifier::BOLD),
    )
    .bottom_margin(1);

    let rows: Vec<Row<'_>> = app
        .filtered_indices
        .iter()
        .filter_map(|&idx| {
            let art = app.snapshot.artifacts.get(idx)?;
            let mark = if art.self_excluded {
                "[-]"
            } else if app.selected.contains(&idx) {
                "[x]"
            } else {
                "[ ]"
            };
            let age = art
                .age_days
                .map_or_else(|| "-".to_owned(), |d| format!("{d}d"));
            let (dos_path, _) = art.path.display_dos_lossy();
            let path_display = if art.self_excluded {
                format!("{dos_path} [self-excluded]")
            } else {
                dos_path
            };
            let band_color = match art.dormancy_band {
                DormancyBand::Active => Color::Green,
                DormancyBand::Cooling => Color::Yellow,
                DormancyBand::Dormant => Color::LightRed,
                DormancyBand::Stale => Color::Red,
                DormancyBand::Unknown => Color::DarkGray,
            };
            let row_style = if art.self_excluded {
                Style::default().fg(Color::DarkGray)
            } else {
                Style::default()
            };
            Some(
                Row::new(vec![
                    Cell::from(mark),
                    Cell::from(art.ecosystem.as_str()),
                    Cell::from(format_bytes(art.sizes.allocated_bytes)),
                    Cell::from(format_bytes(art.sizes.unique_allocated_bytes)),
                    Cell::from(art.dormancy_band.as_str()).style(Style::default().fg(band_color)),
                    Cell::from(age),
                    Cell::from(path_display),
                ])
                .style(row_style),
            )
        })
        .collect();

    let widths = [
        Constraint::Length(3),
        Constraint::Length(12),
        Constraint::Length(10),
        Constraint::Length(10),
        Constraint::Length(8),
        Constraint::Length(5),
        Constraint::Min(12),
    ];

    let table = Table::new(rows, widths)
        .header(header)
        .column_spacing(1)
        .block(Block::default().borders(Borders::ALL).title("Artifacts"))
        .row_highlight_style(
            Style::default()
                .bg(Color::DarkGray)
                .add_modifier(Modifier::BOLD),
        )
        .highlight_symbol("> ");

    frame.render_stateful_widget(table, area, &mut app.table_state);
}

fn draw_footer(frame: &mut Frame<'_>, app: &AppState, area: Rect) {
    let hints = Line::from(
        " j/k Move | Space Select | a/n All/None | s Sort | f Filter | c Algo | i Inspect | x Compact | u Decomp | d Trash | D Perm | r Rescan | ? Help | q Quit",
    );
    let status_text = app.status.as_deref().unwrap_or("");
    let status = Line::from(Span::styled(
        format!(" {status_text}"),
        Style::default().fg(Color::Yellow),
    ));
    let footer = Paragraph::new(vec![hints, status]);
    frame.render_widget(footer, area);
}

fn draw_modal(
    frame: &mut Frame<'_>,
    title: &str,
    border_color: Color,
    lines: Vec<Line<'_>>,
    percent_x: u16,
    height: u16,
) {
    let area = centered_rect(percent_x, height, frame.area());
    frame.render_widget(Clear, area);
    let block = Block::default()
        .title(format!(" {title} "))
        .borders(Borders::ALL)
        .border_style(Style::default().fg(border_color));
    let paragraph = Paragraph::new(lines)
        .block(block)
        .wrap(Wrap { trim: false });
    frame.render_widget(paragraph, area);
}

fn centered_rect(percent_x: u16, height: u16, area: Rect) -> Rect {
    let clamped_h = height.min(area.height.max(3));
    let vertical = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Fill(1),
            Constraint::Length(clamped_h),
            Constraint::Fill(1),
        ])
        .split(area);
    let middle = vertical.get(1).copied().unwrap_or(area);
    let horizontal = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage((100u16.saturating_sub(percent_x)) / 2),
            Constraint::Percentage(percent_x),
            Constraint::Percentage((100u16.saturating_sub(percent_x)) / 2),
        ])
        .split(middle);
    horizontal.get(1).copied().unwrap_or(middle)
}
