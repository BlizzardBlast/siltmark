use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Cell, Clear, Paragraph, Row, Table, Wrap};
use siltmark_core::DormancyBand;

use crate::output::format_bytes;
use crate::tui::state::{AppState, ResultTone, UiMode};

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
            let modal_inner_w = modal_inner_width(frame.area(), 72);
            let detail = if latest.is_empty() {
                truncate_end("Enumerating directories...", modal_inner_w)
            } else {
                truncate_path_middle(latest, "", modal_inner_w)
            };
            draw_progress_modal(
                frame,
                "Scanning",
                Color::Cyan,
                72,
                &format!("Roots scanned: {roots_scanned} | Artifacts found: {artifacts_found}"),
                &detail,
                "Press Esc to cancel scan or q to quit.",
            );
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
            let max_h = frame.area().height.saturating_sub(2).max(3);
            let modal_inner_w = modal_inner_width(frame.area(), 78);
            let max_inner_rows = usize::from(max_h.saturating_sub(2));
            let header_line = Line::from(Span::styled(
                format!(
                    "Action: {} ({} target{}, est. {})",
                    action.label(),
                    targets.len(),
                    if targets.len() == 1 { "" } else { "s" },
                    format_bytes(*estimated_bytes)
                ),
                Style::default().add_modifier(Modifier::BOLD),
            ));
            let prompt_line = Line::from(prompt);
            let header_rows = wrapped_line_count(&header_line, modal_inner_w);
            let prompt_rows = wrapped_line_count(&prompt_line, modal_inner_w);

            let mut lines = Vec::new();
            let mut remaining = max_inner_rows;
            if header_rows.saturating_add(prompt_rows) <= max_inner_rows {
                lines.push(header_line);
                remaining = remaining.saturating_sub(header_rows);
            }

            let budget_for_targets = remaining.saturating_sub(prompt_rows);
            let include_top_sep =
                !lines.is_empty() && budget_for_targets >= 4 && !targets.is_empty();
            let min_target_rows = targets.len().min(2);
            let include_bottom_sep = budget_for_targets
                >= min_target_rows.saturating_add(usize::from(include_top_sep) + 1);
            let sep_rows = usize::from(include_top_sep) + usize::from(include_bottom_sep);
            let target_row_budget = budget_for_targets.saturating_sub(sep_rows);

            if include_top_sep {
                lines.push(Line::from(""));
            }

            let max_shown = targets.len().min(5);
            let preview_w = modal_inner_w.saturating_sub(4);
            let shown_count = if target_row_budget == 0 || targets.is_empty() {
                0
            } else if targets.len() <= target_row_budget && targets.len() <= 5 {
                targets.len()
            } else {
                max_shown.min(target_row_budget.saturating_sub(1))
            };
            for target in targets.iter().take(shown_count) {
                let (display, _) = target.display_dos_lossy();
                let line_text = if preview_w == 0 {
                    truncate_end(&format!("- {display}"), modal_inner_w)
                } else {
                    let short = truncate_path_middle(&display, "", preview_w);
                    format!("  - {short}")
                };
                lines.push(Line::from(line_text));
            }
            let hidden = targets.len().saturating_sub(shown_count);
            if hidden > 0 && shown_count > 0 && target_row_budget > 0 {
                lines.push(Line::from(truncate_end(
                    &format!("  ... and {hidden} more"),
                    modal_inner_w,
                )));
            }
            if include_bottom_sep && !lines.is_empty() {
                lines.push(Line::from(""));
            }
            lines.push(prompt_line);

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
            let modal_inner_w = modal_inner_width(frame.area(), 76);
            let clean_cur = sanitize_single_line(current);
            let detail = if clean_cur.is_empty() {
                String::new()
            } else {
                truncate_path_middle(&clean_cur, "", modal_inner_w)
            };
            draw_progress_modal(
                frame,
                "Executing",
                Color::Yellow,
                76,
                &format!("{label}: {completed}/{total}"),
                &detail,
                "Press Esc to request cooperative cancellation.",
            );
        }
        UiMode::ResultSummary {
            title,
            lines,
            should_refresh,
            tone,
        } => {
            let max_h = frame.area().height.saturating_sub(2).max(3);
            let modal_inner_w = modal_inner_width(frame.area(), 78);
            let prompt = if *should_refresh {
                "Press Enter, Space, or Esc to refresh & continue."
            } else {
                "Press Enter, Space, or Esc to return."
            };
            // Always reserve room for blank line + dismiss prompt inside `max_h` (`CR7-P3-006`).
            let max_inner_rows = usize::from(max_h.saturating_sub(2));
            let prompt_rows = wrapped_line_count(&Line::from(prompt), modal_inner_w);
            let sep_rows = usize::from(max_inner_rows > prompt_rows);
            let body_row_budget =
                max_inner_rows.saturating_sub(prompt_rows.saturating_add(sep_rows));
            let mut content: Vec<Line<'_>> = Vec::new();
            let mut used_rows = 0usize;
            for (idx, line) in lines.iter().enumerate() {
                if used_rows >= body_row_budget {
                    let hidden = lines.len().saturating_sub(idx);
                    if let Some(last) = content.last_mut() {
                        *last = Line::from(truncate_end(
                            &format!("... ({} more line(s) truncated)", hidden.saturating_add(1)),
                            modal_inner_w,
                        ));
                    }
                    break;
                }
                let truncated = truncate_end(line, modal_inner_w);
                let l = Line::from(truncated);
                let rows = wrapped_line_count(&l, modal_inner_w);
                if used_rows.saturating_add(rows) > body_row_budget {
                    let remaining = lines.len().saturating_sub(idx);
                    content.push(Line::from(truncate_end(
                        &format!("... ({remaining} more line(s) truncated)"),
                        modal_inner_w,
                    )));
                    break;
                }
                content.push(l);
                used_rows = used_rows.saturating_add(rows);
            }
            if !content.is_empty() {
                content.push(Line::from(""));
            }
            content.push(Line::from(prompt));
            let border_color = match tone {
                ResultTone::Ok => Color::Green,
                ResultTone::Warn => Color::Yellow,
                ResultTone::Error => Color::Red,
            };
            let height = u16::try_from(content.len().saturating_add(3))
                .unwrap_or(14)
                .min(20);
            draw_modal(frame, title, border_color, content, 78, height);
        }
        UiMode::Help => {
            let max_h = frame.area().height.saturating_sub(2).max(3);
            let modal_inner_w = modal_inner_width(frame.area(), 78);
            let body_lines: &[&str] = if modal_inner_w >= 61 {
                &[
                    "j/k, Up/Down  Move    | g/G, Home/End  Jump | PgUp/PgDn  Page",
                    "Space         Toggle  | a / n          Select all / Clear",
                    "s             Sort    | f              Filter ecosystem",
                    "c             Algo    | i              Inspect (read-only)",
                    "x             Compact | u              Decompress",
                    "d             Trash   | D (Shift+D)    Permanent delete",
                    "r             Rescan  | ?              Help | q/Esc  Quit",
                ]
            } else {
                &[
                    "j/k, Up/Down Move | g/G Jump | PgUp/PgDn Page",
                    "Space Toggle | a/n All/Clear | s Sort | f Filter",
                    "c Algo | i Inspect | x Compact | u Decompress",
                    "d Trash | D Perm delete | r Rescan | ? Help | q Quit",
                ]
            };
            let prompt = "Press Esc, ?, q, or Enter to close.";
            let max_inner_rows = usize::from(max_h.saturating_sub(2));
            let prompt_rows = wrapped_line_count(&Line::from(prompt), modal_inner_w);
            let sep_rows = usize::from(max_inner_rows > prompt_rows);
            let body_budget = max_inner_rows.saturating_sub(prompt_rows.saturating_add(sep_rows));
            let mut lines: Vec<Line<'_>> = Vec::new();
            let mut used = 0usize;
            for &entry in body_lines {
                let l = Line::from(truncate_end(entry, modal_inner_w));
                let rows = wrapped_line_count(&l, modal_inner_w);
                if used.saturating_add(rows) > body_budget {
                    break;
                }
                lines.push(l);
                used = used.saturating_add(rows);
            }
            if !lines.is_empty() && sep_rows > 0 {
                lines.push(Line::from(""));
            }
            lines.push(Line::from(prompt));
            let height = u16::try_from(lines.len().saturating_add(3))
                .unwrap_or(13)
                .min(13);
            draw_modal(frame, "Keybindings", Color::Cyan, lines, 78, height);
        }
        UiMode::Browse => {}
    }
}

fn draw_header(frame: &mut Frame<'_>, app: &AppState, area: Rect) {
    let mode_label = if app.use_mft { "$MFT" } else { "Walk" };
    let filter_label = app.ecosystem_filter.map_or("all", |e| e.as_str());
    let badge = " Siltmark ";
    let line1_rest = truncate_end(
        &format!(
            "  Mode: {mode_label} | Algo: {} | Filter: {filter_label} | Sort: {}",
            app.algo.as_str(),
            app.sort.label()
        ),
        usize::from(area.width).saturating_sub(badge.len()),
    );
    let line1 = Line::from(vec![
        Span::styled(
            badge,
            Style::default()
                .fg(Color::Black)
                .bg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw(line1_rest),
    ]);
    let totals = &app.snapshot.total_sizes;
    let total_count = app.snapshot.artifacts.len();
    let count_display = if app.ecosystem_filter.is_some() {
        format!("{}/{total_count}", app.filtered_indices.len())
    } else {
        total_count.to_string()
    };
    let line2_raw = if area.width < 90 {
        format!(
            " Items: {count_display} | Alloc: {} | Uniq: {} | Sel: {} ({})",
            format_bytes(totals.allocated_bytes),
            format_bytes(totals.unique_allocated_bytes),
            app.selected.len(),
            format_bytes(app.selected_bytes()),
        )
    } else {
        format!(
            " Artifacts: {count_display} | Alloc: {} | Unique: {} | Shared: {} | Selected: {} ({})",
            format_bytes(totals.allocated_bytes),
            format_bytes(totals.unique_allocated_bytes),
            format_bytes(totals.shared_hardlink_bytes),
            app.selected.len(),
            format_bytes(app.selected_bytes()),
        )
    };
    let line2 = Line::from(truncate_end(&line2_raw, usize::from(area.width)));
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
        let empty = Paragraph::new(msg)
            .wrap(Wrap { trim: false })
            .block(Block::default().borders(Borders::ALL).title("Artifacts"));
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
            let path_width = usize::from(area.width).saturating_sub(58).max(12);
            let suffix = if art.self_excluded {
                " [self-excluded]"
            } else {
                ""
            };
            let path_display = truncate_path_middle(&dos_path, suffix, path_width);
            let band_color = match art.dormancy_band {
                DormancyBand::Active => Color::Green,
                DormancyBand::Cooling => Color::Yellow,
                DormancyBand::Dormant => Color::LightRed,
                DormancyBand::Stale => Color::Red,
                // Avoid DarkGray-on-DarkGray when the row is highlighted (`CR7-P2-006`).
                DormancyBand::Unknown => Color::Gray,
            };
            let row_style = if art.self_excluded {
                Style::default().fg(Color::Gray)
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
    let hints = Line::from(footer_hints(area.width));
    let status_text = app.status.as_deref().unwrap_or("");
    let status = Line::from(Span::styled(
        truncate_end(
            &format!(" {}", sanitize_single_line(status_text)),
            usize::from(area.width),
        ),
        Style::default().fg(Color::Yellow),
    ));
    let footer = Paragraph::new(vec![hints, status]);
    frame.render_widget(footer, area);
}

fn footer_hints(width: u16) -> String {
    if width >= 140 {
        " j/k Move | Space Select | a/n All | s Sort | f Filter | c Algo | i Inspect | x Compact | u Decomp | d/D Purge | r Rescan | ? Help | q Quit".to_owned()
    } else if width >= 116 {
        " j/k Move | Space Sel | s Sort | f Filter | c Algo | i Inspect | x Compact | u Decomp | d/D Purge | ? Help | q Quit".to_owned()
    } else if width >= 76 {
        " j/k Move | Space Sel | i Inspect | x Compact | d/D Purge | ? Help | q Quit".to_owned()
    } else {
        truncate_end(
            " j/k | Space | x Compact | ? Help | q Quit",
            usize::from(width),
        )
    }
}

fn sanitize_single_line(text: &str) -> std::borrow::Cow<'_, str> {
    if !text.chars().any(char::is_control) {
        return std::borrow::Cow::Borrowed(text);
    }
    std::borrow::Cow::Owned(
        text.chars()
            .map(|c| if c.is_control() { ' ' } else { c })
            .collect(),
    )
}

fn modal_inner_width(area: Rect, percent_x: u16) -> usize {
    let effective_pct = if area.width < 90 {
        percent_x.clamp(92, 100)
    } else {
        percent_x
    };
    usize::from(
        centered_rect(effective_pct, 8, area)
            .width
            .saturating_sub(2),
    )
    .max(1)
}

fn display_width(text: &str) -> usize {
    Span::raw(text).width()
}

fn char_width(ch: char) -> usize {
    let mut buf = [0u8; 4];
    Span::raw(&*ch.encode_utf8(&mut buf)).width()
}

fn truncate_end(text: &str, max_cols: usize) -> String {
    let clean = sanitize_single_line(text);
    if display_width(&clean) <= max_cols {
        return clean.into_owned();
    }
    if max_cols <= 3 {
        return ".".repeat(max_cols);
    }
    let budget = max_cols - 3;
    let mut used = 0usize;
    let mut out = String::new();
    for ch in clean.chars() {
        let cw = char_width(ch);
        if used.saturating_add(cw) > budget {
            break;
        }
        out.push(ch);
        used = used.saturating_add(cw);
    }
    out.push_str("...");
    out
}

fn truncate_path_middle(path: &str, suffix: &str, max_cols: usize) -> String {
    let clean_path = sanitize_single_line(path);
    let clean_suffix = sanitize_single_line(suffix);
    let full_width = display_width(&clean_path).saturating_add(display_width(&clean_suffix));
    if full_width <= max_cols {
        return format!("{clean_path}{clean_suffix}");
    }
    let suffix_width = display_width(&clean_suffix);
    if suffix_width > 0 && max_cols <= suffix_width.saturating_add(6) {
        return truncate_end(&format!("{clean_path}{clean_suffix}"), max_cols);
    }
    let path_budget = max_cols.saturating_sub(suffix_width);
    let chars: Vec<char> = clean_path.chars().collect();
    let has_drive = matches!(
        (chars.first(), chars.get(1), chars.get(2)),
        (Some(c), Some(':'), Some('\\' | '/')) if c.is_ascii_alphabetic()
    );
    let prefix_len: usize = if has_drive && path_budget >= 8 { 3 } else { 0 };
    if path_budget <= prefix_len.saturating_add(3) {
        return truncate_end(&format!("{clean_path}{clean_suffix}"), max_cols);
    }
    let tail_budget = path_budget.saturating_sub(prefix_len + 3);
    let mut used = 0usize;
    let mut raw_start = chars.len();
    for (idx, &ch) in chars.iter().enumerate().rev() {
        let cw = char_width(ch);
        if used.saturating_add(cw) > tail_budget {
            break;
        }
        used = used.saturating_add(cw);
        raw_start = idx;
    }
    // Never orphan a leading combining mark onto the ellipsis (`CR10-P2-010`).
    while chars.get(raw_start).is_some_and(|&c| char_width(c) == 0) {
        raw_start += 1;
    }
    // Align tail start to a path separator so `C:\...\<tail>` stays consistent (`CR7-P2-007`).
    let aligned_start = if let Some(tail) = chars.get(raw_start..)
        && let Some(rel) = tail.iter().position(|&c| matches!(c, '\\' | '/'))
        && raw_start + rel + 1 < chars.len()
    {
        raw_start + rel
    } else {
        raw_start
    };
    let mut out: String = chars.iter().take(prefix_len).collect();
    out.push_str("...");
    out.extend(chars.iter().skip(aligned_start));
    out.push_str(&clean_suffix);
    out
}

fn wrapped_line_count(line: &Line<'_>, max_width: usize) -> usize {
    if max_width == 0 {
        return 1;
    }
    let text: String = line.spans.iter().map(|s| s.content.as_ref()).collect();
    if text.is_empty() {
        return 1;
    }
    let mut rows = 1usize;
    let mut col = 0usize;
    let chars: Vec<char> = text.chars().collect();
    let mut idx = 0usize;
    while let Some(&ch) = chars.get(idx) {
        let is_ws = ch.is_whitespace();
        let start = idx;
        while let Some(&next) = chars.get(idx) {
            if next.is_whitespace() != is_ws {
                break;
            }
            idx += 1;
        }
        let Some(run) = chars.get(start..idx) else {
            continue;
        };
        let run_width: usize = run
            .iter()
            .fold(0usize, |acc, &c| acc.saturating_add(char_width(c)));
        if col == 0 {
            if run_width <= max_width {
                col = run_width;
            } else {
                // Step character-by-character so wide CJK chars at odd widths match ratatui.
                for &c in run {
                    let cw = char_width(c);
                    if col > 0 && col.saturating_add(cw) > max_width {
                        rows = rows.saturating_add(1);
                        col = cw;
                    } else {
                        col = col.saturating_add(cw);
                    }
                }
            }
        } else if col.saturating_add(run_width) <= max_width {
            col = col.saturating_add(run_width);
        } else if is_ws {
            for &c in run {
                let cw = char_width(c);
                if col > 0 && col.saturating_add(cw) > max_width {
                    rows = rows.saturating_add(1);
                    col = cw;
                } else {
                    col = col.saturating_add(cw);
                }
            }
        } else {
            rows = rows.saturating_add(1);
            col = 0;
            for &c in run {
                let cw = char_width(c);
                if col > 0 && col.saturating_add(cw) > max_width {
                    rows = rows.saturating_add(1);
                    col = cw;
                } else {
                    col = col.saturating_add(cw);
                }
            }
        }
    }
    rows
}

fn draw_progress_modal(
    frame: &mut Frame<'_>,
    title: &str,
    color: Color,
    percent_x: u16,
    header: &str,
    detail: &str,
    prompt: &str,
) {
    let max_h = frame.area().height.saturating_sub(2).max(3);
    let max_inner_rows = usize::from(max_h.saturating_sub(2));
    let modal_inner_w = modal_inner_width(frame.area(), percent_x);
    let prompt_line = Line::from(prompt);
    let prompt_rows = wrapped_line_count(&prompt_line, modal_inner_w);
    let body_budget = max_inner_rows.saturating_sub(prompt_rows);
    let mut lines = Vec::new();
    let mut used = 0usize;
    if used < body_budget {
        lines.push(Line::from(truncate_end(header, modal_inner_w)));
        used += 1;
    }
    if !detail.is_empty() && used < body_budget {
        lines.push(Line::from(detail.to_owned()));
        used += 1;
    }
    if used > 0 && used < body_budget {
        lines.push(Line::from(""));
    }
    lines.push(prompt_line);
    draw_modal(frame, title, color, lines, percent_x, 8);
}

fn draw_modal(
    frame: &mut Frame<'_>,
    title: &str,
    border_color: Color,
    lines: Vec<Line<'_>>,
    percent_x: u16,
    min_height: u16,
) {
    let effective_pct = if frame.area().width < 90 {
        percent_x.clamp(92, 100)
    } else {
        percent_x
    };
    let approx_rect = centered_rect(effective_pct, min_height, frame.area());
    let inner_w = usize::from(approx_rect.width.saturating_sub(2)).max(1);
    let wrapped_lines: usize = lines.iter().map(|l| wrapped_line_count(l, inner_w)).sum();
    let max_h = frame.area().height.saturating_sub(2).max(3);
    let height = u16::try_from(wrapped_lines.saturating_add(2))
        .unwrap_or(max_h)
        .max(min_height)
        .min(max_h);
    let area = centered_rect(effective_pct, height, frame.area());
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

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::collections::BTreeMap;

    use ratatui::Terminal;
    use ratatui::backend::TestBackend;
    use siltmark_core::{
        ActivitySource, ArtifactMatch, CompressionAlgorithm, Ecosystem, PurgeMode, ScanSnapshot,
        SizeMetrics, VerbatimPath,
    };

    use super::*;
    use crate::tui::state::PendingAction;

    fn buffer_text(terminal: &Terminal<TestBackend>) -> String {
        let buf = terminal.backend().buffer();
        let area = *buf.area();
        let mut out = String::new();
        for y in 0..area.height {
            for x in 0..area.width {
                if let Some(cell) = buf.cell((x, y)) {
                    out.push_str(cell.symbol());
                }
            }
            out.push('\n');
        }
        out
    }

    fn mk_artifact(path: &str, eco: Ecosystem, alloc: u64, self_excl: bool) -> ArtifactMatch {
        let vp = VerbatimPath::from_verbatim_str(path).unwrap();
        let root = vp.parent().unwrap_or_else(|| vp.clone());
        ArtifactMatch {
            detector_id: "test",
            ecosystem: eco,
            path: vp,
            project_root: root,
            sizes: SizeMetrics {
                logical_bytes: alloc,
                allocated_bytes: alloc,
                unique_allocated_bytes: alloc,
                shared_hardlink_bytes: 0,
                file_count: 1,
                hardlinked_file_count: 0,
            },
            dormancy_band: DormancyBand::Active,
            age_days: Some(0),
            activity_source: ActivitySource::SourceMtime,
            self_excluded: self_excl,
            skipped: BTreeMap::new(),
        }
    }

    #[test]
    fn truncate_end_is_utf8_safe_and_handles_tiny_widths() {
        assert_eq!(truncate_end("hello", 10), "hello");
        assert_eq!(truncate_end("hello world", 8), "hello...");
        assert_eq!(truncate_end("café_résumé", 7), "café...");
        assert_eq!(truncate_end("abcdef", 3), "...");
        assert_eq!(truncate_end("abcdef", 2), "..");
        assert_eq!(truncate_end("abcdef", 0), "");
    }

    #[test]
    fn truncate_path_middle_preserves_drive_tail_and_suffix() {
        let full = r"C:\Users\fdsur\AppData\Local\Temp\siltmark_tui_smoke\rust_demo\target";
        assert_eq!(truncate_path_middle(full, "", 100), full);

        let mid = truncate_path_middle(full, "", 40);
        assert!(mid.starts_with(r"C:\..."), "got: {mid}");
        assert!(mid.ends_with(r"rust_demo\target"), "got: {mid}");
        assert!(
            mid.chars().count() <= 40,
            "len={}: {mid}",
            mid.chars().count()
        );

        let with_suffix = truncate_path_middle(full, " [self-excluded]", 48);
        assert!(with_suffix.starts_with(r"C:\..."), "got: {with_suffix}");
        assert!(
            with_suffix.ends_with(" [self-excluded]"),
            "got: {with_suffix}"
        );
        assert!(
            with_suffix.contains(r"rust_demo\target"),
            "got: {with_suffix}"
        );
        assert!(
            with_suffix.chars().count() <= 48,
            "len={}: {with_suffix}",
            with_suffix.chars().count()
        );

        let tiny = truncate_path_middle(full, " [self-excluded]", 10);
        assert!(tiny.chars().count() <= 10, "got: {tiny}");

        // Non-ASCII UTF-8 safety
        let utf8 = r"C:\dev\projét\日本語\build\target";
        let cut = truncate_path_middle(utf8, "", 22);
        assert!(cut.starts_with(r"C:\..."), "got: {cut}");
        assert!(cut.ends_with("target"), "got: {cut}");
    }

    #[test]
    fn footer_hints_fit_without_clipping_at_80_120_140() {
        for (w, h) in [(80u16, 24u16), (120u16, 30u16), (140u16, 35u16)] {
            let hints = footer_hints(w);
            assert!(
                hints.chars().count() <= usize::from(w),
                "width {w}: hints len {} > {w}: {hints}",
                hints.chars().count()
            );
            assert!(hints.contains("? Help | q Quit"), "width {w}: {hints}");

            let mut terminal = Terminal::new(TestBackend::new(w, h)).unwrap();
            let mut app = AppState::new(CompressionAlgorithm::Lzx, false, false, false);
            app.set_snapshot(ScanSnapshot {
                artifacts: vec![mk_artifact(
                    r"\\?\C:\Users\fdsur\AppData\Local\Temp\siltmark_tui_smoke\rust_demo\target",
                    Ecosystem::Rust,
                    393_216,
                    false,
                )],
                ..ScanSnapshot::default()
            });
            terminal.draw(|f| draw(f, &mut app)).unwrap();
            let screen = buffer_text(&terminal);
            assert!(
                screen.contains("? Help | q Quit"),
                "width {w} clipped footer:\n{screen}"
            );
        }
    }

    #[test]
    fn narrow_table_keeps_tail_and_self_excluded_suffix() {
        let mut terminal = Terminal::new(TestBackend::new(100, 24)).unwrap();
        let mut app = AppState::new(CompressionAlgorithm::Lzx, false, false, false);
        app.set_snapshot(ScanSnapshot {
            artifacts: vec![
                mk_artifact(
                    r"\\?\C:\Users\fdsur\AppData\Local\Temp\siltmark_tui_smoke\rust_demo\target",
                    Ecosystem::Rust,
                    393_216,
                    false,
                ),
                mk_artifact(
                    r"\\?\C:\Users\fdsur\AppData\Local\Temp\siltmark_tui_smoke\self_proj\target",
                    Ecosystem::Rust,
                    131_072,
                    true,
                ),
            ],
            ..ScanSnapshot::default()
        });
        terminal.draw(|f| draw(f, &mut app)).unwrap();
        let screen = buffer_text(&terminal);
        assert!(
            screen.contains(r"rust_demo\target"),
            "missing tail in:\n{screen}"
        );
        assert!(
            screen.contains("[self-excluded]"),
            "missing [self-excluded] in:\n{screen}"
        );
    }

    #[test]
    fn help_modal_aligns_compact_pipe() {
        let mut terminal = Terminal::new(TestBackend::new(120, 30)).unwrap();
        let mut app = AppState::new(CompressionAlgorithm::Lzx, false, false, false);
        app.mode = UiMode::Help;
        terminal.draw(|f| draw(f, &mut app)).unwrap();
        let screen = buffer_text(&terminal);
        assert!(
            screen.contains("Compact |"),
            "missing 'Compact |' in:\n{screen}"
        );
        let pipe_cols: Vec<usize> = screen
            .lines()
            .filter_map(|line| {
                if line.contains('│')
                    && (line.contains("Move    |")
                        || line.contains("Toggle  |")
                        || line.contains("Sort    |")
                        || line.contains("Algo    |")
                        || line.contains("Compact |")
                        || line.contains("Trash   |")
                        || line.contains("Rescan  |"))
                {
                    line.chars().position(|c| c == '|')
                } else {
                    None
                }
            })
            .collect();
        assert_eq!(pipe_cols.len(), 7, "expected 7 help rows:\n{screen}");
        let expected_col = pipe_cols.first().copied().unwrap();
        assert!(
            pipe_cols.iter().all(|&c| c == expected_col),
            "misaligned pipes {pipe_cols:?}:\n{screen}"
        );
    }

    #[test]
    fn confirm_modal_wraps_long_path_without_clipping_prompt_at_80x24() {
        let long_path = format!(
            r"\\?\C:\{}\rust_demo\target",
            "very_long_directory_segment_".repeat(4)
        );
        let mut terminal = Terminal::new(TestBackend::new(80, 24)).unwrap();
        let mut app = AppState::new(CompressionAlgorithm::Lzx, false, false, false);
        app.mode = UiMode::Confirm {
            action: PendingAction::Purge {
                mode: PurgeMode::Permanent,
            },
            targets: vec![VerbatimPath::from_verbatim_str(&long_path).unwrap()],
            estimated_bytes: 393_216,
        };
        terminal.draw(|f| draw(f, &mut app)).unwrap();
        let screen = buffer_text(&terminal);
        assert!(
            screen.contains("Press 'y' to PERMANENTLY DELETE"),
            "confirm prompt clipped at 80x24:\n{screen}"
        );
    }

    #[test]
    fn truncate_path_middle_respects_cjk_display_width() {
        let cjk = r"C:\Users\田中太郎\プロジェクト\日本語アプリ\target";
        let cut = truncate_path_middle(cjk, " [self-excluded]", 42);
        assert!(
            display_width(&cut) <= 42,
            "display width {} > 42: {cut}",
            display_width(&cut)
        );
        assert!(cut.ends_with(" [self-excluded]"), "got: {cut}");
        assert!(cut.contains("target"), "got: {cut}");
    }

    #[test]
    fn confirm_modal_five_long_paths_keep_prompt_visible_at_80x24() {
        let targets: Vec<VerbatimPath> = (0..5)
            .map(|i| {
                let p = format!(
                    r"\\?\C:\{}\proj_{i}\target",
                    "very_long_directory_segment_".repeat(5)
                );
                VerbatimPath::from_verbatim_str(&p).unwrap()
            })
            .collect();
        let mut terminal = Terminal::new(TestBackend::new(80, 24)).unwrap();
        let mut app = AppState::new(CompressionAlgorithm::Lzx, false, false, false);
        app.mode = UiMode::Confirm {
            action: PendingAction::Purge {
                mode: PurgeMode::Permanent,
            },
            targets,
            estimated_bytes: 5 * 393_216,
        };
        terminal.draw(|f| draw(f, &mut app)).unwrap();
        let screen = buffer_text(&terminal);
        assert!(
            screen.contains("Press 'y' to PERMANENTLY DELETE"),
            "confirm prompt clipped with 5 long paths at 80x24:\n{screen}"
        );
    }

    #[test]
    fn result_summary_uses_tone_border_color() {
        for (tone, expected) in [
            (ResultTone::Ok, Color::Green),
            (ResultTone::Warn, Color::Yellow),
            (ResultTone::Error, Color::Red),
        ] {
            let mut terminal = Terminal::new(TestBackend::new(80, 24)).unwrap();
            let mut app = AppState::new(CompressionAlgorithm::Lzx, false, false, false);
            app.mode = UiMode::ResultSummary {
                title: "Status".to_owned(),
                lines: vec!["detail".to_owned()],
                should_refresh: false,
                tone,
            };
            terminal.draw(|f| draw(f, &mut app)).unwrap();
            let buf = terminal.backend().buffer();
            let has_expected_border = (0..24u16).any(|y| {
                (0..80u16).any(|x| {
                    buf.cell((x, y))
                        .is_some_and(|c| c.symbol() == "┌" && c.fg == expected)
                })
            });
            assert!(
                has_expected_border,
                "expected border color {expected:?} for tone {tone:?}"
            );
        }
    }

    #[test]
    fn truncate_path_middle_keeps_separator_after_ellipsis() {
        let full = r"C:\Users\fdsur\AppData\Local\Temp\siltmark_tui_smoke\rust_demo\target";
        let cut = truncate_path_middle(full, "", 40);
        assert!(cut.starts_with(r"C:\...\"), "expected C:\\...\\ in: {cut}");
        assert!(cut.ends_with(r"rust_demo\target"), "got: {cut}");
        assert!(display_width(&cut) <= 40, "got: {cut}");
    }

    #[test]
    fn wrapped_line_count_handles_wide_cjk_at_odd_width() {
        // 5 fullwidth chars (10 display cols) at max_width=5 fit 2 chars/row -> 3 rows.
        let line = Line::from("日本語試験");
        assert_eq!(wrapped_line_count(&line, 5), 3);
    }

    #[test]
    fn result_summary_long_error_list_keeps_prompt_visible_at_80x24() {
        let lines: Vec<String> = (0..10)
            .map(|i| format!("Error {i}: C:\\{}\\{i}.bin", "long_segment_".repeat(8)))
            .collect();
        let mut terminal = Terminal::new(TestBackend::new(80, 24)).unwrap();
        let mut app = AppState::new(CompressionAlgorithm::Lzx, false, false, false);
        app.mode = UiMode::ResultSummary {
            title: "Errors".to_owned(),
            lines,
            should_refresh: false,
            tone: ResultTone::Error,
        };
        terminal.draw(|f| draw(f, &mut app)).unwrap();
        let screen = buffer_text(&terminal);
        assert!(
            screen.contains("Press Enter, Space, or Esc to return."),
            "dismiss prompt clipped at 80x24:\n{screen}"
        );
    }

    #[test]
    fn highlighted_self_excluded_and_unknown_band_are_not_darkgray_on_darkgray() {
        let mut art = mk_artifact(
            r"\\?\C:\dev\siltmark\target",
            Ecosystem::Rust,
            393_216,
            true,
        );
        art.dormancy_band = DormancyBand::Unknown;
        let mut terminal = Terminal::new(TestBackend::new(100, 20)).unwrap();
        let mut app = AppState::new(CompressionAlgorithm::Lzx, false, false, false);
        app.set_snapshot(ScanSnapshot {
            artifacts: vec![art],
            ..ScanSnapshot::default()
        });
        terminal.draw(|f| draw(f, &mut app)).unwrap();
        let buf = terminal.backend().buffer();
        for y in 0..20u16 {
            for x in 0..100u16 {
                if let Some(c) = buf.cell((x, y)) {
                    assert!(
                        !(c.fg == Color::DarkGray && c.bg == Color::DarkGray),
                        "unreadable DarkGray-on-DarkGray at ({x},{y}): {:?}",
                        c.symbol()
                    );
                }
            }
        }
    }

    #[test]
    fn result_summary_truncation_count_is_exact_and_tiny_height_keeps_prompt() {
        // At 60x16: max_h=14, max_inner_rows=12, prompt_rows=1, sep=1 -> body_row_budget=10.
        // Showing 9 body lines + 1 truncation marker hides 2 of 11 lines.
        let lines: Vec<String> = (0..11).map(|i| format!("Line {i}")).collect();
        let mut terminal = Terminal::new(TestBackend::new(60, 16)).unwrap();
        let mut app = AppState::new(CompressionAlgorithm::Lzx, false, false, false);
        app.mode = UiMode::ResultSummary {
            title: "Summary".to_owned(),
            lines,
            should_refresh: false,
            tone: ResultTone::Ok,
        };
        terminal.draw(|f| draw(f, &mut app)).unwrap();
        let screen = buffer_text(&terminal);
        assert!(
            screen.contains("... (2 more line(s) truncated)"),
            "expected exact hidden count (2) in:\n{screen}"
        );
        assert!(
            screen.contains("Press Enter, Space, or Esc to return."),
            "missing prompt in:\n{screen}"
        );

        // Tiny 40x6 terminal must not panic or let blank separator push prompt off-screen.
        let mut tiny = Terminal::new(TestBackend::new(40, 6)).unwrap();
        let mut app2 = AppState::new(CompressionAlgorithm::Lzx, false, false, false);
        app2.mode = UiMode::ResultSummary {
            title: "Tiny".to_owned(),
            lines: vec!["A".to_owned(), "B".to_owned(), "C".to_owned()],
            should_refresh: false,
            tone: ResultTone::Warn,
        };
        tiny.draw(|f| draw(f, &mut app2)).unwrap();
        let tiny_screen = buffer_text(&tiny);
        assert!(
            tiny_screen.contains("Press Enter, Space, or Esc"),
            "tiny prompt clipped:\n{tiny_screen}"
        );
    }

    #[test]
    fn confirm_modal_preserves_prompt_on_short_and_narrow_terminals() {
        let targets: Vec<VerbatimPath> = (0..6)
            .map(|i| {
                VerbatimPath::from_verbatim_str(&format!(
                    r"\\?\C:\Users\dev\projects\very-long-service-name-{i}\target"
                ))
                .unwrap()
            })
            .collect();

        // Short + narrow 40x12 terminal must still show the permanent-delete confirmation prompt.
        let mut short_narrow = Terminal::new(TestBackend::new(40, 12)).unwrap();
        let mut app1 = AppState::new(CompressionAlgorithm::Lzx, false, false, false);
        app1.mode = UiMode::Confirm {
            action: crate::tui::state::PendingAction::Purge {
                mode: siltmark_core::PurgeMode::Permanent,
            },
            targets: targets.clone(),
            estimated_bytes: 123_456,
        };
        short_narrow.draw(|f| draw(f, &mut app1)).unwrap();
        let screen1 = buffer_text(&short_narrow);
        assert!(
            screen1.contains("PERMANENTLY DELETE"),
            "40x12 confirm clipped PERMANENTLY DELETE:\n{screen1}"
        );
        assert!(
            screen1.contains("cancel."),
            "40x12 confirm clipped cancel prompt:\n{screen1}"
        );

        // 80x13 terminal: header(1) + prompt(1) => budget=7; top+bottom sep => target_row_budget=5
        // => 4 preview lines + "... and 2 more".
        let mut split_pane = Terminal::new(TestBackend::new(80, 13)).unwrap();
        let mut app2 = AppState::new(CompressionAlgorithm::Lzx, false, false, false);
        app2.mode = UiMode::Confirm {
            action: crate::tui::state::PendingAction::Purge {
                mode: siltmark_core::PurgeMode::Permanent,
            },
            targets: targets.clone(),
            estimated_bytes: 123_456,
        };
        split_pane.draw(|f| draw(f, &mut app2)).unwrap();
        let screen2 = buffer_text(&split_pane);
        assert!(
            screen2.contains("PERMANENTLY DELETE") && screen2.contains("cancel."),
            "80x13 confirm clipped prompt:\n{screen2}"
        );
        assert!(
            screen2.contains("... and 2 more"),
            "80x13 confirm expected '... and 2 more':\n{screen2}"
        );

        // Very narrow 18x10 terminal must not panic and must keep prompt visible.
        let mut tiny = Terminal::new(TestBackend::new(18, 10)).unwrap();
        let mut app3 = AppState::new(CompressionAlgorithm::Lzx, false, false, false);
        app3.mode = UiMode::Confirm {
            action: crate::tui::state::PendingAction::Purge {
                mode: siltmark_core::PurgeMode::Permanent,
            },
            targets,
            estimated_bytes: 123_456,
        };
        tiny.draw(|f| draw(f, &mut app3)).unwrap();
        let screen3 = buffer_text(&tiny);
        assert!(
            screen3.contains("cancel."),
            "18x10 confirm clipped cancel prompt:\n{screen3}"
        );
    }

    #[test]
    fn scanning_and_running_modals_keep_cancel_prompt_with_long_paths_on_short_terminals() {
        let deep = format!(r"C:\{}\target", "nested_dir\\".repeat(20));
        for (w, h) in [(40, 10), (60, 10), (40, 8), (40, 7)] {
            let mut term = Terminal::new(TestBackend::new(w, h)).unwrap();
            let mut app = AppState::new(CompressionAlgorithm::Lzx, false, false, false);
            app.mode = UiMode::Scanning {
                roots_scanned: 1,
                artifacts_found: 2,
                latest: deep.clone(),
            };
            term.draw(|f| draw(f, &mut app)).unwrap();
            let scan_screen = buffer_text(&term);
            assert!(
                scan_screen.contains("Press Esc to cancel") && scan_screen.contains("quit."),
                "{w}x{h} Scanning clipped cancel prompt:\n{scan_screen}"
            );

            app.mode = UiMode::Running {
                label: "Compact (lzx)".to_owned(),
                completed: 1,
                total: 3,
                current: deep.clone(),
            };
            term.draw(|f| draw(f, &mut app)).unwrap();
            let run_screen = buffer_text(&term);
            assert!(
                run_screen.contains("Press Esc to request"),
                "{w}x{h} Running clipped cancel prompt:\n{run_screen}"
            );
        }

        // Verify Running 50x8 and Scanning 24x9 (empty latest) keep full wrapped prompts.
        let mut t50 = Terminal::new(TestBackend::new(50, 8)).unwrap();
        let mut a50 = AppState::new(CompressionAlgorithm::Lzx, false, false, false);
        a50.mode = UiMode::Running {
            label: "Compact (lzx)".to_owned(),
            completed: 1,
            total: 3,
            current: deep,
        };
        t50.draw(|f| draw(f, &mut a50)).unwrap();
        let s50 = buffer_text(&t50);
        assert!(
            s50.contains("cancellation."),
            "50x8 Running clipped cancellation prompt:\n{s50}"
        );

        let mut t24 = Terminal::new(TestBackend::new(24, 9)).unwrap();
        let mut a24 = AppState::new(CompressionAlgorithm::Lzx, false, false, false);
        a24.mode = UiMode::Scanning {
            roots_scanned: 0,
            artifacts_found: 0,
            latest: String::new(),
        };
        t24.draw(|f| draw(f, &mut a24)).unwrap();
        let s24 = buffer_text(&t24);
        assert!(
            s24.contains("quit."),
            "24x9 Scanning clipped quit prompt:\n{s24}"
        );
    }

    #[test]
    fn confirm_modal_shows_targets_when_budget_is_two_and_no_leading_blank_without_header() {
        let targets: Vec<VerbatimPath> = (0..3)
            .map(|i| {
                VerbatimPath::from_verbatim_str(&format!(r"\\?\C:\work\proj_{i}\target")).unwrap()
            })
            .collect();

        // 80x8: max_h=6, max_inner_rows=4, header=1, prompt=1 -> budget_for_targets=2.
        // Should skip bottom separator so 1 target + "... and 2 more" are visible.
        let mut t80 = Terminal::new(TestBackend::new(80, 8)).unwrap();
        let mut a80 = AppState::new(CompressionAlgorithm::Lzx, false, false, false);
        a80.mode = UiMode::Confirm {
            action: crate::tui::state::PendingAction::Purge {
                mode: siltmark_core::PurgeMode::Permanent,
            },
            targets: targets.clone(),
            estimated_bytes: 1_024,
        };
        t80.draw(|f| draw(f, &mut a80)).unwrap();
        let s80 = buffer_text(&t80);
        assert!(
            s80.contains("proj_0\\target") && s80.contains("... and 2 more"),
            "80x8 Confirm dropped all previews:\n{s80}"
        );

        // 12x16: header omitted; row immediately below modal top border must not be blank.
        let mut t12 = Terminal::new(TestBackend::new(12, 16)).unwrap();
        let mut a12 = AppState::new(CompressionAlgorithm::Lzx, false, false, false);
        a12.mode = UiMode::Confirm {
            action: crate::tui::state::PendingAction::Purge {
                mode: siltmark_core::PurgeMode::Permanent,
            },
            targets,
            estimated_bytes: 1_024,
        };
        t12.draw(|f| draw(f, &mut a12)).unwrap();
        let buf = t12.backend().buffer();
        // Find top border of Confirm modal ('┌') and verify first inner row has non-space content.
        let mut top_y = None;
        for y in 0..16u16 {
            let row: String = (0..12u16)
                .filter_map(|x| {
                    buf.cell((x, y))
                        .map(|c| c.symbol().chars().next().unwrap_or(' '))
                })
                .collect();
            if row.contains('┌') {
                top_y = Some(y);
                break;
            }
        }
        if let Some(y) = top_y {
            let first_inner: String = (1..11u16)
                .filter_map(|x| {
                    buf.cell((x, y + 1))
                        .map(|c| c.symbol().chars().next().unwrap_or(' '))
                })
                .collect();
            assert!(
                !first_inner.trim().is_empty(),
                "12x16 Confirm rendered leading blank line inside modal"
            );
        }
    }

    #[test]
    fn help_modal_keeps_close_prompt_on_narrow_and_short_terminals() {
        for (w, h) in [(60, 16), (80, 12)] {
            let mut term = Terminal::new(TestBackend::new(w, h)).unwrap();
            let mut app = AppState::new(CompressionAlgorithm::Lzx, false, false, false);
            app.mode = UiMode::Help;
            term.draw(|f| draw(f, &mut app)).unwrap();
            let screen = buffer_text(&term);
            assert!(
                screen.contains("Press Esc, ?, q, or Enter to close."),
                "{w}x{h} Help clipped close prompt:\n{screen}"
            );
        }
    }

    #[test]
    fn truncate_path_middle_does_not_orphan_combining_marks() {
        // NFD `e` + U+0301 combining acute accent without trailing separator after cut point.
        let path = format!("C:\\{}", "e\u{0301}".repeat(20));
        let truncated = truncate_path_middle(&path, "", 16);
        assert!(
            !truncated.contains("...\u{0301}"),
            "combining mark orphaned onto ellipsis: {truncated:?}"
        );
    }

    #[test]
    fn sanitize_single_line_strips_newlines_and_tabs() {
        assert_eq!(sanitize_single_line("a\nb\rc\td"), "a b c d");
        assert!(matches!(
            sanitize_single_line("plain text"),
            std::borrow::Cow::Borrowed("plain text")
        ));
    }

    #[test]
    fn running_modal_with_empty_detail_avoids_double_blank_line() {
        let mut term = Terminal::new(TestBackend::new(80, 24)).unwrap();
        let mut app = AppState::new(CompressionAlgorithm::Lzx, false, false, false);
        app.mode = UiMode::Running {
            label: "Compact (lzx)".to_owned(),
            completed: 0,
            total: 2,
            current: String::new(),
        };
        term.draw(|f| draw(f, &mut app)).unwrap();
        let screen = buffer_text(&term);
        let lines: Vec<&str> = screen.lines().collect();
        let header_idx = lines
            .iter()
            .position(|l| l.contains("Compact (lzx): 0/2"))
            .expect("header row present");
        let prompt_idx = lines
            .iter()
            .position(|l| l.contains("Press Esc to request"))
            .expect("prompt row present");
        assert_eq!(
            prompt_idx - header_idx,
            2,
            "expected exactly one blank separator row between header and prompt:\n{screen}"
        );
    }
}
