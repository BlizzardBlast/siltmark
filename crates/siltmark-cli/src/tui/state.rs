use std::collections::BTreeSet;

use crossterm::event::{KeyCode, KeyModifiers};
use ratatui::widgets::TableState;
use siltmark_core::{
    ActionKind, ArtifactMatch, CompressionAlgorithm, Ecosystem, PurgeMode, ScanSnapshot,
    VerbatimPath,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SortColumn {
    #[default]
    SizeDesc,
    AgeDesc,
    EcosystemAsc,
    PathAsc,
}

impl SortColumn {
    pub const fn next(self) -> Self {
        match self {
            Self::SizeDesc => Self::AgeDesc,
            Self::AgeDesc => Self::EcosystemAsc,
            Self::EcosystemAsc => Self::PathAsc,
            Self::PathAsc => Self::SizeDesc,
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::SizeDesc => "size",
            Self::AgeDesc => "age",
            Self::EcosystemAsc => "eco",
            Self::PathAsc => "path",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PendingAction {
    Compact {
        algo: CompressionAlgorithm,
        recompress: bool,
        include_hardlinks: bool,
    },
    Decompress,
    Purge {
        mode: PurgeMode,
    },
}

impl PendingAction {
    pub fn label(self) -> String {
        match self {
            Self::Compact { algo, .. } => format!("Compact ({})", algo.as_str()),
            Self::Decompress => "Decompress".to_owned(),
            Self::Purge {
                mode: PurgeMode::Trash,
            } => "Purge -> Recycle Bin".to_owned(),
            Self::Purge {
                mode: PurgeMode::Permanent,
            } => "PERMANENT DELETE".to_owned(),
        }
    }

    pub const fn is_permanent(self) -> bool {
        matches!(
            self,
            Self::Purge {
                mode: PurgeMode::Permanent
            }
        )
    }

    pub const fn to_action_kind(self) -> ActionKind {
        match self {
            Self::Compact {
                algo,
                recompress,
                include_hardlinks,
            } => ActionKind::Compact {
                algo,
                recompress,
                include_hardlinks,
            },
            Self::Decompress => ActionKind::Decompress,
            Self::Purge { mode } => ActionKind::Purge { mode },
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ResultTone {
    #[default]
    Ok,
    Warn,
    Error,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UiMode {
    Scanning {
        roots_scanned: u64,
        artifacts_found: u64,
        latest: String,
    },
    Browse,
    Confirm {
        action: PendingAction,
        targets: Vec<VerbatimPath>,
        estimated_bytes: u64,
    },
    Running {
        label: String,
        completed: usize,
        total: usize,
        current: String,
    },
    ResultSummary {
        title: String,
        lines: Vec<String>,
        should_refresh: bool,
        tone: ResultTone,
    },
    Help,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UiCommand {
    None,
    Quit,
    StartScan,
    InspectPath(VerbatimPath),
    Execute {
        action: PendingAction,
        targets: Vec<VerbatimPath>,
    },
    CancelActive,
}

pub struct AppState {
    pub snapshot: ScanSnapshot,
    pub filtered_indices: Vec<usize>,
    pub selected: BTreeSet<usize>,
    pub table_state: TableState,
    pub sort: SortColumn,
    pub ecosystem_filter: Option<Ecosystem>,
    pub algo: CompressionAlgorithm,
    pub recompress: bool,
    pub include_hardlinks: bool,
    pub use_mft: bool,
    pub mode: UiMode,
    pub status: Option<String>,
}

impl AppState {
    pub fn new(
        algo: CompressionAlgorithm,
        recompress: bool,
        include_hardlinks: bool,
        use_mft: bool,
    ) -> Self {
        Self {
            snapshot: ScanSnapshot::default(),
            filtered_indices: Vec::new(),
            selected: BTreeSet::new(),
            table_state: TableState::default(),
            sort: SortColumn::SizeDesc,
            ecosystem_filter: None,
            algo,
            recompress,
            include_hardlinks,
            use_mft,
            mode: UiMode::Scanning {
                roots_scanned: 0,
                artifacts_found: 0,
                latest: String::new(),
            },
            status: Some("Starting scan...".to_owned()),
        }
    }

    pub fn set_snapshot(&mut self, snapshot: ScanSnapshot) {
        let count = snapshot.artifacts.len();
        let cancelled = snapshot.cancelled;
        let warning_count = snapshot.warnings.len();
        let first_warning = snapshot.warnings.first().cloned();
        let partial_skips = snapshot
            .has_partial_failure()
            .then(|| crate::output::format_skipped_summary(&snapshot.skipped));
        self.snapshot = snapshot;
        self.selected.clear();
        self.table_state.select(None);
        *self.table_state.offset_mut() = 0;
        self.apply_filter_and_sort();
        self.mode = UiMode::Browse;
        let mut status = if cancelled {
            format!("Scan cancelled ({count} artifacts found)")
        } else if let Some(first) = first_warning {
            format!("Scan complete: {count} artifacts ({warning_count} warning(s): {first})")
        } else {
            format!("Scan complete: {count} artifacts found")
        };
        if let Some(skips) = partial_skips {
            use std::fmt::Write as _;
            let _ = write!(status, " [skipped: {skips}]");
        }
        self.status = Some(status);
    }

    pub fn apply_filter_and_sort(&mut self) {
        let prev_art_idx = self
            .table_state
            .selected()
            .and_then(|row| self.filtered_indices.get(row).copied());
        let mut indices: Vec<usize> = self
            .snapshot
            .artifacts
            .iter()
            .enumerate()
            .filter(|(_, a)| match self.ecosystem_filter {
                Some(eco) => a.ecosystem == eco,
                None => true,
            })
            .map(|(i, _)| i)
            .collect();

        let artifacts = &self.snapshot.artifacts;
        let sort = self.sort;
        indices.sort_by(|&ia, &ib| {
            let (Some(a), Some(b)) = (artifacts.get(ia), artifacts.get(ib)) else {
                return std::cmp::Ordering::Equal;
            };
            match sort {
                SortColumn::SizeDesc => b
                    .sizes
                    .allocated_bytes
                    .cmp(&a.sizes.allocated_bytes)
                    .then_with(|| a.path.cmp(&b.path)),
                SortColumn::AgeDesc => b
                    .age_days
                    .cmp(&a.age_days)
                    .then_with(|| b.sizes.allocated_bytes.cmp(&a.sizes.allocated_bytes))
                    .then_with(|| a.path.cmp(&b.path)),
                SortColumn::EcosystemAsc => a
                    .ecosystem
                    .as_str()
                    .cmp(b.ecosystem.as_str())
                    .then_with(|| b.sizes.allocated_bytes.cmp(&a.sizes.allocated_bytes))
                    .then_with(|| a.path.cmp(&b.path)),
                SortColumn::PathAsc => a.path.cmp(&b.path),
            }
        });

        self.filtered_indices = indices;
        // Prune selections no longer visible so hidden filtered-out items can never be mutated.
        let visible: BTreeSet<usize> = self.filtered_indices.iter().copied().collect();
        self.selected.retain(|idx| visible.contains(idx));
        // Reset scroll offset so shrinking the list never strands earlier rows above the viewport.
        *self.table_state.offset_mut() = 0;
        if self.filtered_indices.is_empty() {
            self.table_state.select(None);
        } else {
            let next = prev_art_idx
                .and_then(|idx| self.filtered_indices.iter().position(|&x| x == idx))
                .unwrap_or_else(|| {
                    self.table_state
                        .selected()
                        .map_or(0, |row| row.min(self.filtered_indices.len() - 1))
                });
            self.table_state.select(Some(next));
        }
    }

    pub fn current_artifact(&self) -> Option<(usize, &ArtifactMatch)> {
        let row = self.table_state.selected()?;
        let &idx = self.filtered_indices.get(row)?;
        let art = self.snapshot.artifacts.get(idx)?;
        Some((idx, art))
    }

    pub fn toggle_select_current(&mut self) {
        let Some((idx, art)) = self.current_artifact() else {
            return;
        };
        if art.self_excluded {
            self.status = Some("Self-excluded artifact cannot be mutated (INV-12)".to_owned());
            return;
        }
        if !self.selected.remove(&idx) {
            self.selected.insert(idx);
        }
    }

    pub fn select_all_eligible(&mut self) {
        let mut added = 0usize;
        for &idx in &self.filtered_indices {
            if let Some(art) = self.snapshot.artifacts.get(idx)
                && !art.self_excluded
                && self.selected.insert(idx)
            {
                added = added.saturating_add(1);
            }
        }
        self.status = Some(format!(
            "Selected {} eligible artifacts ({added} added)",
            self.selected.len()
        ));
    }

    pub fn clear_selection(&mut self) {
        self.selected.clear();
        self.status = Some("Selection cleared".to_owned());
    }

    pub fn effective_targets(&self) -> Vec<(usize, &ArtifactMatch)> {
        if !self.selected.is_empty() {
            return self
                .filtered_indices
                .iter()
                .copied()
                .filter(|idx| self.selected.contains(idx))
                .filter_map(|idx| {
                    let art = self.snapshot.artifacts.get(idx)?;
                    if art.self_excluded {
                        None
                    } else {
                        Some((idx, art))
                    }
                })
                .collect();
        }
        match self.current_artifact() {
            Some((idx, art)) if !art.self_excluded => vec![(idx, art)],
            _ => Vec::new(),
        }
    }

    pub fn selected_bytes(&self) -> u64 {
        self.selected
            .iter()
            .filter_map(|&idx| self.snapshot.artifacts.get(idx))
            .fold(0u64, |acc, a| acc.saturating_add(a.sizes.allocated_bytes))
    }

    pub fn move_selection(&mut self, delta: isize) {
        if self.filtered_indices.is_empty() {
            self.table_state.select(None);
            return;
        }
        let max_idx = self.filtered_indices.len().saturating_sub(1);
        let current = self.table_state.selected().unwrap_or(0);
        let next = if delta >= 0 {
            current.saturating_add(delta.cast_unsigned()).min(max_idx)
        } else {
            current.saturating_sub(delta.unsigned_abs())
        };
        self.table_state.select(Some(next));
    }

    pub fn cycle_ecosystem_filter(&mut self) {
        let next = match self.ecosystem_filter {
            None => Some(Ecosystem::ALL[0]),
            Some(cur) => {
                let pos = Ecosystem::ALL.iter().position(|&e| e == cur);
                pos.and_then(|i| Ecosystem::ALL.get(i + 1).copied())
            }
        };
        self.ecosystem_filter = next;
        self.apply_filter_and_sort();
        self.status = Some(format!(
            "Filter: {}",
            self.ecosystem_filter.map_or("all", Ecosystem::as_str)
        ));
    }

    pub fn cycle_algo(&mut self) {
        self.algo = match self.algo {
            CompressionAlgorithm::Lzx => CompressionAlgorithm::Xpress16k,
            CompressionAlgorithm::Xpress16k => CompressionAlgorithm::Xpress8k,
            CompressionAlgorithm::Xpress8k => CompressionAlgorithm::Xpress4k,
            CompressionAlgorithm::Xpress4k => CompressionAlgorithm::Lzx,
        };
        self.status = Some(format!("Algorithm: {}", self.algo.as_str()));
    }

    fn open_confirm(&mut self, action: PendingAction) {
        let targets_meta = self.effective_targets();
        if targets_meta.is_empty() {
            self.status = Some("No eligible (non-self-excluded) artifact selected".to_owned());
            return;
        }
        let kind = action.to_action_kind();
        let estimated_bytes = targets_meta.iter().fold(0u64, |acc, (_, a)| {
            acc.saturating_add(kind.estimate_bytes(&a.sizes))
        });
        let targets: Vec<VerbatimPath> = targets_meta
            .into_iter()
            .map(|(_, a)| a.path.clone())
            .collect();
        self.status = Some(format!(
            "Confirm {}: press 'y' to proceed or 'n'/Esc to cancel",
            action.label()
        ));
        self.mode = UiMode::Confirm {
            action,
            targets,
            estimated_bytes,
        };
    }

    pub fn handle_key(&mut self, code: KeyCode, modifiers: KeyModifiers) -> UiCommand {
        if modifiers.contains(KeyModifiers::CONTROL) && matches!(code, KeyCode::Char('c' | 'C')) {
            return match self.mode {
                UiMode::Scanning { .. } | UiMode::Running { .. } => UiCommand::CancelActive,
                _ => UiCommand::Quit,
            };
        }
        // Ignore Ctrl/Alt chords so navigation keys like Ctrl+D / Ctrl+U / Ctrl+Y never
        // trigger purge, decompress, or confirmation actions.
        if modifiers.intersects(KeyModifiers::CONTROL | KeyModifiers::ALT) {
            return UiCommand::None;
        }

        match self.mode.clone() {
            UiMode::Scanning { .. } => match code {
                KeyCode::Esc => UiCommand::CancelActive,
                KeyCode::Char('q') => UiCommand::Quit,
                _ => UiCommand::None,
            },
            UiMode::Running { .. } => match code {
                KeyCode::Esc => UiCommand::CancelActive,
                _ => UiCommand::None,
            },
            UiMode::Help => match code {
                KeyCode::Esc | KeyCode::Char('?' | 'q') | KeyCode::Enter => {
                    self.mode = UiMode::Browse;
                    UiCommand::None
                }
                _ => UiCommand::None,
            },
            UiMode::ResultSummary { should_refresh, .. } => match code {
                KeyCode::Enter | KeyCode::Esc | KeyCode::Char(' ') => {
                    if should_refresh {
                        self.mode = UiMode::Scanning {
                            roots_scanned: 0,
                            artifacts_found: 0,
                            latest: String::new(),
                        };
                        self.status = Some("Refreshing scan...".to_owned());
                        UiCommand::StartScan
                    } else {
                        self.mode = UiMode::Browse;
                        self.status = Some("Returned to artifact list".to_owned());
                        UiCommand::None
                    }
                }
                _ => UiCommand::None,
            },
            UiMode::Confirm {
                action, targets, ..
            } => match code {
                KeyCode::Char('y' | 'Y') => {
                    let total = targets.len();
                    self.status = Some(format!("Executing {}...", action.label()));
                    self.mode = UiMode::Running {
                        label: action.label(),
                        completed: 0,
                        total,
                        current: String::new(),
                    };
                    UiCommand::Execute { action, targets }
                }
                KeyCode::Enter if !action.is_permanent() => {
                    let total = targets.len();
                    self.status = Some(format!("Executing {}...", action.label()));
                    self.mode = UiMode::Running {
                        label: action.label(),
                        completed: 0,
                        total,
                        current: String::new(),
                    };
                    UiCommand::Execute { action, targets }
                }
                KeyCode::Char('n' | 'N') | KeyCode::Esc => {
                    self.mode = UiMode::Browse;
                    self.status = Some("Action cancelled".to_owned());
                    UiCommand::None
                }
                KeyCode::Enter if action.is_permanent() => {
                    self.status =
                        Some("Permanent delete requires pressing 'y' explicitly".to_owned());
                    UiCommand::None
                }
                _ => UiCommand::None,
            },
            UiMode::Browse => self.handle_browse_key(code),
        }
    }

    fn handle_browse_key(&mut self, code: KeyCode) -> UiCommand {
        match code {
            KeyCode::Char('q') | KeyCode::Esc => UiCommand::Quit,
            KeyCode::Char('j') | KeyCode::Down => {
                self.move_selection(1);
                UiCommand::None
            }
            KeyCode::Char('k') | KeyCode::Up => {
                self.move_selection(-1);
                UiCommand::None
            }
            KeyCode::Char('g') | KeyCode::Home => {
                if !self.filtered_indices.is_empty() {
                    self.table_state.select(Some(0));
                }
                UiCommand::None
            }
            KeyCode::Char('G') | KeyCode::End => {
                if !self.filtered_indices.is_empty() {
                    self.table_state
                        .select(Some(self.filtered_indices.len() - 1));
                }
                UiCommand::None
            }
            KeyCode::PageDown => {
                self.move_selection(10);
                UiCommand::None
            }
            KeyCode::PageUp => {
                self.move_selection(-10);
                UiCommand::None
            }
            KeyCode::Char(' ') => {
                self.toggle_select_current();
                UiCommand::None
            }
            KeyCode::Char('a') => {
                self.select_all_eligible();
                UiCommand::None
            }
            KeyCode::Char('n') => {
                self.clear_selection();
                UiCommand::None
            }
            KeyCode::Char('s') => {
                self.sort = self.sort.next();
                self.apply_filter_and_sort();
                self.status = Some(format!("Sort: {}", self.sort.label()));
                UiCommand::None
            }
            KeyCode::Char('f') => {
                self.cycle_ecosystem_filter();
                UiCommand::None
            }
            KeyCode::Char('c') => {
                self.cycle_algo();
                UiCommand::None
            }
            KeyCode::Char('i') => {
                if let Some((_, art)) = self.current_artifact() {
                    let path = art.path.clone();
                    let (dos, _) = art.path.display_dos_lossy();
                    self.mode = UiMode::Running {
                        label: "Inspect".to_owned(),
                        completed: 0,
                        total: 1,
                        current: dos.clone(),
                    };
                    self.status = Some(format!("Inspecting {dos}..."));
                    UiCommand::InspectPath(path)
                } else {
                    UiCommand::None
                }
            }
            KeyCode::Char('r') => {
                self.mode = UiMode::Scanning {
                    roots_scanned: 0,
                    artifacts_found: 0,
                    latest: String::new(),
                };
                self.status = Some("Refreshing scan...".to_owned());
                UiCommand::StartScan
            }
            KeyCode::Char('x') => {
                self.open_confirm(PendingAction::Compact {
                    algo: self.algo,
                    recompress: self.recompress,
                    include_hardlinks: self.include_hardlinks,
                });
                UiCommand::None
            }
            KeyCode::Char('u') => {
                self.open_confirm(PendingAction::Decompress);
                UiCommand::None
            }
            KeyCode::Char('d') => {
                self.open_confirm(PendingAction::Purge {
                    mode: PurgeMode::Trash,
                });
                UiCommand::None
            }
            KeyCode::Char('D') => {
                self.open_confirm(PendingAction::Purge {
                    mode: PurgeMode::Permanent,
                });
                UiCommand::None
            }
            KeyCode::Char('?') => {
                self.mode = UiMode::Help;
                UiCommand::None
            }
            _ => UiCommand::None,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use ratatui::Terminal;
    use ratatui::backend::TestBackend;
    use siltmark_core::{ActivitySource, DormancyBand, SizeMetrics};

    use super::*;
    use crate::tui::render;

    fn mk_artifact(
        path: &str,
        eco: Ecosystem,
        alloc: u64,
        age: Option<u64>,
        self_excl: bool,
    ) -> ArtifactMatch {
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
            dormancy_band: match age {
                Some(d) if d >= 90 => DormancyBand::Stale,
                Some(d) if d >= 30 => DormancyBand::Dormant,
                Some(d) if d >= 7 => DormancyBand::Cooling,
                Some(_) => DormancyBand::Active,
                None => DormancyBand::Unknown,
            },
            age_days: age,
            activity_source: ActivitySource::SourceMtime,
            self_excluded: self_excl,
            skipped: BTreeMap::new(),
        }
    }

    fn sample_snapshot() -> ScanSnapshot {
        ScanSnapshot {
            artifacts: vec![
                mk_artifact(
                    r"\\?\C:\dev\b\target",
                    Ecosystem::Rust,
                    500,
                    Some(10),
                    false,
                ),
                mk_artifact(
                    r"\\?\C:\dev\a\node_modules",
                    Ecosystem::JsTs,
                    900,
                    Some(45),
                    false,
                ),
                mk_artifact(
                    r"\\?\C:\dev\siltmark\target",
                    Ecosystem::Rust,
                    1200,
                    Some(0),
                    true,
                ),
            ],
            ..ScanSnapshot::default()
        }
    }

    #[test]
    fn sort_filter_and_self_exclusion_guard_work() {
        let mut app = AppState::new(CompressionAlgorithm::Lzx, false, false, false);
        app.set_snapshot(sample_snapshot());

        // Default sort is SizeDesc: siltmark\target (1200), a\node_modules (900), b\target (500).
        assert_eq!(app.filtered_indices, vec![2, 1, 0]);
        assert_eq!(app.table_state.selected(), Some(0));

        // Space refuses to select self_excluded row.
        assert_eq!(
            app.handle_key(KeyCode::Char(' '), KeyModifiers::NONE),
            UiCommand::None
        );
        assert!(app.selected.is_empty());
        assert!(app.status.as_deref().unwrap_or("").contains("INV-12"));

        // Attempting compact on self_excluded refuses cleanly.
        assert_eq!(
            app.handle_key(KeyCode::Char('x'), KeyModifiers::NONE),
            UiCommand::None
        );
        assert_eq!(app.mode, UiMode::Browse);

        // Select all eligible skips self_excluded (index 2).
        app.handle_key(KeyCode::Char('a'), KeyModifiers::NONE);
        assert_eq!(app.selected, BTreeSet::from([0, 1]));

        // Cycle filter to Rust -> shows only indices 2 and 0.
        app.handle_key(KeyCode::Char('f'), KeyModifiers::NONE);
        assert_eq!(app.ecosystem_filter, Some(Ecosystem::Rust));
        assert_eq!(app.filtered_indices, vec![2, 0]);

        // Cycle sort to AgeDesc -> b\target (10) before siltmark\target (0).
        app.handle_key(KeyCode::Char('s'), KeyModifiers::NONE);
        assert_eq!(app.sort, SortColumn::AgeDesc);
        assert_eq!(app.filtered_indices, vec![0, 2]);
        // Hidden JS/TS selection (index 1) was pruned when filter switched to Rust.
        assert_eq!(app.selected, BTreeSet::from([0]));
        assert_eq!(app.effective_targets().len(), 1);
    }

    #[test]
    fn result_summary_respects_should_refresh() {
        let mut app = AppState::new(CompressionAlgorithm::Lzx, false, false, false);
        app.set_snapshot(sample_snapshot());

        app.mode = UiMode::ResultSummary {
            title: "Decompress Aborted".to_owned(),
            lines: vec!["Headroom check failed".to_owned()],
            should_refresh: false,
            tone: ResultTone::Error,
        };
        assert_eq!(
            app.handle_key(KeyCode::Enter, KeyModifiers::NONE),
            UiCommand::None
        );
        assert_eq!(app.mode, UiMode::Browse);

        app.mode = UiMode::ResultSummary {
            title: "Compact Complete".to_owned(),
            lines: vec!["Files modified: 1".to_owned()],
            should_refresh: true,
            tone: ResultTone::Ok,
        };
        assert_eq!(
            app.handle_key(KeyCode::Enter, KeyModifiers::NONE),
            UiCommand::StartScan
        );
        assert!(matches!(app.mode, UiMode::Scanning { .. }));
    }

    #[test]
    fn confirm_gate_requires_explicit_y_for_permanent_delete() {
        let mut app = AppState::new(CompressionAlgorithm::Lzx, false, false, false);
        app.set_snapshot(sample_snapshot());
        app.handle_key(KeyCode::Char('j'), KeyModifiers::NONE); // node_modules

        // Trash purge opens Confirm; Enter confirms non-permanent action.
        assert_eq!(
            app.handle_key(KeyCode::Char('d'), KeyModifiers::NONE),
            UiCommand::None
        );
        assert!(matches!(
            app.mode,
            UiMode::Confirm {
                action: PendingAction::Purge {
                    mode: PurgeMode::Trash
                },
                ..
            }
        ));
        // Esc cancels back to Browse.
        app.handle_key(KeyCode::Esc, KeyModifiers::NONE);
        assert_eq!(app.mode, UiMode::Browse);

        // Permanent purge rejects Enter and requires explicit 'y'.
        assert_eq!(
            app.handle_key(KeyCode::Char('D'), KeyModifiers::SHIFT),
            UiCommand::None
        );
        assert!(matches!(
            app.mode,
            UiMode::Confirm {
                action: PendingAction::Purge {
                    mode: PurgeMode::Permanent
                },
                ..
            }
        ));
        assert_eq!(
            app.handle_key(KeyCode::Enter, KeyModifiers::NONE),
            UiCommand::None
        );
        assert!(matches!(app.mode, UiMode::Confirm { .. }));

        let cmd = app.handle_key(KeyCode::Char('y'), KeyModifiers::NONE);
        assert!(matches!(
            cmd,
            UiCommand::Execute {
                action: PendingAction::Purge {
                    mode: PurgeMode::Permanent
                },
                ..
            }
        ));
        assert!(matches!(app.mode, UiMode::Running { .. }));
    }

    #[test]
    fn test_backend_renders_all_modes_and_small_sizes() {
        for (w, h) in [(120u16, 30u16), (60u16, 16u16)] {
            let backend = TestBackend::new(w, h);
            let mut terminal = Terminal::new(backend).unwrap();
            let mut app = AppState::new(CompressionAlgorithm::Lzx, false, false, false);

            // Scanning
            terminal.draw(|f| render::draw(f, &mut app)).unwrap();

            // Browse
            app.set_snapshot(sample_snapshot());
            terminal.draw(|f| render::draw(f, &mut app)).unwrap();

            // Confirm
            app.handle_key(KeyCode::Char('j'), KeyModifiers::NONE);
            app.handle_key(KeyCode::Char('D'), KeyModifiers::SHIFT);
            terminal.draw(|f| render::draw(f, &mut app)).unwrap();

            // Running
            app.mode = UiMode::Running {
                label: "Compact (lzx)".to_owned(),
                completed: 1,
                total: 2,
                current: r"C:\dev\b\target".to_owned(),
            };
            terminal.draw(|f| render::draw(f, &mut app)).unwrap();

            // ResultSummary
            app.mode = UiMode::ResultSummary {
                title: "Compact Complete".to_owned(),
                lines: vec!["Modified: 1 file".to_owned(), "Saved: 400 B".to_owned()],
                should_refresh: true,
                tone: ResultTone::Ok,
            };
            terminal.draw(|f| render::draw(f, &mut app)).unwrap();

            // Help
            app.mode = UiMode::Help;
            terminal.draw(|f| render::draw(f, &mut app)).unwrap();
        }
    }

    #[test]
    fn ctrl_and_alt_chords_do_not_trigger_actions_or_confirm() {
        let mut app = AppState::new(CompressionAlgorithm::Lzx, false, false, false);
        app.set_snapshot(sample_snapshot());
        app.handle_key(KeyCode::Char('j'), KeyModifiers::NONE);

        assert_eq!(
            app.handle_key(KeyCode::Char('d'), KeyModifiers::CONTROL),
            UiCommand::None
        );
        assert_eq!(app.mode, UiMode::Browse);
        assert_eq!(
            app.handle_key(KeyCode::Char('u'), KeyModifiers::CONTROL),
            UiCommand::None
        );
        assert_eq!(app.mode, UiMode::Browse);

        app.handle_key(KeyCode::Char('D'), KeyModifiers::SHIFT);
        assert!(matches!(app.mode, UiMode::Confirm { .. }));
        assert_eq!(
            app.handle_key(KeyCode::Char('y'), KeyModifiers::CONTROL),
            UiCommand::None
        );
        assert!(matches!(app.mode, UiMode::Confirm { .. }));
        assert_eq!(
            app.handle_key(KeyCode::Char('y'), KeyModifiers::ALT),
            UiCommand::None
        );
        assert!(matches!(app.mode, UiMode::Confirm { .. }));
    }

    #[test]
    fn inspect_enters_running_mode_so_esc_cancels_instead_of_quitting() {
        let mut app = AppState::new(CompressionAlgorithm::Lzx, false, false, false);
        app.set_snapshot(sample_snapshot());
        app.handle_key(KeyCode::Char('j'), KeyModifiers::NONE);

        let cmd = app.handle_key(KeyCode::Char('i'), KeyModifiers::NONE);
        assert!(matches!(cmd, UiCommand::InspectPath(_)));
        assert!(matches!(app.mode, UiMode::Running { .. }));
        assert_eq!(
            app.handle_key(KeyCode::Esc, KeyModifiers::NONE),
            UiCommand::CancelActive
        );
    }

    #[test]
    fn compact_confirm_estimate_respects_include_hardlinks() {
        let mut snap = sample_snapshot();
        if let Some(a) = snap.artifacts.get_mut(1) {
            a.sizes.allocated_bytes = 1_000;
            a.sizes.unique_allocated_bytes = 300;
            a.sizes.shared_hardlink_bytes = 700;
        }
        let mut app = AppState::new(CompressionAlgorithm::Lzx, false, false, false);
        app.set_snapshot(snap);
        app.handle_key(KeyCode::Char('j'), KeyModifiers::NONE);
        app.handle_key(KeyCode::Char('x'), KeyModifiers::NONE);
        match app.mode {
            UiMode::Confirm {
                estimated_bytes, ..
            } => assert_eq!(estimated_bytes, 300),
            other => panic!("expected Confirm, got {other:?}"),
        }

        app.handle_key(KeyCode::Esc, KeyModifiers::NONE);
        app.include_hardlinks = true;
        app.handle_key(KeyCode::Char('x'), KeyModifiers::NONE);
        match app.mode {
            UiMode::Confirm {
                estimated_bytes, ..
            } => assert_eq!(estimated_bytes, 1_000),
            other => panic!("expected Confirm, got {other:?}"),
        }
    }

    #[test]
    fn apply_filter_and_sort_tracks_highlighted_artifact_and_resets_scroll_offset() {
        let mut snap = sample_snapshot();
        for i in 0..12 {
            snap.artifacts.push(ArtifactMatch {
                detector_id: "node.modules",
                ecosystem: Ecosystem::JsTs,
                path: VerbatimPath::from_verbatim_str(&format!(
                    r"\\?\C:\work\node_{i:02}\node_modules"
                ))
                .unwrap(),
                project_root: VerbatimPath::from_verbatim_str(&format!(r"\\?\C:\work\node_{i:02}"))
                    .unwrap(),
                sizes: SizeMetrics {
                    allocated_bytes: 100 + i,
                    unique_allocated_bytes: 100 + i,
                    ..SizeMetrics::default()
                },
                dormancy_band: DormancyBand::Dormant,
                age_days: Some(30 + i),
                activity_source: ActivitySource::SourceMtime,
                self_excluded: false,
                skipped: BTreeMap::new(),
            });
        }
        let mut app = AppState::new(CompressionAlgorithm::Lzx, false, false, false);
        app.set_snapshot(snap);
        app.table_state.select(Some(10));
        *app.table_state.offset_mut() = 10;
        let tracked = app.current_artifact().unwrap().1.path.clone();

        // Sorting should keep the same artifact highlighted and reset scroll offset to 0.
        app.handle_key(KeyCode::Char('s'), KeyModifiers::NONE);
        assert_eq!(app.table_state.offset(), 0);
        assert_eq!(app.current_artifact().unwrap().1.path, tracked);

        // Filtering down to a tiny set must reset offset so row 0 is never stranded above viewport.
        *app.table_state.offset_mut() = 10;
        app.ecosystem_filter = Some(Ecosystem::Rust);
        app.apply_filter_and_sort();
        assert_eq!(app.table_state.offset(), 0);
        assert!(app.table_state.selected().is_some());
    }

    #[test]
    fn effective_targets_follows_visible_sort_order() {
        let mut snap = sample_snapshot();
        snap.artifacts.push(ArtifactMatch {
            detector_id: "node.modules",
            ecosystem: Ecosystem::JsTs,
            path: VerbatimPath::from_verbatim_str(r"\\?\C:\work\aaa\node_modules").unwrap(),
            project_root: VerbatimPath::from_verbatim_str(r"\\?\C:\work\aaa").unwrap(),
            sizes: SizeMetrics {
                allocated_bytes: 50_000,
                unique_allocated_bytes: 50_000,
                ..SizeMetrics::default()
            },
            dormancy_band: DormancyBand::Dormant,
            age_days: Some(40),
            activity_source: ActivitySource::SourceMtime,
            self_excluded: false,
            skipped: BTreeMap::new(),
        });
        let mut app = AppState::new(CompressionAlgorithm::Lzx, false, false, false);
        app.set_snapshot(snap);
        app.select_all_eligible();
        let expected: Vec<VerbatimPath> = app
            .filtered_indices
            .iter()
            .filter_map(|&idx| {
                let a = app.snapshot.artifacts.get(idx)?;
                (!a.self_excluded).then(|| a.path.clone())
            })
            .collect();
        let actual: Vec<VerbatimPath> = app
            .effective_targets()
            .into_iter()
            .map(|(_, a)| a.path.clone())
            .collect();
        assert_eq!(actual, expected);
    }

    #[test]
    fn confirm_updates_status_when_starting_execution() {
        let mut app = AppState::new(CompressionAlgorithm::Lzx, false, false, false);
        app.set_snapshot(sample_snapshot());
        app.handle_key(KeyCode::Char('j'), KeyModifiers::NONE);
        app.handle_key(KeyCode::Char('D'), KeyModifiers::SHIFT);
        app.handle_key(KeyCode::Enter, KeyModifiers::NONE);
        assert!(
            app.status
                .as_deref()
                .is_some_and(|s| s.contains("requires pressing 'y'"))
        );
        let cmd = app.handle_key(KeyCode::Char('y'), KeyModifiers::NONE);
        assert!(matches!(cmd, UiCommand::Execute { .. }));
        assert_eq!(app.status.as_deref(), Some("Executing PERMANENT DELETE..."));
    }

    #[test]
    fn set_snapshot_surfaces_partial_scan_skips_in_status() {
        let mut snap = sample_snapshot();
        snap.skipped
            .insert(siltmark_core::SkipReason::AccessDenied, 1);
        let mut app = AppState::new(CompressionAlgorithm::Lzx, false, false, false);
        app.set_snapshot(snap);
        let status = app.status.as_deref().unwrap_or("");
        assert!(
            status.contains("[skipped:") && status.contains("access_denied=1"),
            "expected partial scan skip summary in status, got: {status}"
        );
    }
}
