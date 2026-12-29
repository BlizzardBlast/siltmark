pub mod render;
pub mod state;

use std::collections::BTreeMap;
use std::io::{self, IsTerminal, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread::JoinHandle;
use std::time::Duration;

use crossterm::cursor::{Hide, Show};
use crossterm::event::{self, Event, KeyEventKind};
use crossterm::execute;
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use ratatui::Terminal;
use ratatui::backend::CrosstermBackend;
use siltmark_core::{
    CancellationToken, CompactionError, Ecosystem, ProgressEvent, ProgressSink, PurgeError,
    PurgeMode, ScanError, ScanRequest, ScanSnapshot, SkipReason, SystemDenyList, VerbatimPath,
};
use siltmark_ntfs::win32;
use siltmark_wof::{Win32PurgeBackend, WofCompactionBackend};

use crate::cli::UiArgs;
use crate::config::UserConfig;
use crate::exit::{ExitContext, determine_exit_code};
use crate::output::{format_bytes, format_skipped_summary};
use crate::tui::state::{AppState, PendingAction, ResultTone, UiCommand, UiMode};
use crate::{build_deny_list, has_partial_failure, run_scan_with_progress, setup_cancel};

struct StampedMsg {
    generation: u64,
    msg: WorkerMsg,
}

enum WorkerMsg {
    ScanProgress(ProgressEvent),
    ScanFinished(Result<ScanSnapshot, String>),
    InspectFinished {
        path: VerbatimPath,
        result: Result<(Vec<String>, ResultTone, bool), String>,
    },
    ActionProgress {
        completed: usize,
        total: usize,
        current: String,
    },
    ActionFinished {
        title: String,
        lines: Vec<String>,
        should_refresh: bool,
        tone: ResultTone,
    },
}

struct ChannelProgressSink {
    generation: u64,
    tx: Sender<StampedMsg>,
}

impl ProgressSink for ChannelProgressSink {
    fn emit(&self, event: ProgressEvent) {
        let _ = self.tx.send(StampedMsg {
            generation: self.generation,
            msg: WorkerMsg::ScanProgress(event),
        });
    }
}

struct TerminalGuard;

impl TerminalGuard {
    fn enter() -> io::Result<Self> {
        enable_raw_mode()?;
        let mut stdout = io::stdout();
        if let Err(err) = execute!(stdout, EnterAlternateScreen, Hide) {
            let _ = disable_raw_mode();
            return Err(err);
        }
        Ok(Self)
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        restore_terminal();
    }
}

fn restore_terminal() {
    let _ = disable_raw_mode();
    let mut stdout = io::stdout();
    let _ = execute!(stdout, Show, LeaveAlternateScreen);
}

#[derive(Clone)]
struct ScanParams {
    roots: Vec<PathBuf>,
    ecosystems: Option<Vec<Ecosystem>>,
    min_size: u64,
    min_age: Option<u64>,
    use_mft: bool,
    threads: Option<usize>,
    deny_list: SystemDenyList,
}

struct ActiveWorker {
    cancel: CancellationToken,
    handle: JoinHandle<()>,
}

impl ActiveWorker {
    fn cancel_and_join(self) {
        self.cancel.cancel();
        let _ = self.handle.join();
    }
}

fn replace_worker(
    slot: &mut Option<ActiveWorker>,
    worker_gen: &mut u64,
    spawn: impl FnOnce(u64) -> ActiveWorker,
) {
    if let Some(w) = slot.take() {
        w.cancel_and_join();
    }
    *worker_gen = worker_gen.saturating_add(1);
    *slot = Some(spawn(*worker_gen));
}

pub fn run_ui(args: &UiArgs, config: &UserConfig) -> ExitCode {
    if args.mft && !win32::is_process_elevated() {
        let _ = writeln!(
            io::stderr(),
            "error: --mft requires Administrator privileges"
        );
        return determine_exit_code(ExitContext {
            elevation_required: true,
            ..ExitContext::default()
        });
    }

    if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
        let _ = writeln!(
            io::stderr(),
            "error: siltmark ui requires an interactive terminal (TTY)"
        );
        return determine_exit_code(ExitContext {
            fatal: true,
            ..ExitContext::default()
        });
    }

    let global_cancel = setup_cancel();
    let deny_list = build_deny_list(config);
    let algo = args
        .algo
        .map(siltmark_core::CompressionAlgorithm::from)
        .or(config.defaults.algo)
        .unwrap_or_default();
    let min_size = args.min_size.or(config.defaults.min_size).unwrap_or(0);
    let min_age = args.min_age.or(config.defaults.min_age);
    let threads = args.threads.or(config.defaults.threads);
    let ecosystems = args
        .ecosystem
        .as_deref()
        .or(config.defaults.ecosystems.as_deref())
        .map(<[Ecosystem]>::to_vec);

    let roots = if args.mft {
        args.paths.clone()
    } else if args.paths.is_empty() {
        vec![PathBuf::from(".")]
    } else {
        args.paths.clone()
    };

    let scan_params = ScanParams {
        roots,
        ecosystems,
        min_size,
        min_age,
        use_mft: args.mft,
        threads,
        deny_list,
    };

    // Under `panic = "unwind"` (dev/test), only tear down terminal state when the main UI thread
    // panics so worker panics can be caught via `JoinHandle::join()` and shown in the status bar.
    // Under `panic = "abort"` (release profile), any thread panic aborts the whole process
    // immediately, so we must always restore the terminal and run the previous panic hook.
    let main_thread = std::thread::current().id();
    let prev_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        if cfg!(panic = "abort") || std::thread::current().id() == main_thread {
            restore_terminal();
            prev_hook(info);
        }
    }));

    let guard = match TerminalGuard::enter() {
        Ok(g) => g,
        Err(err) => {
            let _ = writeln!(io::stderr(), "error: failed to initialize terminal: {err}");
            return determine_exit_code(ExitContext {
                fatal: true,
                ..ExitContext::default()
            });
        }
    };

    let backend = CrosstermBackend::new(io::stdout());
    let mut terminal = match Terminal::new(backend) {
        Ok(t) => t,
        Err(err) => {
            drop(guard);
            let _ = writeln!(io::stderr(), "error: failed to create TUI terminal: {err}");
            return determine_exit_code(ExitContext {
                fatal: true,
                ..ExitContext::default()
            });
        }
    };

    let (tx, rx): (Sender<StampedMsg>, Receiver<StampedMsg>) = mpsc::channel();
    let mut app = AppState::new(
        algo,
        config.defaults.recompress,
        config.defaults.include_hardlinks,
        args.mft,
    );
    let mut worker_gen: u64 = 1;
    let mut worker: Option<ActiveWorker> = Some(spawn_scan_worker(
        worker_gen,
        scan_params.clone(),
        tx.clone(),
    ));
    let mut interrupted = false;
    let mut fatal_poll_err = false;

    loop {
        drain_messages(&rx, worker_gen, &mut app);
        if worker.as_ref().is_some_and(|w| w.handle.is_finished())
            && let Some(finished) = worker.take()
        {
            let join_res = finished.handle.join();
            // Drain again after `join()` happens-before edge so final worker messages are never
            // misread as an unexpected worker exit.
            drain_messages(&rx, worker_gen, &mut app);
            if join_res.is_err()
                || matches!(app.mode, UiMode::Scanning { .. } | UiMode::Running { .. })
            {
                app.mode = UiMode::Browse;
                app.status = Some("Background worker stopped unexpectedly".to_owned());
            }
        }
        if global_cancel.is_cancelled() {
            interrupted = true;
            break;
        }

        if let Err(err) = terminal.draw(|f| render::draw(f, &mut app)) {
            app.status = Some(format!("render error: {err}"));
        }

        match event::poll(Duration::from_millis(50)) {
            Ok(true) => match event::read() {
                Ok(Event::Key(key)) if key.kind == KeyEventKind::Press => {
                    let cmd = app.handle_key(key.code, key.modifiers);
                    match cmd {
                        UiCommand::None => {}
                        UiCommand::Quit => break,
                        UiCommand::CancelActive => {
                            if let Some(ref w) = worker {
                                w.cancel.cancel();
                            }
                            app.status = Some("Cancellation requested...".to_owned());
                        }
                        UiCommand::StartScan => {
                            replace_worker(&mut worker, &mut worker_gen, |g| {
                                spawn_scan_worker(g, scan_params.clone(), tx.clone())
                            });
                        }
                        UiCommand::InspectPath(path) => {
                            replace_worker(&mut worker, &mut worker_gen, |g| {
                                spawn_inspect_worker(
                                    g,
                                    path,
                                    scan_params.deny_list.clone(),
                                    tx.clone(),
                                )
                            });
                        }
                        UiCommand::Execute { action, targets } => {
                            replace_worker(&mut worker, &mut worker_gen, |g| {
                                spawn_action_worker(
                                    g,
                                    action,
                                    targets,
                                    scan_params.threads,
                                    scan_params.deny_list.clone(),
                                    tx.clone(),
                                )
                            });
                        }
                    }
                }
                Ok(_) => {}
                Err(_) => {
                    fatal_poll_err = true;
                    break;
                }
            },
            Ok(false) => {}
            Err(_) => {
                fatal_poll_err = true;
                break;
            }
        }
    }

    if let Some(w) = worker.take() {
        w.cancel_and_join();
    }
    drop(terminal);
    drop(guard);

    determine_exit_code(ExitContext {
        cancelled: interrupted,
        fatal: fatal_poll_err,
        ..ExitContext::default()
    })
}

fn drain_messages(rx: &Receiver<StampedMsg>, active_gen: u64, app: &mut AppState) {
    while let Ok(stamped) = rx.try_recv() {
        if stamped.generation != active_gen {
            continue;
        }
        match stamped.msg {
            WorkerMsg::ScanProgress(event) => {
                if let UiMode::Scanning {
                    roots_scanned,
                    artifacts_found,
                    latest,
                } = &mut app.mode
                {
                    match event {
                        ProgressEvent::ScanningRoot { root } => {
                            *roots_scanned = roots_scanned.saturating_add(1);
                            let (p, _) = root.display_dos_lossy();
                            *latest = format!("Scanning {p}");
                        }
                        ProgressEvent::ArtifactFound { path, ecosystem } => {
                            *artifacts_found = artifacts_found.saturating_add(1);
                            let (p, _) = path.display_dos_lossy();
                            *latest = format!("[{}] {p}", ecosystem.as_str());
                        }
                        ProgressEvent::Warning { message } => {
                            *latest = format!("warning: {message}");
                        }
                    }
                }
            }
            WorkerMsg::ScanFinished(Ok(snapshot)) => {
                app.set_snapshot(snapshot);
            }
            WorkerMsg::ScanFinished(Err(err)) => {
                app.mode = UiMode::Browse;
                app.status = Some(format!("Scan failed: {err}"));
            }
            WorkerMsg::InspectFinished { path, result } => {
                let (p, _) = path.display_dos_lossy();
                if matches!(app.mode, UiMode::Running { .. } | UiMode::Browse) {
                    match result {
                        Ok((lines, tone, cancelled)) => {
                            app.mode = UiMode::ResultSummary {
                                title: "Inspect".to_owned(),
                                lines,
                                should_refresh: false,
                                tone,
                            };
                            app.status = Some(if cancelled {
                                "Inspect cancelled".to_owned()
                            } else if tone == ResultTone::Warn {
                                "Inspect complete (with warnings)".to_owned()
                            } else {
                                "Inspect complete".to_owned()
                            });
                        }
                        Err(err) => {
                            app.mode = UiMode::ResultSummary {
                                title: "Inspect Failed".to_owned(),
                                lines: vec![format!("Path: {p}"), format!("Error: {err}")],
                                should_refresh: false,
                                tone: ResultTone::Error,
                            };
                            app.status = Some("Inspect failed".to_owned());
                        }
                    }
                }
            }
            WorkerMsg::ActionProgress {
                completed,
                total,
                current,
            } => {
                if let UiMode::Running {
                    completed: c,
                    total: t,
                    current: cur,
                    ..
                } = &mut app.mode
                {
                    *c = completed;
                    *t = total;
                    *cur = current;
                }
            }
            WorkerMsg::ActionFinished {
                title,
                lines,
                should_refresh,
                tone,
            } => {
                app.status = Some(title.clone());
                app.mode = UiMode::ResultSummary {
                    title,
                    lines,
                    should_refresh,
                    tone,
                };
            }
        }
    }
}

fn spawn_scan_worker(generation: u64, params: ScanParams, tx: Sender<StampedMsg>) -> ActiveWorker {
    let cancel = CancellationToken::new();
    let cancel_bg = cancel.clone();
    let handle = std::thread::spawn(move || {
        let request = ScanRequest {
            roots: params.roots,
            ecosystems: params.ecosystems,
            min_size_bytes: params.min_size,
            min_age_days: params.min_age,
            use_mft: params.use_mft,
        };
        let sink = ChannelProgressSink {
            generation,
            tx: tx.clone(),
        };
        let res = run_scan_with_progress(&request, &params.deny_list, &cancel_bg, &sink);
        let msg = match res {
            Ok(snapshot) => WorkerMsg::ScanFinished(Ok(snapshot)),
            Err(ScanError::ElevationRequired) => {
                WorkerMsg::ScanFinished(Err("--mft requires Administrator privileges".to_owned()))
            }
            Err(err) => WorkerMsg::ScanFinished(Err(err.to_string())),
        };
        let _ = tx.send(StampedMsg { generation, msg });
    });
    ActiveWorker { cancel, handle }
}

fn spawn_inspect_worker(
    generation: u64,
    path: VerbatimPath,
    deny_list: SystemDenyList,
    tx: Sender<StampedMsg>,
) -> ActiveWorker {
    let cancel = CancellationToken::new();
    let cancel_bg = cancel.clone();
    let handle = std::thread::spawn(move || {
        let backend = WofCompactionBackend::new(deny_list);
        let (display_path, _) = path.display_dos_lossy();
        let result = match backend.inspect_dir(&path, &cancel_bg) {
            Ok(report) => {
                let mut lines = vec![
                    format!("Path: {display_path}"),
                    format!(
                        "WOF-compressed: {}/{} files",
                        report.wof_compressed_files, report.total_files
                    ),
                ];
                if !report.by_algorithm.is_empty() {
                    let algos: Vec<String> = report
                        .by_algorithm
                        .iter()
                        .map(|(a, c)| format!("{}={c}", a.as_str()))
                        .collect();
                    lines.push(format!("Algorithms: {}", algos.join(", ")));
                }
                lines.push(format!(
                    "Logical: {} | Allocated: {} | Saved: {}",
                    format_bytes(report.logical_bytes),
                    format_bytes(report.allocated_bytes),
                    format_bytes(report.logical_bytes.saturating_sub(report.allocated_bytes)),
                ));
                if !report.skipped.is_empty() {
                    lines.push(format!(
                        "Skipped: {}",
                        format_skipped_summary(&report.skipped)
                    ));
                }
                if report.cancelled {
                    lines.push("Inspection cancelled by user.".to_owned());
                }
                let tone = if report.cancelled || has_partial_failure(&report.skipped) {
                    ResultTone::Warn
                } else {
                    ResultTone::Ok
                };
                Ok((lines, tone, report.cancelled))
            }
            Err(err) => Err(err.to_string()),
        };
        let _ = tx.send(StampedMsg {
            generation,
            msg: WorkerMsg::InspectFinished { path, result },
        });
    });
    ActiveWorker { cancel, handle }
}

fn spawn_action_worker(
    generation: u64,
    action: PendingAction,
    targets: Vec<VerbatimPath>,
    threads: Option<usize>,
    deny_list: SystemDenyList,
    tx: Sender<StampedMsg>,
) -> ActiveWorker {
    let cancel = CancellationToken::new();
    let cancel_bg = cancel.clone();
    let handle = std::thread::spawn(move || {
        let (title, lines, should_refresh, tone) = match action {
            PendingAction::Compact {
                algo,
                recompress,
                include_hardlinks,
            } => run_compact_batch(
                generation,
                &targets,
                algo,
                recompress,
                include_hardlinks,
                threads,
                &deny_list,
                &cancel_bg,
                &tx,
            ),
            PendingAction::Decompress => {
                run_decompress_batch(generation, &targets, threads, &deny_list, &cancel_bg, &tx)
            }
            PendingAction::Purge { mode } => {
                run_purge_batch(generation, &targets, mode, &deny_list, &cancel_bg, &tx)
            }
        };
        let _ = tx.send(StampedMsg {
            generation,
            msg: WorkerMsg::ActionFinished {
                title,
                lines,
                should_refresh,
                tone,
            },
        });
    });
    ActiveWorker { cancel, handle }
}

#[allow(clippy::too_many_arguments)]
fn run_compact_batch(
    generation: u64,
    targets: &[VerbatimPath],
    algo: siltmark_core::CompressionAlgorithm,
    recompress: bool,
    include_hardlinks: bool,
    threads: Option<usize>,
    deny_list: &SystemDenyList,
    cancel: &CancellationToken,
    tx: &Sender<StampedMsg>,
) -> (String, Vec<String>, bool, ResultTone) {
    let backend = WofCompactionBackend::new(deny_list.clone());
    let (pool, pool_warning) = if cancel.is_cancelled() || targets.is_empty() {
        (None, None)
    } else {
        match WofCompactionBackend::build_thread_pool(threads) {
            Ok(p) => (p, None),
            Err(msg) => (None, Some(msg)),
        }
    };
    let total = targets.len();
    let mut files_modified = 0u64;
    let mut bytes_before = 0u64;
    let mut bytes_after = 0u64;
    let mut skipped: BTreeMap<SkipReason, u64> = BTreeMap::new();
    let mut errors = Vec::new();

    for (idx, path) in targets.iter().enumerate() {
        if cancel.is_cancelled() {
            break;
        }
        let (display, _) = path.display_dos_lossy();
        let _ = tx.send(StampedMsg {
            generation,
            msg: WorkerMsg::ActionProgress {
                completed: idx,
                total,
                current: display.clone(),
            },
        });
        match backend.compact_dir_in_pool(
            path,
            algo,
            recompress,
            include_hardlinks,
            pool.as_ref(),
            cancel,
        ) {
            Ok(outcome) => {
                files_modified = files_modified.saturating_add(outcome.files_modified);
                bytes_before = bytes_before.saturating_add(outcome.bytes_before);
                bytes_after = bytes_after.saturating_add(outcome.bytes_after);
                for (k, v) in outcome.skipped {
                    *skipped.entry(k).or_insert(0) += v;
                }
            }
            Err(CompactionError::Skipped(reason)) => {
                *skipped.entry(reason).or_insert(0) += 1;
            }
            Err(CompactionError::Io(ref e)) if e.kind() == io::ErrorKind::NotFound => {}
            Err(err) => errors.push(format!("{display}: {err}")),
        }
    }

    let mut lines = vec![
        format!("Algorithm: {}", algo.as_str()),
        format!("Files modified: {files_modified}"),
        format!(
            "Disk space: {} -> {} (saved {})",
            format_bytes(bytes_before),
            format_bytes(bytes_after),
            format_bytes(bytes_before.saturating_sub(bytes_after))
        ),
    ];
    let has_pool_warning = pool_warning.is_some();
    if let Some(warn) = pool_warning {
        lines.push(format!("Warning: {warn}"));
    }
    let cancelled = cancel.is_cancelled();
    append_skipped_and_errors(&mut lines, &skipped, &errors, cancelled);
    let tone = batch_result_tone(&errors, &skipped, cancelled, has_pool_warning);
    (
        batch_result_title("Compact", cancelled, tone),
        lines,
        files_modified > 0,
        tone,
    )
}

fn run_decompress_batch(
    generation: u64,
    targets: &[VerbatimPath],
    threads: Option<usize>,
    deny_list: &SystemDenyList,
    cancel: &CancellationToken,
    tx: &Sender<StampedMsg>,
) -> (String, Vec<String>, bool, ResultTone) {
    let _ = tx.send(StampedMsg {
        generation,
        msg: WorkerMsg::ActionProgress {
            completed: 0,
            total: targets.len(),
            current: "Checking free disk headroom...".to_owned(),
        },
    });
    let backend = WofCompactionBackend::new(deny_list.clone());
    if let Err(err) = backend.check_decompress_headroom(targets, cancel) {
        return (
            "Decompress Aborted".to_owned(),
            vec![format!("Headroom check failed: {err}")],
            false,
            ResultTone::Error,
        );
    }

    let (pool, pool_warning) = if cancel.is_cancelled() || targets.is_empty() {
        (None, None)
    } else {
        match WofCompactionBackend::build_thread_pool(threads) {
            Ok(p) => (p, None),
            Err(msg) => (None, Some(msg)),
        }
    };
    let total = targets.len();
    let mut files_modified = 0u64;
    let mut bytes_before = 0u64;
    let mut bytes_after = 0u64;
    let mut skipped: BTreeMap<SkipReason, u64> = BTreeMap::new();
    let mut errors = Vec::new();

    for (idx, path) in targets.iter().enumerate() {
        if cancel.is_cancelled() {
            break;
        }
        let (display, _) = path.display_dos_lossy();
        let _ = tx.send(StampedMsg {
            generation,
            msg: WorkerMsg::ActionProgress {
                completed: idx,
                total,
                current: display.clone(),
            },
        });
        match backend.decompress_dir_after_headroom_check_in_pool(path, pool.as_ref(), cancel) {
            Ok(outcome) => {
                files_modified = files_modified.saturating_add(outcome.files_modified);
                bytes_before = bytes_before.saturating_add(outcome.bytes_before);
                bytes_after = bytes_after.saturating_add(outcome.bytes_after);
                for (k, v) in outcome.skipped {
                    *skipped.entry(k).or_insert(0) += v;
                }
            }
            Err(CompactionError::Skipped(reason)) => {
                *skipped.entry(reason).or_insert(0) += 1;
            }
            Err(CompactionError::Io(ref e)) if e.kind() == io::ErrorKind::NotFound => {}
            Err(err) => errors.push(format!("{display}: {err}")),
        }
    }

    let mut lines = vec![
        format!("Files modified: {files_modified}"),
        format!(
            "Disk space: {} -> {}",
            format_bytes(bytes_before),
            format_bytes(bytes_after)
        ),
    ];
    let has_pool_warning = pool_warning.is_some();
    if let Some(warn) = pool_warning {
        lines.push(format!("Warning: {warn}"));
    }
    let cancelled = cancel.is_cancelled();
    append_skipped_and_errors(&mut lines, &skipped, &errors, cancelled);
    let tone = batch_result_tone(&errors, &skipped, cancelled, has_pool_warning);
    (
        batch_result_title("Decompress", cancelled, tone),
        lines,
        files_modified > 0,
        tone,
    )
}

fn run_purge_batch(
    generation: u64,
    targets: &[VerbatimPath],
    mode: PurgeMode,
    deny_list: &SystemDenyList,
    cancel: &CancellationToken,
    tx: &Sender<StampedMsg>,
) -> (String, Vec<String>, bool, ResultTone) {
    let backend = Win32PurgeBackend::new(deny_list.clone());
    let total = targets.len();
    let mut artifacts_deleted = 0u64;
    let mut files_deleted = 0u64;
    let mut dirs_deleted = 0u64;
    let mut skipped: BTreeMap<SkipReason, u64> = BTreeMap::new();
    let mut errors = Vec::new();

    for (idx, path) in targets.iter().enumerate() {
        if cancel.is_cancelled() {
            break;
        }
        let (display, _) = path.display_dos_lossy();
        let _ = tx.send(StampedMsg {
            generation,
            msg: WorkerMsg::ActionProgress {
                completed: idx,
                total,
                current: display.clone(),
            },
        });
        match backend.purge_dir_detailed(path, mode, cancel) {
            Ok(outcome) => {
                if outcome.deleted {
                    artifacts_deleted = artifacts_deleted.saturating_add(1);
                }
                files_deleted = files_deleted.saturating_add(outcome.files_deleted);
                dirs_deleted = dirs_deleted.saturating_add(outcome.dirs_deleted);
                for (k, v) in outcome.skipped {
                    *skipped.entry(k).or_insert(0) += v;
                }
            }
            Err(PurgeError::TrashUnavailable(msg)) => {
                *skipped.entry(SkipReason::TrashUnavailable).or_insert(0) += 1;
                errors.push(format!("{display}: trash unavailable: {msg}"));
            }
            Err(PurgeError::Skipped(reason)) => {
                *skipped.entry(reason).or_insert(0) += 1;
            }
            Err(PurgeError::Io(ref e)) if e.kind() == io::ErrorKind::NotFound => {}
            Err(err) => errors.push(format!("{display}: {err}")),
        }
    }

    let mode_label = match mode {
        PurgeMode::Trash => "Recycle Bin",
        PurgeMode::Permanent => "Permanent",
    };
    let mut lines = vec![
        format!("Mode: {mode_label}"),
        format!("Artifacts deleted: {artifacts_deleted}/{total}"),
        format!("Files deleted: {files_deleted} | Dirs deleted: {dirs_deleted}"),
    ];
    let cancelled = cancel.is_cancelled();
    append_skipped_and_errors(&mut lines, &skipped, &errors, cancelled);
    let should_refresh = artifacts_deleted > 0 || files_deleted > 0 || dirs_deleted > 0;
    let tone = batch_result_tone(&errors, &skipped, cancelled, false);
    (
        batch_result_title("Purge", cancelled, tone),
        lines,
        should_refresh,
        tone,
    )
}

fn batch_result_title(verb: &str, cancelled: bool, tone: ResultTone) -> String {
    if cancelled {
        format!("{verb} Cancelled")
    } else {
        match tone {
            ResultTone::Ok => format!("{verb} Complete"),
            ResultTone::Warn => format!("{verb} Complete (warnings)"),
            ResultTone::Error => format!("{verb} Failed"),
        }
    }
}

fn batch_result_tone(
    errors: &[String],
    skipped: &BTreeMap<SkipReason, u64>,
    cancelled: bool,
    has_warnings: bool,
) -> ResultTone {
    if !errors.is_empty() {
        ResultTone::Error
    } else if cancelled || has_warnings || has_partial_failure(skipped) {
        ResultTone::Warn
    } else {
        ResultTone::Ok
    }
}

fn append_skipped_and_errors(
    lines: &mut Vec<String>,
    skipped: &BTreeMap<SkipReason, u64>,
    errors: &[String],
    cancelled: bool,
) {
    if !skipped.is_empty() {
        lines.push(format!("Skipped: {}", format_skipped_summary(skipped)));
    }
    for err in errors.iter().take(4) {
        lines.push(format!("Error: {err}"));
    }
    if errors.len() > 4 {
        lines.push(format!("... and {} more errors", errors.len() - 4));
    }
    if cancelled {
        lines.push("Operation cancelled by user.".to_owned());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn batch_result_tone_warns_on_partial_failure_even_when_files_modified() {
        let mut skipped = BTreeMap::new();
        skipped.insert(SkipReason::Locked, 1);
        assert_eq!(
            batch_result_tone(&[], &skipped, false, false),
            ResultTone::Warn
        );
        assert_eq!(
            batch_result_tone(&["boom".to_owned()], &skipped, false, false),
            ResultTone::Error
        );
        assert_eq!(
            batch_result_tone(&[], &BTreeMap::new(), true, false),
            ResultTone::Warn
        );
        assert_eq!(
            batch_result_tone(&[], &BTreeMap::new(), false, true),
            ResultTone::Warn
        );
        assert_eq!(
            batch_result_tone(&[], &BTreeMap::new(), false, false),
            ResultTone::Ok
        );
    }

    #[test]
    fn batch_result_title_reflects_cancel_warn_and_error() {
        assert_eq!(
            batch_result_title("Compact", false, ResultTone::Ok),
            "Compact Complete"
        );
        assert_eq!(
            batch_result_title("Compact", true, ResultTone::Warn),
            "Compact Cancelled"
        );
        assert_eq!(
            batch_result_title("Decompress", false, ResultTone::Warn),
            "Decompress Complete (warnings)"
        );
        assert_eq!(
            batch_result_title("Purge", false, ResultTone::Error),
            "Purge Failed"
        );
    }
}
