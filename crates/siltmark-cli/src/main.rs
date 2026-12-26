#![forbid(unsafe_code)]

mod cli;
mod config;
mod exit;
mod output;
mod tui;

use std::collections::BTreeMap;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{CommandFactory, FromArgMatches};
use siltmark_core::{
    ActionKind, ActionPlanner, CancellationToken, CompactionError, CompactionOutcome,
    CompressionAlgorithm, DetectorRegistry, Ecosystem, NoopProgressSink, PathCanonicalizer,
    PlanPolicy, ProgressSink, PurgeError, PurgeMode, PurgeOutcome, ScanError, ScanRequest,
    ScanSnapshot, SkipReason, SystemDenyList, VolumeScanner,
};
use siltmark_ntfs::{
    FsActivityReader, MftVolumeScanner, WalkDirScanner, Win32PathCanonicalizer,
    install_ctrlc_handler, win32,
};
use siltmark_wof::{Win32PurgeBackend, WofCompactionBackend};

use crate::cli::{
    Cli, Command, CompactArgs, CompletionsArgs, DecompressArgs, InspectArgs, PurgeArgs, ScanArgs,
};
use crate::config::UserConfig;
use crate::exit::{ExitContext, determine_exit_code};

fn cli_command() -> clap::Command {
    // Declare a hidden same-ID `config` arg on `completions` so clap skips propagating
    // the visible global `--config` while still rejecting explicit `--config` with exit 2.
    Cli::command().mut_subcommand("completions", |sub| {
        sub.arg(
            clap::Arg::new("config")
                .long("config")
                .value_name("PATH")
                .value_parser(clap::value_parser!(PathBuf))
                .hide(true),
        )
    })
}

fn main() -> ExitCode {
    let cli = match cli_command()
        .try_get_matches()
        .and_then(|m| Cli::from_arg_matches(&m))
    {
        Ok(c) => c,
        Err(err) => {
            let is_help_or_version = matches!(
                err.kind(),
                clap::error::ErrorKind::DisplayHelp | clap::error::ErrorKind::DisplayVersion
            );
            let _ = err.print();
            return if is_help_or_version {
                ExitCode::SUCCESS
            } else {
                determine_exit_code(ExitContext {
                    invalid_args: true,
                    ..ExitContext::default()
                })
            };
        }
    };

    match cli.command {
        Command::Completions(args) => {
            if cli.config.is_some() {
                let _ = writeln!(
                    io::stderr(),
                    "error: --config cannot be used with 'completions'"
                );
                return determine_exit_code(ExitContext {
                    invalid_args: true,
                    ..ExitContext::default()
                });
            }
            run_completions(&args)
        }
        Command::Scan(args) => with_config(cli.config.as_deref(), |cfg| run_scan(&args, cfg)),
        Command::Inspect(args) => with_config(cli.config.as_deref(), |cfg| run_inspect(&args, cfg)),
        Command::Compact(args) => with_config(cli.config.as_deref(), |cfg| run_compact(&args, cfg)),
        Command::Decompress(args) => {
            with_config(cli.config.as_deref(), |cfg| run_decompress(&args, cfg))
        }
        Command::Purge(args) => with_config(cli.config.as_deref(), |cfg| run_purge(&args, cfg)),
        Command::Ui(args) => with_config(cli.config.as_deref(), |cfg| tui::run_ui(&args, cfg)),
    }
}

fn with_config(config_path: Option<&Path>, f: impl FnOnce(&UserConfig) -> ExitCode) -> ExitCode {
    let config = match config::load_config(config_path) {
        Ok(c) => c,
        Err(err) => {
            let _ = writeln!(io::stderr(), "error: {err}");
            return determine_exit_code(ExitContext {
                invalid_args: true,
                ..ExitContext::default()
            });
        }
    };
    f(&config)
}

fn completions_command() -> clap::Command {
    // Keep `--config` on root and config-backed subcommands, never on `completions`,
    // because `clap_complete` still emits `.hide(true)` arguments.
    let base = Cli::command();
    let config_arg = base
        .get_arguments()
        .find(|a| a.get_id() == "config")
        .cloned()
        .map(|a| a.global(false));
    let mut cmd = base.mut_arg("config", |a| a.global(false));
    if let Some(cfg) = config_arg {
        for sub_name in ["scan", "inspect", "compact", "decompress", "purge", "ui"] {
            cmd = cmd.mut_subcommand(sub_name, |sub| sub.arg(cfg.clone()));
        }
    }
    cmd
}

fn run_completions(args: &CompletionsArgs) -> ExitCode {
    let mut cmd = completions_command();
    let mut buf = Vec::new();
    clap_complete::generate(args.shell, &mut cmd, "siltmark", &mut buf);
    let stdout = io::stdout();
    let mut handle = stdout.lock();
    if let Err(err) = handle.write_all(&buf) {
        if err.kind() == io::ErrorKind::BrokenPipe {
            return ExitCode::SUCCESS;
        }
        let _ = writeln!(io::stderr(), "error: failed to write completions: {err}");
        return determine_exit_code(ExitContext {
            fatal: true,
            ..ExitContext::default()
        });
    }
    ExitCode::SUCCESS
}

/// Record non-`BrokenPipe` stdout write errors; return `true` when `fatal` should be set.
fn report_stdout_write_error(err: &io::Error) -> bool {
    if err.kind() == io::ErrorKind::BrokenPipe {
        return false;
    }
    let _ = writeln!(io::stderr(), "error: failed to write output: {err}");
    true
}

pub(crate) fn run_scan_with_progress(
    request: &ScanRequest,
    deny_list: &SystemDenyList,
    cancel: &CancellationToken,
    progress: &dyn ProgressSink,
) -> Result<ScanSnapshot, ScanError> {
    if request.use_mft {
        MftVolumeScanner.scan(
            request,
            &DetectorRegistry::built_in(),
            deny_list,
            &FsActivityReader,
            cancel,
            progress,
        )
    } else {
        WalkDirScanner.scan(
            request,
            &DetectorRegistry::built_in(),
            deny_list,
            &FsActivityReader,
            cancel,
            progress,
        )
    }
}

fn execute_scan(
    paths: &[PathBuf],
    use_mft: bool,
    ecosystems: Option<&[Ecosystem]>,
    min_size: Option<u64>,
    min_age: Option<u64>,
    deny_list: &SystemDenyList,
    cancel: &CancellationToken,
) -> Result<ScanSnapshot, ExitCode> {
    if use_mft && !win32::is_process_elevated() {
        let _ = writeln!(
            io::stderr(),
            "error: --mft requires Administrator privileges"
        );
        return Err(determine_exit_code(ExitContext {
            elevation_required: true,
            ..ExitContext::default()
        }));
    }

    let roots = if use_mft {
        // In MFT mode, omitted paths auto-discover fixed local NTFS volumes.
        paths.to_vec()
    } else if paths.is_empty() {
        vec![PathBuf::from(".")]
    } else {
        paths.to_vec()
    };

    let request = ScanRequest {
        roots,
        ecosystems: ecosystems.map(<[Ecosystem]>::to_vec),
        min_size_bytes: min_size.unwrap_or(0),
        min_age_days: min_age,
        use_mft,
    };

    let scan_result = run_scan_with_progress(&request, deny_list, cancel, &NoopProgressSink);

    match scan_result {
        Ok(s) => Ok(s),
        Err(ScanError::ElevationRequired) => {
            let _ = writeln!(
                io::stderr(),
                "error: --mft requires Administrator privileges"
            );
            Err(determine_exit_code(ExitContext {
                elevation_required: true,
                ..ExitContext::default()
            }))
        }
        Err(err) => {
            let _ = writeln!(io::stderr(), "error: {err}");
            Err(determine_exit_code(ExitContext {
                cancelled: cancel.is_cancelled(),
                fatal: true,
                ..ExitContext::default()
            }))
        }
    }
}

fn setup_cancel() -> CancellationToken {
    let cancel = CancellationToken::new();
    if let Err(err) = install_ctrlc_handler(cancel.clone()) {
        let _ = writeln!(io::stderr(), "warning: {err}");
    }
    cancel
}

fn run_scan(args: &ScanArgs, config: &UserConfig) -> ExitCode {
    let cancel = setup_cancel();
    let deny_list = build_deny_list(config);
    let snapshot = match execute_scan(
        &args.paths,
        args.mft,
        args.ecosystem
            .as_deref()
            .or(config.defaults.ecosystems.as_deref()),
        args.min_size.or(config.defaults.min_size),
        args.min_age.or(config.defaults.min_age),
        &deny_list,
        &cancel,
    ) {
        Ok(s) => s,
        Err(code) => return code,
    };

    for warn in &snapshot.warnings {
        let _ = writeln!(io::stderr(), "warning: {warn}");
    }

    let stdout = io::stdout();
    let mut handle = stdout.lock();
    let write_res = if args.json {
        output::render_json(&snapshot, &mut handle)
    } else {
        output::render_table(&snapshot, &mut handle)
    };
    let fatal = write_res
        .err()
        .is_some_and(|err| report_stdout_write_error(&err));
    determine_exit_code(ExitContext {
        cancelled: snapshot.cancelled,
        fatal,
        partial_failure: snapshot.has_partial_failure(),
        ..ExitContext::default()
    })
}

fn run_inspect(args: &InspectArgs, config: &UserConfig) -> ExitCode {
    let cancel = setup_cancel();
    let mut deny_list = build_deny_list(config);
    let canonicalizer = Win32PathCanonicalizer;
    let info = match canonicalizer.canonicalize_dir(&args.dir) {
        Ok(i) => i,
        Err(err) => {
            let _ = writeln!(io::stderr(), "error: {err}");
            return determine_exit_code(ExitContext {
                fatal: true,
                ..ExitContext::default()
            });
        }
    };
    if let Some(mount) = siltmark_ntfs::win32::resolve_volume_mount_root(&info.path)
        && !mount.is_volume_root()
    {
        deny_list = deny_list.with_volume_mount_roots([mount]);
    }
    if deny_list.is_denied(&info.path) {
        let _ = writeln!(
            io::stderr(),
            "error: path is forbidden by safety deny list (INV-02): {}",
            info.path
        );
        return determine_exit_code(ExitContext {
            fatal: true,
            ..ExitContext::default()
        });
    }

    let inspector = WofCompactionBackend::new(deny_list);
    let report = match inspector.inspect_dir(&info.path, &cancel) {
        Ok(r) => r,
        Err(err) => {
            let _ = writeln!(io::stderr(), "error: {err}");
            return determine_exit_code(ExitContext {
                cancelled: cancel.is_cancelled(),
                fatal: true,
                ..ExitContext::default()
            });
        }
    };

    let stdout = io::stdout();
    let mut handle = stdout.lock();
    let write_res = if args.json {
        output::render_inspect_json(&report, &mut handle)
    } else {
        output::render_inspect_table(&report, &mut handle)
    };
    let fatal = write_res
        .err()
        .is_some_and(|err| report_stdout_write_error(&err));
    determine_exit_code(ExitContext {
        cancelled: report.cancelled,
        fatal,
        partial_failure: report.has_partial_failure(),
        ..ExitContext::default()
    })
}

#[allow(clippy::too_many_arguments)]
fn scan_and_plan_mutation(
    paths: &[PathBuf],
    use_mft: bool,
    ecosystem_cli: Option<&[Ecosystem]>,
    min_size_cli: Option<u64>,
    min_age_cli: Option<u64>,
    include_unknown_cli: bool,
    action: ActionKind,
    config: &UserConfig,
    deny_list: &SystemDenyList,
    cancel: &CancellationToken,
) -> Result<(siltmark_core::ScanSnapshot, siltmark_core::ActionPlan), ExitCode> {
    let include_unknown_dormancy = include_unknown_cli || config.defaults.include_unknown_dormancy;
    let min_size = min_size_cli.or(config.defaults.min_size);
    let min_age = min_age_cli.or(config.defaults.min_age);
    let ecosystems = ecosystem_cli.or(config.defaults.ecosystems.as_deref());
    let snapshot = execute_scan(
        paths, use_mft, ecosystems, min_size, None, deny_list, cancel,
    )?;
    let policy = PlanPolicy {
        action,
        min_age_days: min_age,
        include_unknown_dormancy,
    };
    let plan = ActionPlanner::plan(&snapshot, &policy);
    for warn in &snapshot.warnings {
        let _ = writeln!(io::stderr(), "warning: {warn}");
    }
    Ok((snapshot, plan))
}

fn build_pool_with_warnings(
    threads: Option<usize>,
    has_work: bool,
    cancelled: bool,
    warnings: &mut Vec<String>,
) -> Option<siltmark_wof::ThreadPool> {
    if !has_work || cancelled {
        return None;
    }
    match WofCompactionBackend::build_thread_pool(threads) {
        Ok(p) => p,
        Err(msg) => {
            let full = format!("{msg}; falling back to default pool");
            let _ = writeln!(io::stderr(), "warning: {full}");
            warnings.push(full);
            None
        }
    }
}

fn run_compact(args: &CompactArgs, config: &UserConfig) -> ExitCode {
    let cancel = setup_cancel();
    let deny_list = build_deny_list(config);
    let algo = args
        .algo
        .map(CompressionAlgorithm::from)
        .or(config.defaults.algo)
        .unwrap_or_default();
    let recompress = args.recompress || config.defaults.recompress;
    let include_hardlinks = args.include_hardlinks || config.defaults.include_hardlinks;
    let threads = args.threads.or(config.defaults.threads);
    let action = ActionKind::Compact {
        algo,
        recompress,
        include_hardlinks,
    };
    let (snapshot, plan) = match scan_and_plan_mutation(
        &args.paths,
        args.mft,
        args.ecosystem.as_deref(),
        args.min_size,
        args.min_age,
        args.include_unknown_dormancy,
        action,
        config,
        &deny_list,
        &cancel,
    ) {
        Ok(pair) => pair,
        Err(code) => return code,
    };

    if !args.apply {
        return render_dry_run(
            action,
            &plan,
            &snapshot.warnings,
            snapshot.cancelled,
            snapshot.has_partial_failure(),
            args.json,
        );
    }

    let backend = WofCompactionBackend::new(deny_list);
    let mut warnings = snapshot.warnings;
    let pool = build_pool_with_warnings(
        threads,
        !plan.actions.is_empty(),
        cancel.is_cancelled(),
        &mut warnings,
    );
    let mut outcomes = Vec::with_capacity(plan.actions.len());
    let mut skipped = snapshot.skipped;
    for item in &plan.skipped {
        *skipped.entry(item.reason).or_insert(0) += 1;
    }
    let mut cancelled = snapshot.cancelled;
    let mut fatal = false;

    for planned in &plan.actions {
        if cancel.is_cancelled() {
            cancelled = true;
            break;
        }
        match backend.compact_dir_in_pool(
            &planned.path,
            algo,
            recompress,
            include_hardlinks,
            pool.as_ref(),
            &cancel,
        ) {
            Ok(outcome) => {
                if outcome.cancelled {
                    cancelled = true;
                }
                merge_skipped(&mut skipped, &outcome.skipped);
                outcomes.push(outcome);
            }
            Err(CompactionError::Skipped(reason)) => {
                *skipped.entry(reason).or_insert(0) += 1;
            }
            Err(CompactionError::Io(ref e)) if e.kind() == io::ErrorKind::NotFound => {}
            Err(err) => {
                let _ = writeln!(io::stderr(), "error: {}: {err}", planned.path);
                fatal = true;
            }
        }
    }
    if cancel.is_cancelled() {
        cancelled = true;
    }

    let stdout = io::stdout();
    let mut handle = stdout.lock();
    let write_res = if args.json {
        output::render_compaction_json(
            "compact",
            &outcomes,
            &skipped,
            &warnings,
            cancelled,
            &mut handle,
        )
    } else {
        output::render_compaction_table("compact", &outcomes, &skipped, cancelled, &mut handle)
    };
    if let Err(err) = write_res
        && report_stdout_write_error(&err)
    {
        fatal = true;
    }

    determine_exit_code(ExitContext {
        cancelled,
        fatal,
        partial_failure: has_partial_failure(&skipped),
        ..ExitContext::default()
    })
}

fn run_decompress(args: &DecompressArgs, config: &UserConfig) -> ExitCode {
    let cancel = setup_cancel();
    let deny_list = build_deny_list(config);
    let threads = args.threads.or(config.defaults.threads);
    let action = ActionKind::Decompress;
    let (snapshot, plan) = match scan_and_plan_mutation(
        &args.paths,
        args.mft,
        args.ecosystem.as_deref(),
        args.min_size,
        args.min_age,
        args.include_unknown_dormancy,
        action,
        config,
        &deny_list,
        &cancel,
    ) {
        Ok(pair) => pair,
        Err(code) => return code,
    };

    if !args.apply {
        return render_dry_run(
            action,
            &plan,
            &snapshot.warnings,
            snapshot.cancelled,
            snapshot.has_partial_failure(),
            args.json,
        );
    }

    let backend = WofCompactionBackend::new(deny_list);
    let planned_dirs: Vec<_> = plan.actions.iter().map(|a| a.path.clone()).collect();
    if let Err(err) = backend.check_decompress_headroom(&planned_dirs, &cancel) {
        let _ = writeln!(io::stderr(), "error: {err}");
        return determine_exit_code(ExitContext {
            cancelled: cancel.is_cancelled(),
            fatal: true,
            ..ExitContext::default()
        });
    }

    let mut warnings = snapshot.warnings;
    let pool = build_pool_with_warnings(
        threads,
        !plan.actions.is_empty(),
        cancel.is_cancelled(),
        &mut warnings,
    );
    let mut outcomes: Vec<CompactionOutcome> = Vec::with_capacity(plan.actions.len());
    let mut skipped = snapshot.skipped;
    for item in &plan.skipped {
        *skipped.entry(item.reason).or_insert(0) += 1;
    }
    let mut cancelled = snapshot.cancelled;
    let mut fatal = false;

    for planned in &plan.actions {
        if cancel.is_cancelled() {
            cancelled = true;
            break;
        }
        match backend.decompress_dir_after_headroom_check_in_pool(
            &planned.path,
            pool.as_ref(),
            &cancel,
        ) {
            Ok(outcome) => {
                if outcome.cancelled {
                    cancelled = true;
                }
                merge_skipped(&mut skipped, &outcome.skipped);
                outcomes.push(outcome);
            }
            Err(CompactionError::Skipped(reason)) => {
                *skipped.entry(reason).or_insert(0) += 1;
            }
            Err(CompactionError::Io(ref e)) if e.kind() == io::ErrorKind::NotFound => {}
            Err(err) => {
                let _ = writeln!(io::stderr(), "error: {}: {err}", planned.path);
                fatal = true;
            }
        }
    }
    if cancel.is_cancelled() {
        cancelled = true;
    }

    let stdout = io::stdout();
    let mut handle = stdout.lock();
    let write_res = if args.json {
        output::render_compaction_json(
            "decompress",
            &outcomes,
            &skipped,
            &warnings,
            cancelled,
            &mut handle,
        )
    } else {
        output::render_compaction_table("decompress", &outcomes, &skipped, cancelled, &mut handle)
    };
    if let Err(err) = write_res
        && report_stdout_write_error(&err)
    {
        fatal = true;
    }

    determine_exit_code(ExitContext {
        cancelled,
        fatal,
        partial_failure: has_partial_failure(&skipped),
        ..ExitContext::default()
    })
}

fn run_purge(args: &PurgeArgs, config: &UserConfig) -> ExitCode {
    let cancel = setup_cancel();
    let deny_list = build_deny_list(config);
    let mode = if args.permanent {
        PurgeMode::Permanent
    } else {
        PurgeMode::Trash
    };
    let action = ActionKind::Purge { mode };
    let (snapshot, plan) = match scan_and_plan_mutation(
        &args.paths,
        args.mft,
        args.ecosystem.as_deref(),
        args.min_size,
        args.min_age,
        args.include_unknown_dormancy,
        action,
        config,
        &deny_list,
        &cancel,
    ) {
        Ok(pair) => pair,
        Err(code) => return code,
    };

    if !args.apply {
        return render_dry_run(
            action,
            &plan,
            &snapshot.warnings,
            snapshot.cancelled,
            snapshot.has_partial_failure(),
            args.json,
        );
    }

    let backend = Win32PurgeBackend::new(deny_list);
    let mut outcomes: Vec<PurgeOutcome> = Vec::with_capacity(plan.actions.len());
    let mut skipped = snapshot.skipped;
    for item in &plan.skipped {
        *skipped.entry(item.reason).or_insert(0) += 1;
    }
    let mut cancelled = snapshot.cancelled;
    let mut fatal = false;

    for planned in &plan.actions {
        if cancel.is_cancelled() {
            cancelled = true;
            break;
        }
        match backend.purge_dir_detailed(&planned.path, mode, &cancel) {
            Ok(outcome) => {
                if outcome.cancelled {
                    cancelled = true;
                }
                merge_skipped(&mut skipped, &outcome.skipped);
                outcomes.push(outcome);
            }
            Err(PurgeError::TrashUnavailable(msg)) => {
                let _ = writeln!(
                    io::stderr(),
                    "warning: trash unavailable for {}: {msg}",
                    planned.path
                );
                *skipped.entry(SkipReason::TrashUnavailable).or_insert(0) += 1;
            }
            Err(PurgeError::Skipped(reason)) => {
                *skipped.entry(reason).or_insert(0) += 1;
            }
            Err(PurgeError::Io(ref e)) if e.kind() == io::ErrorKind::NotFound => {}
            Err(err) => {
                let _ = writeln!(io::stderr(), "error: {}: {err}", planned.path);
                fatal = true;
            }
        }
    }
    if cancel.is_cancelled() {
        cancelled = true;
    }

    let stdout = io::stdout();
    let mut handle = stdout.lock();
    let write_res = if args.json {
        output::render_purge_json(
            mode,
            &outcomes,
            &skipped,
            &snapshot.warnings,
            cancelled,
            &mut handle,
        )
    } else {
        output::render_purge_table(mode, &outcomes, &skipped, cancelled, &mut handle)
    };
    if let Err(err) = write_res
        && report_stdout_write_error(&err)
    {
        fatal = true;
    }

    determine_exit_code(ExitContext {
        cancelled,
        fatal,
        partial_failure: has_partial_failure(&skipped),
        ..ExitContext::default()
    })
}

fn render_dry_run(
    action: ActionKind,
    plan: &siltmark_core::ActionPlan,
    warnings: &[String],
    cancelled: bool,
    partial_failure: bool,
    json: bool,
) -> ExitCode {
    let stdout = io::stdout();
    let mut handle = stdout.lock();
    let write_res = if json {
        output::render_plan_json(action, plan, warnings, cancelled, &mut handle)
    } else {
        output::render_plan_table(action, plan, cancelled, &mut handle)
    };
    let fatal = write_res
        .err()
        .is_some_and(|err| report_stdout_write_error(&err));
    determine_exit_code(ExitContext {
        cancelled,
        fatal,
        partial_failure,
        ..ExitContext::default()
    })
}

fn merge_skipped(dst: &mut BTreeMap<SkipReason, u64>, src: &BTreeMap<SkipReason, u64>) {
    for (reason, count) in src {
        *dst.entry(*reason).or_insert(0) += *count;
    }
}

pub(crate) fn has_partial_failure(skipped: &BTreeMap<SkipReason, u64>) -> bool {
    skipped
        .iter()
        .any(|(reason, count)| *count > 0 && reason.is_partial_failure())
}

fn build_deny_list(config: &UserConfig) -> SystemDenyList {
    let canonicalizer = Win32PathCanonicalizer;
    let mut deny = SystemDenyList::default_windows();

    let env_prefixes: Vec<_> = [
        "SystemRoot",
        "ProgramFiles",
        "ProgramFiles(x86)",
        "ProgramData",
    ]
    .into_iter()
    .filter_map(std::env::var_os)
    .filter_map(|p| canonicalizer.canonicalize_dir(p.as_ref()).ok())
    .map(|info| info.path)
    .collect();
    deny = deny.with_absolute_prefixes(env_prefixes);

    let mut extra_prefixes = Vec::new();
    for raw in &config.safety.extra_deny_paths {
        match canonicalizer.canonicalize_dir(raw) {
            Ok(info) => extra_prefixes.push(info.path),
            Err(err) => {
                let _ = writeln!(
                    io::stderr(),
                    "warning: ignoring invalid safety.extra_deny_paths entry '{}': {err}",
                    raw.display()
                );
            }
        }
    }
    if !extra_prefixes.is_empty() {
        deny = deny.with_absolute_prefixes(extra_prefixes);
    }

    if let Some(profile) = std::env::var_os("USERPROFILE")
        && let Ok(info) = canonicalizer.canonicalize_dir(profile.as_ref())
    {
        deny = deny.with_protected_exact_roots([info.path]);
    }

    if let Ok(exe) = std::env::current_exe()
        && let Ok(exe_canon) = canonicalizer.canonicalize_file(&exe)
    {
        deny = deny.with_self_exe(exe_canon);
    }

    deny
}
