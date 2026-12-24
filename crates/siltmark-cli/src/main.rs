#![forbid(unsafe_code)]

mod cli;
mod exit;
mod output;

use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use clap::Parser;
use siltmark_core::{
    CancellationToken, DetectorRegistry, NoopProgressSink, PathCanonicalizer, ScanError,
    ScanRequest, SystemDenyList, VolumeScanner,
};
use siltmark_ntfs::{
    FsActivityReader, MftVolumeScanner, WalkDirScanner, Win32PathCanonicalizer,
    install_ctrlc_handler, win32,
};

use crate::cli::{Cli, Command, ScanArgs};
use crate::exit::{ExitContext, determine_exit_code};

fn main() -> ExitCode {
    let cli = match Cli::try_parse() {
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
        Command::Scan(args) => run_scan(&args),
    }
}

fn run_scan(args: &ScanArgs) -> ExitCode {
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

    let cancel = CancellationToken::new();
    if let Err(err) = install_ctrlc_handler(cancel.clone()) {
        let _ = writeln!(io::stderr(), "warning: {err}");
    }

    let roots = if args.mft {
        // In MFT mode, omitted paths auto-discover fixed local NTFS volumes.
        args.paths.clone()
    } else if args.paths.is_empty() {
        vec![PathBuf::from(".")]
    } else {
        args.paths.clone()
    };

    let request = ScanRequest {
        roots,
        ecosystems: args.ecosystem.clone(),
        min_size_bytes: args.min_size.unwrap_or(0),
        min_age_days: args.min_age,
        use_mft: args.mft,
    };

    let deny_list = build_deny_list();
    let scan_result = if args.mft {
        MftVolumeScanner.scan(
            &request,
            &DetectorRegistry::built_in(),
            &deny_list,
            &FsActivityReader,
            &cancel,
            &NoopProgressSink,
        )
    } else {
        WalkDirScanner.scan(
            &request,
            &DetectorRegistry::built_in(),
            &deny_list,
            &FsActivityReader,
            &cancel,
            &NoopProgressSink,
        )
    };
    let snapshot = match scan_result {
        Ok(s) => s,
        Err(ScanError::ElevationRequired) => {
            let _ = writeln!(
                io::stderr(),
                "error: --mft requires Administrator privileges"
            );
            return determine_exit_code(ExitContext {
                elevation_required: true,
                ..ExitContext::default()
            });
        }
        Err(err) => {
            let _ = writeln!(io::stderr(), "error: {err}");
            return determine_exit_code(ExitContext {
                cancelled: cancel.is_cancelled(),
                fatal: true,
                ..ExitContext::default()
            });
        }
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
    if let Err(err) = write_res {
        let _ = writeln!(io::stderr(), "error: failed to write output: {err}");
        return determine_exit_code(ExitContext {
            cancelled: snapshot.cancelled,
            fatal: true,
            ..ExitContext::default()
        });
    }

    determine_exit_code(ExitContext {
        cancelled: snapshot.cancelled,
        partial_failure: snapshot.has_partial_failure(),
        ..ExitContext::default()
    })
}

fn build_deny_list() -> SystemDenyList {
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
