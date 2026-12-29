use std::path::PathBuf;
use std::str::FromStr;

use clap::{Parser, Subcommand};
use siltmark_core::{CompressionAlgorithm, Ecosystem};

#[derive(Debug, Parser)]
#[command(
    name = "siltmark",
    version,
    about = "Windows-native developer build artifact scanner and WOF compactor"
)]
pub struct Cli {
    /// Load user config from an explicit TOML path (defaults to %APPDATA%\siltmark\config.toml)
    #[arg(long, global = true, value_name = "PATH", value_hint = clap::ValueHint::FilePath)]
    pub config: Option<PathBuf>,

    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Discover developer build artifacts (read-only)
    Scan(ScanArgs),
    /// Inspect WOF compression status of a directory (read-only)
    Inspect(InspectArgs),
    /// Transparently compact build artifacts via WOF (dry-run by default)
    Compact(CompactArgs),
    /// Decompress WOF-compacted build artifacts (dry-run by default)
    Decompress(DecompressArgs),
    /// Purge build artifacts to Recycle Bin or permanently (dry-run by default)
    Purge(PurgeArgs),
    /// Launch the interactive terminal UI (read-only until explicit confirmation)
    Ui(UiArgs),
    /// Generate shell tab-completion scripts (powershell, bash, zsh, fish, elvish)
    Completions(CompletionsArgs),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
#[value(rename_all = "lowercase")]
pub enum AlgoArg {
    Lzx,
    Xpress16k,
    Xpress8k,
    Xpress4k,
}

impl From<AlgoArg> for CompressionAlgorithm {
    fn from(value: AlgoArg) -> Self {
        match value {
            AlgoArg::Lzx => Self::Lzx,
            AlgoArg::Xpress16k => Self::Xpress16k,
            AlgoArg::Xpress8k => Self::Xpress8k,
            AlgoArg::Xpress4k => Self::Xpress4k,
        }
    }
}

/// Parsed comma-separated list of target ecosystems (avoids `clap_derive` `Vec<T>` downcast mismatch).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EcosystemList(pub Vec<Ecosystem>);

impl std::ops::Deref for EcosystemList {
    type Target = [Ecosystem];

    fn deref(&self) -> &[Ecosystem] {
        &self.0
    }
}

#[derive(Debug, clap::Args)]
pub struct CompletionsArgs {
    /// Target shell to generate completions for
    #[arg(value_enum)]
    pub shell: clap_complete::Shell,
}

#[derive(Debug, clap::Args)]
pub struct ScanArgs {
    /// Directories to scan (defaults to '.' in walk mode)
    #[arg(value_hint = clap::ValueHint::DirPath)]
    pub paths: Vec<PathBuf>,

    /// Use elevated raw $MFT scanning (requires Administrator)
    #[arg(long)]
    pub mft: bool,

    /// Emit strictly valid `schema_version=1` JSON to stdout
    #[arg(long)]
    pub json: bool,

    /// Minimum allocated artifact size (e.g., 50MB, 1GiB, 4096B)
    #[arg(long, value_parser = parse_human_size, value_hint = clap::ValueHint::Other)]
    pub min_size: Option<u64>,

    /// Minimum project dormancy age (e.g., 7d, 2w, 48h)
    #[arg(long, value_parser = parse_human_duration_days, value_hint = clap::ValueHint::Other)]
    pub min_age: Option<u64>,

    /// Comma-separated ecosystem filter (rust,node,python,dotnet,java,cpp,flutter,zig)
    #[arg(long, value_parser = parse_ecosystem_csv, value_hint = clap::ValueHint::Other)]
    pub ecosystem: Option<EcosystemList>,
}

#[derive(Debug, clap::Args)]
pub struct InspectArgs {
    /// Directory to inspect (read-only)
    #[arg(value_hint = clap::ValueHint::DirPath)]
    pub dir: PathBuf,

    /// Emit strictly valid `schema_version=1` JSON to stdout
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, clap::Args)]
#[allow(clippy::struct_excessive_bools)]
pub struct CompactArgs {
    /// Directories to scan and compact (defaults to '.' in walk mode)
    #[arg(value_hint = clap::ValueHint::DirPath)]
    pub paths: Vec<PathBuf>,

    /// Use elevated raw $MFT scanning (requires Administrator)
    #[arg(long)]
    pub mft: bool,

    /// WOF compression algorithm (lzx, xpress16k, xpress8k, xpress4k; defaults to config or lzx)
    #[arg(long, value_enum, ignore_case = true)]
    pub algo: Option<AlgoArg>,

    /// Minimum allocated artifact size (e.g., 50MB, 1GiB, 4096B)
    #[arg(long, value_parser = parse_human_size, value_hint = clap::ValueHint::Other)]
    pub min_size: Option<u64>,

    /// Minimum project dormancy age (e.g., 7d, 2w, 48h)
    #[arg(long, value_parser = parse_human_duration_days, value_hint = clap::ValueHint::Other)]
    pub min_age: Option<u64>,

    /// Comma-separated ecosystem filter (rust,node,python,dotnet,java,cpp,flutter,zig)
    #[arg(long, value_parser = parse_ecosystem_csv, value_hint = clap::ValueHint::Other)]
    pub ecosystem: Option<EcosystemList>,

    /// Apply compaction changes (default is dry-run)
    #[arg(long, conflicts_with = "dry_run")]
    pub apply: bool,

    /// Explicitly preview planned actions without mutating disk
    #[arg(long)]
    pub dry_run: bool,

    /// Worker thread count for parallel compaction
    #[arg(long, value_parser = parse_positive_threads, value_hint = clap::ValueHint::Other)]
    pub threads: Option<usize>,

    /// Recompress files already WOF-compacted with a different algorithm
    #[arg(long)]
    pub recompress: bool,

    /// Include hardlinked files (`nNumberOfLinks > 1`) during compaction
    #[arg(long)]
    pub include_hardlinks: bool,

    /// Include artifacts with unknown dormancy when `--min-age` is set
    #[arg(long)]
    pub include_unknown_dormancy: bool,

    /// Emit strictly valid `schema_version=1` JSON to stdout
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, clap::Args)]
#[allow(clippy::struct_excessive_bools)]
pub struct DecompressArgs {
    /// Directories to scan and decompress (defaults to '.' in walk mode)
    #[arg(value_hint = clap::ValueHint::DirPath)]
    pub paths: Vec<PathBuf>,

    /// Use elevated raw $MFT scanning (requires Administrator)
    #[arg(long)]
    pub mft: bool,

    /// Minimum allocated artifact size (e.g., 50MB, 1GiB, 4096B)
    #[arg(long, value_parser = parse_human_size, value_hint = clap::ValueHint::Other)]
    pub min_size: Option<u64>,

    /// Minimum project dormancy age (e.g., 7d, 2w, 48h)
    #[arg(long, value_parser = parse_human_duration_days, value_hint = clap::ValueHint::Other)]
    pub min_age: Option<u64>,

    /// Comma-separated ecosystem filter (rust,node,python,dotnet,java,cpp,flutter,zig)
    #[arg(long, value_parser = parse_ecosystem_csv, value_hint = clap::ValueHint::Other)]
    pub ecosystem: Option<EcosystemList>,

    /// Apply decompression changes (default is dry-run)
    #[arg(long, conflicts_with = "dry_run")]
    pub apply: bool,

    /// Explicitly preview planned actions without mutating disk
    #[arg(long)]
    pub dry_run: bool,

    /// Worker thread count for parallel decompression
    #[arg(long, value_parser = parse_positive_threads, value_hint = clap::ValueHint::Other)]
    pub threads: Option<usize>,

    /// Include artifacts with unknown dormancy when `--min-age` is set
    #[arg(long)]
    pub include_unknown_dormancy: bool,

    /// Emit strictly valid `schema_version=1` JSON to stdout
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, clap::Args)]
#[allow(clippy::struct_excessive_bools)]
pub struct PurgeArgs {
    /// Directories to scan and purge (defaults to '.' in walk mode)
    #[arg(value_hint = clap::ValueHint::DirPath)]
    pub paths: Vec<PathBuf>,

    /// Use elevated raw $MFT scanning (requires Administrator)
    #[arg(long)]
    pub mft: bool,

    /// Move artifacts to the Windows Recycle Bin (default)
    #[arg(long, conflicts_with = "permanent")]
    pub trash: bool,

    /// Permanently delete artifacts bottom-up without Recycle Bin
    #[arg(long)]
    pub permanent: bool,

    /// Minimum allocated artifact size (e.g., 50MB, 1GiB, 4096B)
    #[arg(long, value_parser = parse_human_size, value_hint = clap::ValueHint::Other)]
    pub min_size: Option<u64>,

    /// Minimum project dormancy age (e.g., 7d, 2w, 48h)
    #[arg(long, value_parser = parse_human_duration_days, value_hint = clap::ValueHint::Other)]
    pub min_age: Option<u64>,

    /// Comma-separated ecosystem filter (rust,node,python,dotnet,java,cpp,flutter,zig)
    #[arg(long, value_parser = parse_ecosystem_csv, value_hint = clap::ValueHint::Other)]
    pub ecosystem: Option<EcosystemList>,

    /// Apply purge deletions (default is dry-run)
    #[arg(long, conflicts_with = "dry_run")]
    pub apply: bool,

    /// Explicitly preview planned actions without mutating disk
    #[arg(long)]
    pub dry_run: bool,

    /// Include artifacts with unknown dormancy when `--min-age` is set
    #[arg(long)]
    pub include_unknown_dormancy: bool,

    /// Emit strictly valid `schema_version=1` JSON to stdout
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, clap::Args)]
pub struct UiArgs {
    /// Directories to scan (defaults to '.' in walk mode)
    #[arg(value_hint = clap::ValueHint::DirPath)]
    pub paths: Vec<PathBuf>,

    /// Use elevated raw $MFT scanning (requires Administrator)
    #[arg(long)]
    pub mft: bool,

    /// Minimum allocated artifact size (e.g., 50MB, 1GiB, 4096B)
    #[arg(long, value_parser = parse_human_size, value_hint = clap::ValueHint::Other)]
    pub min_size: Option<u64>,

    /// Minimum project dormancy age (e.g., 7d, 2w, 48h)
    #[arg(long, value_parser = parse_human_duration_days, value_hint = clap::ValueHint::Other)]
    pub min_age: Option<u64>,

    /// Comma-separated ecosystem filter (rust,node,python,dotnet,java,cpp,flutter,zig)
    #[arg(long, value_parser = parse_ecosystem_csv, value_hint = clap::ValueHint::Other)]
    pub ecosystem: Option<EcosystemList>,

    /// Default WOF compression algorithm for TUI compaction (lzx, xpress16k, xpress8k, xpress4k)
    #[arg(long, value_enum, ignore_case = true)]
    pub algo: Option<AlgoArg>,

    /// Worker thread count for parallel compaction/decompression
    #[arg(long, value_parser = parse_positive_threads, value_hint = clap::ValueHint::Other)]
    pub threads: Option<usize>,
}

/// Parse a strictly positive thread count (`>= 1`).
pub fn parse_positive_threads(raw: &str) -> Result<usize, String> {
    let n: usize = raw
        .trim()
        .parse()
        .map_err(|_| format!("invalid thread count '{raw}'"))?;
    if n == 0 {
        return Err("thread count must be at least 1".to_owned());
    }
    Ok(n)
}

/// Parse human byte sizes (`B`, `KB`, `KiB`, `MB`, `MiB`, `GB`, `GiB`) with checked arithmetic.
pub fn parse_human_size(raw: &str) -> Result<u64, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("size cannot be empty".to_owned());
    }
    let split = trimmed
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(trimmed.len());
    let (num_str, unit_str) = trimmed.split_at(split);
    if num_str.is_empty() {
        return Err(format!("invalid size '{raw}'"));
    }
    let value: u64 = num_str
        .parse()
        .map_err(|_| format!("invalid size number '{raw}'"))?;
    let mult: u64 = match unit_str.trim().to_ascii_lowercase().as_str() {
        "" | "b" => 1,
        "kb" => 1_000,
        "kib" | "k" => 1_024,
        "mb" => 1_000_000,
        "mib" | "m" => 1_024 * 1_024,
        "gb" => 1_000_000_000,
        "gib" | "g" => 1_024 * 1_024 * 1_024,
        other => return Err(format!("unknown size unit '{other}' in '{raw}'")),
    };
    value
        .checked_mul(mult)
        .ok_or_else(|| format!("size overflows u64: '{raw}'"))
}

/// Parse duration strings (`h`, `d`, `w`) into whole days.
pub fn parse_human_duration_days(raw: &str) -> Result<u64, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("duration cannot be empty".to_owned());
    }
    let split = trimmed
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(trimmed.len());
    let (num_str, unit_str) = trimmed.split_at(split);
    if num_str.is_empty() {
        return Err(format!("invalid duration '{raw}'"));
    }
    let value: u64 = num_str
        .parse()
        .map_err(|_| format!("invalid duration number '{raw}'"))?;
    match unit_str.trim().to_ascii_lowercase().as_str() {
        "d" | "" => Ok(value),
        "w" => value
            .checked_mul(7)
            .ok_or_else(|| format!("duration overflows u64: '{raw}'")),
        "h" => Ok(value.div_ceil(24)),
        other => Err(format!("unknown duration unit '{other}' in '{raw}'")),
    }
}

pub fn parse_ecosystem_csv(raw: &str) -> Result<EcosystemList, String> {
    let mut out = Vec::new();
    for part in raw.split(',') {
        let trimmed = part.trim();
        if trimmed.is_empty() {
            continue;
        }
        out.push(Ecosystem::from_str(trimmed)?);
    }
    if out.is_empty() {
        return Err("ecosystem filter cannot be empty".to_owned());
    }
    Ok(EcosystemList(out))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_human_sizes() {
        assert_eq!(parse_human_size("0B"), Ok(0));
        assert_eq!(parse_human_size("50MB"), Ok(50_000_000));
        assert_eq!(parse_human_size("2KiB"), Ok(2_048));
        assert_eq!(parse_human_size("1gib"), Ok(1_073_741_824));
        assert!(parse_human_size("").is_err());
        assert!(parse_human_size("10XB").is_err());
        assert!(parse_human_size("999999999999999GB").is_err());
    }

    #[test]
    fn parses_human_durations_conservatively() {
        assert_eq!(parse_human_duration_days("0h"), Ok(0));
        assert_eq!(parse_human_duration_days("12h"), Ok(1));
        assert_eq!(parse_human_duration_days("24h"), Ok(1));
        assert_eq!(parse_human_duration_days("25h"), Ok(2));
        assert_eq!(parse_human_duration_days("7d"), Ok(7));
        assert_eq!(parse_human_duration_days("2w"), Ok(14));
        assert!(parse_human_duration_days("3m").is_err());
    }

    #[test]
    fn parses_ecosystem_csv_aliases() {
        assert_eq!(
            parse_ecosystem_csv("rust,node,flutter,cpp"),
            Ok(EcosystemList(vec![
                Ecosystem::Rust,
                Ecosystem::JsTs,
                Ecosystem::DartFlutter,
                Ecosystem::Cpp
            ]))
        );
        assert!(parse_ecosystem_csv("rust,unknown").is_err());
        assert!(parse_ecosystem_csv(" , ").is_err());
    }

    #[test]
    fn cli_definition_passes_clap_debug_assert() {
        use clap::CommandFactory;
        Cli::command().debug_assert();
    }

    #[test]
    fn parses_ecosystem_flag_across_all_subcommands() {
        let expected = Some(EcosystemList(vec![Ecosystem::Rust, Ecosystem::JsTs]));
        for sub in ["scan", "compact", "decompress", "purge", "ui"] {
            let cli = Cli::try_parse_from(["siltmark", sub, "--ecosystem", "rust,node"])
                .unwrap_or_else(|e| panic!("failed to parse '{sub} --ecosystem rust,node': {e}"));
            let parsed = match cli.command {
                Command::Scan(a) => a.ecosystem,
                Command::Compact(a) => a.ecosystem,
                Command::Decompress(a) => a.ecosystem,
                Command::Purge(a) => a.ecosystem,
                Command::Ui(a) => a.ecosystem,
                other => panic!("unexpected command parsed for '{sub}': {other:?}"),
            };
            assert_eq!(parsed, expected, "subcommand={sub}");
        }
    }

    #[test]
    fn parses_positive_threads() {
        assert_eq!(parse_positive_threads("1"), Ok(1));
        assert_eq!(parse_positive_threads("8"), Ok(8));
        assert!(parse_positive_threads("0").is_err());
        assert!(parse_positive_threads("abc").is_err());
    }
}
