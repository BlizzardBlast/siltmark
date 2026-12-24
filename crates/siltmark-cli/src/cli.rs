use std::path::PathBuf;
use std::str::FromStr;

use clap::{Parser, Subcommand};
use siltmark_core::Ecosystem;

#[derive(Debug, Parser)]
#[command(
    name = "siltmark",
    version,
    about = "Windows-native developer build artifact scanner and WOF compactor"
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Discover developer build artifacts (read-only)
    Scan(ScanArgs),
}

#[derive(Debug, clap::Args)]
pub struct ScanArgs {
    /// Directories to scan (defaults to '.' in walk mode)
    pub paths: Vec<PathBuf>,

    /// Use elevated raw $MFT scanning (requires Administrator)
    #[arg(long)]
    pub mft: bool,

    /// Emit strictly valid `schema_version=1` JSON to stdout
    #[arg(long)]
    pub json: bool,

    /// Minimum allocated artifact size (e.g., 50MB, 1GiB, 4096B)
    #[arg(long, value_parser = parse_human_size)]
    pub min_size: Option<u64>,

    /// Minimum project dormancy age (e.g., 7d, 2w, 48h)
    #[arg(long, value_parser = parse_human_duration_days)]
    pub min_age: Option<u64>,

    /// Comma-separated ecosystem filter (rust,node,python,dotnet,java,cpp,flutter,zig)
    #[arg(long, value_parser = parse_ecosystem_csv)]
    pub ecosystem: Option<Vec<Ecosystem>>,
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

pub fn parse_ecosystem_csv(raw: &str) -> Result<Vec<Ecosystem>, String> {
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
    Ok(out)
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
            Ok(vec![
                Ecosystem::Rust,
                Ecosystem::JsTs,
                Ecosystem::DartFlutter,
                Ecosystem::Cpp
            ])
        );
        assert!(parse_ecosystem_csv("rust,unknown").is_err());
        assert!(parse_ecosystem_csv(" , ").is_err());
    }
}
