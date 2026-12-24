#![allow(clippy::unwrap_used)]

use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path =
            std::env::temp_dir().join(format!("siltmark_cli_{}_{nanos}", std::process::id()));
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn cli_scan_json_emits_schema_v1_and_exit_zero() {
    let tmp = TempDir::new();
    let app = tmp.0.join("demo");
    fs::create_dir_all(app.join("target/debug")).unwrap();
    fs::write(app.join("Cargo.toml"), b"[package]\nname = \"demo\"\n").unwrap();
    fs::write(app.join("target/debug/demo.exe"), vec![1u8; 8192]).unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_siltmark"))
        .args(["scan", "--json"])
        .arg(&tmp.0)
        .output()
        .unwrap();
    assert_eq!(
        output.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(json["schema_version"], 1);
    assert_eq!(json["artifacts"].as_array().unwrap().len(), 1);
    assert_eq!(json["artifacts"][0]["ecosystem"], "rust");
    assert_eq!(json["artifacts"][0]["self_excluded"], false);
}

#[test]
fn cli_invalid_args_exit_two() {
    let bad_size = Command::new(env!("CARGO_BIN_EXE_siltmark"))
        .args(["scan", "--min-size", "not_a_size"])
        .output()
        .unwrap();
    assert_eq!(bad_size.status.code(), Some(2));

    let unknown_flag = Command::new(env!("CARGO_BIN_EXE_siltmark"))
        .args(["scan", "--does-not-exist"])
        .output()
        .unwrap();
    assert_eq!(unknown_flag.status.code(), Some(2));
}

#[test]
fn cli_mft_flag_exits_four() {
    let out = Command::new(env!("CARGO_BIN_EXE_siltmark"))
        .args(["scan", "--mft"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(4));
}
