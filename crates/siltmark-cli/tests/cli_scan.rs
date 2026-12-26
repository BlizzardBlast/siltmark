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

fn bin() -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_siltmark"));
    cmd.env_remove("APPDATA");
    cmd
}

#[test]
fn cli_scan_json_emits_schema_v1_and_exit_zero() {
    let tmp = TempDir::new();
    let app = tmp.0.join("demo");
    fs::create_dir_all(app.join("target/debug")).unwrap();
    fs::write(app.join("Cargo.toml"), b"[package]\nname = \"demo\"\n").unwrap();
    fs::write(app.join("target/debug/demo.exe"), vec![1u8; 8192]).unwrap();

    let output = bin().args(["scan", "--json"]).arg(&tmp.0).output().unwrap();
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
    let bad_size = bin()
        .args(["scan", "--min-size", "not_a_size"])
        .output()
        .unwrap();
    assert_eq!(bad_size.status.code(), Some(2));

    let unknown_flag = bin().args(["scan", "--does-not-exist"]).output().unwrap();
    assert_eq!(unknown_flag.status.code(), Some(2));
}

#[test]
fn cli_mft_flag_respects_elevation_gate() {
    if siltmark_ntfs::win32::is_process_elevated() {
        // On elevated runners (e.g., GitHub Actions `windows-latest`), verify `--mft` bypasses
        // the exit-4 privilege gate and enforces `INV-02` denied-root protection without scanning
        // the host `$MFT`.
        let system_root = std::env::var_os("SystemRoot")
            .map_or_else(|| PathBuf::from(r"C:\Windows"), PathBuf::from);
        let out = bin()
            .args(["scan", "--mft"])
            .arg(&system_root)
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_ne!(out.status.code(), Some(4), "stderr: {stderr}");
        assert_eq!(out.status.code(), Some(1), "stderr: {stderr}");
        assert!(
            stderr.contains("INV-02") && stderr.contains("forbidden by safety deny list"),
            "expected denied-root error, got stderr: {stderr}"
        );
    } else {
        let out = bin().args(["scan", "--mft"]).output().unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(4), "stderr: {stderr}");
        assert!(
            stderr.contains("Administrator"),
            "expected Administrator error, got stderr: {stderr}"
        );
    }
}

#[test]
fn cli_completions_generates_powershell_and_bash_scripts() {
    let ps = bin().args(["completions", "powershell"]).output().unwrap();
    assert_eq!(
        ps.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&ps.stderr)
    );
    let ps_stdout = String::from_utf8_lossy(&ps.stdout);
    assert!(ps_stdout.contains("Register-ArgumentCompleter"));
    assert!(ps_stdout.contains("siltmark"));

    let bash = bin().args(["completions", "bash"]).output().unwrap();
    assert_eq!(
        bash.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&bash.stderr)
    );
    let bash_stdout = String::from_utf8_lossy(&bash.stdout);
    assert!(bash_stdout.contains("_siltmark"));

    let bad = bin()
        .args(["completions", "invalid-shell"])
        .output()
        .unwrap();
    assert_eq!(bad.status.code(), Some(2));
}
