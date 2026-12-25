#![allow(clippy::unwrap_used)]

use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "siltmark_cli_p4_{tag}_{}_{nanos}",
            std::process::id()
        ));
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
fn cli_phase4_config_applies_defaults_and_cli_overrides() {
    let tmp = TempDir::new("cfg_apply");
    let app = tmp.0.join("demo");
    let target = app.join("target");
    let denied = tmp.0.join("denied_proj");
    let denied_target = denied.join("target");
    fs::create_dir_all(&target).unwrap();
    fs::create_dir_all(&denied_target).unwrap();
    fs::write(app.join("Cargo.toml"), b"[package]\nname = \"demo\"\n").unwrap();
    fs::write(denied.join("Cargo.toml"), b"[package]\nname = \"denied\"\n").unwrap();
    fs::write(target.join("a.bin"), vec![b'A'; 128 * 1024]).unwrap();
    fs::write(denied_target.join("b.bin"), vec![b'B'; 128 * 1024]).unwrap();

    let cfg_path = tmp.0.join("user.toml");
    let cfg_body = format!(
        "[defaults]\nalgo = \"xpress4k\"\nmin_age = \"30d\"\n\n[safety]\nextra_deny_paths = ['{}']\n",
        denied.display()
    );
    fs::write(&cfg_path, cfg_body).unwrap();

    // Config min_age=30d skips fresh artifact; extra_deny_paths skips denied_proj.
    let dry_out = bin()
        .args(["--config"])
        .arg(&cfg_path)
        .args(["compact", "--json"])
        .arg(&tmp.0)
        .output()
        .unwrap();
    assert_eq!(
        dry_out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&dry_out.stderr)
    );
    let dry_json: serde_json::Value = serde_json::from_slice(&dry_out.stdout).unwrap();
    assert_eq!(dry_json["dry_run"], true);
    assert_eq!(dry_json["actions"].as_array().unwrap().len(), 0);

    // Explicit CLI --min-age 0d overrides config min_age, while config algo=xpress4k and
    // extra_deny_paths remain active.
    let apply_out = bin()
        .args(["--config"])
        .arg(&cfg_path)
        .args(["compact", "--min-age", "0d", "--apply", "--json"])
        .arg(&tmp.0)
        .output()
        .unwrap();
    assert_eq!(
        apply_out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&apply_out.stderr)
    );
    let apply_json: serde_json::Value = serde_json::from_slice(&apply_out.stdout).unwrap();
    assert_eq!(apply_json["files_modified"], 1);

    let inspect_ok = bin()
        .args(["inspect", "--json"])
        .arg(&target)
        .output()
        .unwrap();
    let inspect_json: serde_json::Value = serde_json::from_slice(&inspect_ok.stdout).unwrap();
    assert_eq!(inspect_json["by_algorithm"]["xpress4k"], 1);

    // denied_proj\target must remain untouched.
    let inspect_denied = bin()
        .args(["inspect", "--json"])
        .arg(&denied_target)
        .output()
        .unwrap();
    let denied_json: serde_json::Value = serde_json::from_slice(&inspect_denied.stdout).unwrap();
    assert_eq!(denied_json["wof_compressed_files"], 0);
}

#[test]
fn cli_phase4_config_rejects_malformed_missing_and_forbidden_apply() {
    let tmp = TempDir::new("cfg_reject");
    let missing = tmp.0.join("does_not_exist.toml");
    assert_eq!(
        bin()
            .args(["--config"])
            .arg(&missing)
            .args(["scan"])
            .arg(&tmp.0)
            .output()
            .unwrap()
            .status
            .code(),
        Some(2)
    );

    let malformed = tmp.0.join("bad.toml");
    fs::write(&malformed, "[defaults\nalgo =").unwrap();
    assert_eq!(
        bin()
            .args(["--config"])
            .arg(&malformed)
            .args(["scan"])
            .arg(&tmp.0)
            .output()
            .unwrap()
            .status
            .code(),
        Some(2)
    );

    let forbidden = tmp.0.join("forbidden.toml");
    fs::write(&forbidden, "[defaults]\napply = true\n").unwrap();
    assert_eq!(
        bin()
            .args(["--config"])
            .arg(&forbidden)
            .args(["compact"])
            .arg(&tmp.0)
            .output()
            .unwrap()
            .status
            .code(),
        Some(2)
    );
}

#[test]
fn cli_phase4_ignores_untrusted_repo_local_siltmark_toml() {
    let tmp = TempDir::new("untrusted_cfg");
    let app = tmp.0.join("demo");
    let target = app.join("target");
    fs::create_dir_all(&target).unwrap();
    fs::write(app.join("Cargo.toml"), b"[package]\nname = \"demo\"\n").unwrap();
    fs::write(target.join("file.bin"), vec![b'X'; 64 * 1024]).unwrap();

    // Place a malicious/malformed repo-local .siltmark.toml inside the scanned directory.
    fs::write(
        app.join(".siltmark.toml"),
        "[defaults]\napply = true\n{{{invalid",
    )
    .unwrap();
    fs::write(tmp.0.join(".siltmark.toml"), "[defaults]\napply = true\n").unwrap();

    let out = bin()
        .current_dir(&tmp.0)
        .args(["compact", "--json"])
        .arg(&tmp.0)
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let json: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(json["schema_version"], 1);
    assert_eq!(json["dry_run"], true);
    assert_eq!(json["actions"].as_array().unwrap().len(), 1);
}

#[test]
fn cli_phase4_loads_default_appdata_config_when_flag_omitted() {
    let tmp = TempDir::new("appdata_cfg");
    let app = tmp.0.join("demo");
    let target = app.join("target");
    fs::create_dir_all(&target).unwrap();
    fs::write(app.join("Cargo.toml"), b"[package]\nname = \"demo\"\n").unwrap();
    fs::write(target.join("a.bin"), vec![b'Z'; 128 * 1024]).unwrap();

    let appdata_dir = tmp.0.join("appdata");
    let cfg_dir = appdata_dir.join("siltmark");
    fs::create_dir_all(&cfg_dir).unwrap();
    fs::write(
        cfg_dir.join("config.toml"),
        "[defaults]\nalgo = \"xpress4k\"\nmin_age = \"30d\"\n",
    )
    .unwrap();

    // Without --config, %APPDATA%\siltmark\config.toml applies min_age = 30d.
    let dry_out = bin()
        .env("APPDATA", &appdata_dir)
        .args(["compact", "--json"])
        .arg(&tmp.0)
        .output()
        .unwrap();
    assert_eq!(
        dry_out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&dry_out.stderr)
    );
    let dry_json: serde_json::Value = serde_json::from_slice(&dry_out.stdout).unwrap();
    assert_eq!(dry_json["dry_run"], true);
    assert_eq!(dry_json["actions"].as_array().unwrap().len(), 0);

    // Explicit --min-age 0d overrides default config while keeping algo = xpress4k.
    let apply_out = bin()
        .env("APPDATA", &appdata_dir)
        .args(["compact", "--min-age", "0d", "--apply", "--json"])
        .arg(&tmp.0)
        .output()
        .unwrap();
    assert_eq!(
        apply_out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&apply_out.stderr)
    );
    let apply_json: serde_json::Value = serde_json::from_slice(&apply_out.stdout).unwrap();
    assert_eq!(apply_json["files_modified"], 1);

    let inspect_out = bin()
        .args(["inspect", "--json"])
        .arg(&target)
        .output()
        .unwrap();
    assert_eq!(inspect_out.status.code(), Some(0));
    let inspect_json: serde_json::Value = serde_json::from_slice(&inspect_out.stdout).unwrap();
    assert_eq!(inspect_json["by_algorithm"]["xpress4k"], 1);
}

#[test]
fn cli_phase4_ui_non_tty_exits_cleanly() {
    let tmp = TempDir::new("ui_non_tty");
    let out = bin().args(["ui"]).arg(&tmp.0).output().unwrap();
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("TTY") || stderr.contains("interactive terminal"),
        "expected TTY error message, got: {stderr}"
    );

    // Non-elevated returns Exit Code 4 (Administrator required); elevated CI reaches the TTY gate
    // and returns Exit Code 1.
    let mft_out = bin().args(["ui", "--mft"]).arg(&tmp.0).output().unwrap();
    let mft_stderr = String::from_utf8_lossy(&mft_out.stderr);
    match mft_out.status.code() {
        Some(4) => assert!(
            mft_stderr.contains("Administrator"),
            "expected Administrator error, got: {mft_stderr}"
        ),
        Some(1) => assert!(
            mft_stderr.contains("TTY") || mft_stderr.contains("interactive terminal"),
            "expected TTY error on elevated host, got: {mft_stderr}"
        ),
        other => panic!("unexpected exit code {other:?}; stderr: {mft_stderr}"),
    }
}
