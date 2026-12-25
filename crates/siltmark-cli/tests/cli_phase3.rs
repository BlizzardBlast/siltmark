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
            "siltmark_cli_p3_{tag}_{}_{nanos}",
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
fn cli_phase3_conflicting_and_invalid_flags_exit_two() {
    assert_eq!(
        bin()
            .args(["compact", "--apply", "--dry-run"])
            .output()
            .unwrap()
            .status
            .code(),
        Some(2)
    );
    assert_eq!(
        bin()
            .args(["purge", "--trash", "--permanent"])
            .output()
            .unwrap()
            .status
            .code(),
        Some(2)
    );
    assert_eq!(
        bin()
            .args(["compact", "--threads", "0"])
            .output()
            .unwrap()
            .status
            .code(),
        Some(2)
    );
    assert_eq!(
        bin()
            .args(["compact", "--algo", "bogus"])
            .output()
            .unwrap()
            .status
            .code(),
        Some(2)
    );
}

#[test]
fn cli_phase3_dry_run_default_never_mutates() {
    let tmp = TempDir::new("dryrun");
    let app = tmp.0.join("demo");
    let target = app.join("target");
    fs::create_dir_all(&target).unwrap();
    fs::write(app.join("Cargo.toml"), b"[package]\nname = \"demo\"\n").unwrap();
    let artifact_file = target.join("big.bin");
    fs::write(&artifact_file, vec![b'A'; 128 * 1024]).unwrap();

    // Compact dry-run (default)
    let compact_out = bin()
        .args(["compact", "--json"])
        .arg(&tmp.0)
        .output()
        .unwrap();
    assert_eq!(
        compact_out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&compact_out.stderr)
    );
    let compact_json: serde_json::Value = serde_json::from_slice(&compact_out.stdout).unwrap();
    assert_eq!(compact_json["schema_version"], 1);
    assert_eq!(compact_json["dry_run"], true);
    assert_eq!(compact_json["actions"].as_array().unwrap().len(), 1);

    // Inspect confirms file is NOT compressed.
    let inspect_out = bin()
        .args(["inspect", "--json"])
        .arg(&target)
        .output()
        .unwrap();
    assert_eq!(inspect_out.status.code(), Some(0));
    let inspect_json: serde_json::Value = serde_json::from_slice(&inspect_out.stdout).unwrap();
    assert_eq!(inspect_json["schema_version"], 1);
    assert_eq!(inspect_json["wof_compressed_files"], 0);

    // Purge dry-run (default)
    let purge_out = bin()
        .args(["purge", "--permanent", "--json"])
        .arg(&tmp.0)
        .output()
        .unwrap();
    assert_eq!(purge_out.status.code(), Some(0));
    let purge_json: serde_json::Value = serde_json::from_slice(&purge_out.stdout).unwrap();
    assert_eq!(purge_json["schema_version"], 1);
    assert_eq!(purge_json["dry_run"], true);
    assert!(
        artifact_file.exists(),
        "dry-run purge must never delete files"
    );
}

#[test]
fn cli_phase3_compact_inspect_decompress_and_purge_end_to_end() {
    let tmp = TempDir::new("e2e");
    let app = tmp.0.join("demo");
    let target = app.join("target");
    fs::create_dir_all(&target).unwrap();
    fs::write(app.join("Cargo.toml"), b"[package]\nname = \"demo\"\n").unwrap();
    let payload = vec![b'X'; 256 * 1024];
    let artifact_file = target.join("output.bin");
    fs::write(&artifact_file, &payload).unwrap();

    // 1. compact --apply --algo xpress4k --json
    let c_out = bin()
        .args(["compact", "--algo", "xpress4k", "--apply", "--json"])
        .arg(&tmp.0)
        .output()
        .unwrap();
    assert_eq!(
        c_out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&c_out.stderr)
    );
    let c_json: serde_json::Value = serde_json::from_slice(&c_out.stdout).unwrap();
    assert_eq!(c_json["schema_version"], 1);
    assert_eq!(c_json["dry_run"], false);
    assert_eq!(c_json["files_modified"], 1);
    assert!(c_json["bytes_saved"].as_u64().unwrap() > 0);
    assert_eq!(fs::read(&artifact_file).unwrap(), payload);

    // 2. inspect --json confirms xpress4k compression
    let i_out = bin()
        .args(["inspect", "--json"])
        .arg(&target)
        .output()
        .unwrap();
    assert_eq!(i_out.status.code(), Some(0));
    let i_json: serde_json::Value = serde_json::from_slice(&i_out.stdout).unwrap();
    assert_eq!(i_json["schema_version"], 1);
    assert_eq!(i_json["wof_compressed_files"], 1);
    assert_eq!(i_json["by_algorithm"]["xpress4k"], 1);

    // 3. decompress --apply --json
    let d_out = bin()
        .args(["decompress", "--apply", "--json"])
        .arg(&tmp.0)
        .output()
        .unwrap();
    assert_eq!(
        d_out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&d_out.stderr)
    );
    let d_json: serde_json::Value = serde_json::from_slice(&d_out.stdout).unwrap();
    assert_eq!(d_json["schema_version"], 1);
    assert_eq!(d_json["dry_run"], false);
    assert_eq!(d_json["files_modified"], 1);
    assert_eq!(fs::read(&artifact_file).unwrap(), payload);

    // 4. purge --permanent --apply --json
    let p_out = bin()
        .args(["purge", "--permanent", "--apply", "--json"])
        .arg(&tmp.0)
        .output()
        .unwrap();
    assert_eq!(
        p_out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&p_out.stderr)
    );
    let p_json: serde_json::Value = serde_json::from_slice(&p_out.stdout).unwrap();
    assert_eq!(p_json["schema_version"], 1);
    assert_eq!(p_json["dry_run"], false);
    assert_eq!(p_json["artifacts_deleted"], 1);
    assert!(!target.exists());
}

#[test]
fn cli_phase3_min_age_routes_through_action_planner() {
    let tmp = TempDir::new("min_age");
    let app = tmp.0.join("demo");
    let target = app.join("target");
    fs::create_dir_all(&target).unwrap();
    fs::write(app.join("Cargo.toml"), b"[package]\nname = \"demo\"\n").unwrap();
    fs::write(target.join("fresh.bin"), vec![b'A'; 128 * 1024]).unwrap();

    // Fresh artifact is excluded by ActionPlanner when --min-age 30d is requested.
    let out = bin()
        .args(["compact", "--min-age", "30d", "--json"])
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
    assert_eq!(json["actions"].as_array().unwrap().len(), 0);
}
