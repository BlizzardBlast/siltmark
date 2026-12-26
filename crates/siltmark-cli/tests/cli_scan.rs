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
fn cli_completions_supports_all_shells_and_algo_values() {
    let cases = [
        ("powershell", "Register-ArgumentCompleter"),
        ("bash", "_siltmark"),
        ("zsh", "#compdef siltmark"),
        ("fish", "complete -c siltmark"),
        ("elvish", "set edit:completion:arg-completer[siltmark]"),
    ];
    for (shell, marker) in cases {
        let out = bin().args(["completions", shell]).output().unwrap();
        assert_eq!(
            out.status.code(),
            Some(0),
            "shell={shell} stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            stdout.contains(marker),
            "shell={shell} missing marker {marker}"
        );
        // `powershell` and `elvish` static `clap_complete` generators do not emit flag value lists.
        match shell {
            "powershell" => {
                let comp_block = stdout
                    .split("'siltmark;completions' {")
                    .nth(1)
                    .and_then(|rest| rest.split("break").next())
                    .unwrap_or("");
                assert!(
                    !comp_block.is_empty() && !comp_block.contains("--config"),
                    "powershell completions block should exist and omit --config:\n{comp_block}"
                );
            }
            "bash" => {
                let algo_block = stdout
                    .split("--algo)")
                    .nth(1)
                    .and_then(|rest| rest.split(";;").next())
                    .unwrap_or("");
                assert!(
                    !algo_block.contains("compgen -f"),
                    "bash --algo completion should not fall back to filenames:\n{algo_block}"
                );
                for algo in ["lzx", "xpress16k", "xpress8k", "xpress4k"] {
                    assert!(
                        algo_block.contains(algo),
                        "bash --algo block missing candidate {algo}:\n{algo_block}"
                    );
                }
                let comp_block = stdout
                    .split("siltmark__subcmd__completions)")
                    .nth(1)
                    .and_then(|rest| rest.split("return 0").next())
                    .unwrap_or("");
                assert!(
                    !comp_block.is_empty() && !comp_block.contains("--config"),
                    "bash completions subcommand block should exist and omit --config:\n{comp_block}"
                );
                let scan_block = stdout
                    .split("siltmark__subcmd__scan)")
                    .nth(1)
                    .and_then(|rest| rest.split("return 0").next())
                    .unwrap_or("");
                assert!(
                    scan_block.contains("--config"),
                    "bash scan subcommand block should retain --config:\n{scan_block}"
                );
            }
            "zsh" => {
                assert!(
                    stdout.contains(":ALGO:(lzx xpress16k xpress8k xpress4k)"),
                    "zsh missing --algo value list"
                );
                assert!(
                    !stdout.contains("*--ecosystem="),
                    "zsh --ecosystem completion should not be marked repeatable"
                );
                let comp_block = stdout
                    .split("(completions)")
                    .nth(1)
                    .and_then(|rest| rest.split(";;").next())
                    .unwrap_or("");
                assert!(
                    !comp_block.is_empty() && !comp_block.contains("--config"),
                    "zsh completions block should exist and omit --config:\n{comp_block}"
                );
            }
            "fish" => {
                assert!(
                    stdout.contains(r#"-a "lzx\t''"#)
                        && stdout.contains(r"xpress16k\t''")
                        && stdout.contains(r"xpress8k\t''")
                        && stdout.contains(r#"xpress4k\t''""#),
                    "fish missing --algo value list"
                );
                assert!(
                    !stdout.contains("using_subcommand completions\" -l config"),
                    "fish completions should omit --config"
                );
            }
            "elvish" => {
                let comp_block = stdout
                    .split("&'siltmark;completions'= {")
                    .nth(1)
                    .and_then(|rest| rest.split('}').next())
                    .unwrap_or("");
                assert!(
                    !comp_block.is_empty() && !comp_block.contains("--config"),
                    "elvish completions block should exist and omit --config:\n{comp_block}"
                );
            }
            _ => {}
        }
    }

    let comp_help = bin().args(["completions", "--help"]).output().unwrap();
    assert_eq!(comp_help.status.code(), Some(0));
    assert!(
        !String::from_utf8_lossy(&comp_help.stdout).contains("--config"),
        "completions --help should not advertise --config"
    );

    let bad = bin()
        .args(["completions", "invalid-shell"])
        .output()
        .unwrap();
    assert_eq!(bad.status.code(), Some(2));
}

#[test]
fn cli_completions_config_isolation_broken_pipe_and_case_insensitive_algo() {
    // 1. Malformed %APPDATA%\siltmark\config.toml must NOT break default completions.
    let tmp = TempDir::new();
    let cfg_dir = tmp.0.join("siltmark");
    fs::create_dir_all(&cfg_dir).unwrap();
    fs::write(cfg_dir.join("config.toml"), b"this is not valid toml = [").unwrap();
    let ok = bin()
        .env("APPDATA", &tmp.0)
        .args(["completions", "powershell"])
        .output()
        .unwrap();
    assert_eq!(
        ok.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&ok.stderr)
    );

    // 2. Explicit --config with `completions` must fail with exit code 2.
    let explicit_cfg = bin()
        .args(["--config", "missing.toml", "completions", "powershell"])
        .output()
        .unwrap();
    assert_eq!(explicit_cfg.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&explicit_cfg.stderr).contains("--config"),
        "stderr: {}",
        String::from_utf8_lossy(&explicit_cfg.stderr)
    );

    // 3. BrokenPipe on stdout exits 0 with empty stderr (both `completions` and `--json`).
    let mut child = bin()
        .args(["completions", "powershell"])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    drop(child.stdout.take());
    let pipe_out = child.wait_with_output().unwrap();
    assert_eq!(
        pipe_out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&pipe_out.stderr)
    );
    assert!(
        pipe_out.stderr.is_empty(),
        "unexpected stderr on BrokenPipe: {}",
        String::from_utf8_lossy(&pipe_out.stderr)
    );

    let json_dir = tmp.0.join("pipe_proj");
    fs::create_dir_all(json_dir.join("target/debug")).unwrap();
    fs::write(json_dir.join("Cargo.toml"), b"[package]\nname = \"pipe\"\n").unwrap();
    fs::write(json_dir.join("target/debug/a.bin"), vec![1u8; 4096]).unwrap();
    let mut json_child = bin()
        .args(["scan", "--json"])
        .arg(&json_dir)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    drop(json_child.stdout.take());
    let json_pipe_out = json_child.wait_with_output().unwrap();
    assert_eq!(
        json_pipe_out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&json_pipe_out.stderr)
    );
    assert!(
        json_pipe_out.stderr.is_empty(),
        "unexpected stderr on scan --json BrokenPipe: {}",
        String::from_utf8_lossy(&json_pipe_out.stderr)
    );

    // 4. Case-insensitive `--algo LZX` continues to parse cleanly.
    let dry = bin()
        .args(["compact", "--algo", "LZX", "--dry-run"])
        .arg(&tmp.0)
        .output()
        .unwrap();
    assert_eq!(
        dry.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&dry.stderr)
    );
}

#[test]
fn cli_ecosystem_filter_works_end_to_end_without_panicking() {
    let tmp = TempDir::new();
    let rust_app = tmp.0.join("rust_app");
    fs::create_dir_all(rust_app.join("target/debug")).unwrap();
    fs::write(rust_app.join("Cargo.toml"), b"[package]\nname = \"r\"\n").unwrap();
    fs::write(rust_app.join("target/debug/a.bin"), vec![1u8; 4096]).unwrap();

    let node_app = tmp.0.join("node_app");
    fs::create_dir_all(node_app.join("node_modules")).unwrap();
    fs::write(node_app.join("package.json"), b"{\"name\":\"n\"}\n").unwrap();
    fs::write(node_app.join("node_modules/x.js"), b"module.exports=1;\n").unwrap();

    let py_app = tmp.0.join("py_app");
    fs::create_dir_all(py_app.join(".venv")).unwrap();
    fs::write(py_app.join("pyproject.toml"), b"[project]\nname=\"p\"\n").unwrap();
    fs::write(py_app.join(".venv/pyvenv.cfg"), b"home = C:\\Python\n").unwrap();

    let scan = bin()
        .args(["scan", "--ecosystem", "rust,node", "--json"])
        .arg(&tmp.0)
        .output()
        .unwrap();
    assert_eq!(
        scan.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&scan.stderr)
    );
    let json: serde_json::Value = serde_json::from_slice(&scan.stdout).unwrap();
    let ecosystems: Vec<&str> = json["artifacts"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|a| a["ecosystem"].as_str())
        .collect();
    assert_eq!(ecosystems.len(), 2, "json: {json}");
    assert!(ecosystems.contains(&"rust"), "json: {json}");
    assert!(ecosystems.contains(&"js-ts"), "json: {json}");

    for sub in ["compact", "decompress", "purge"] {
        let out = bin()
            .args([sub, "--ecosystem", "rust", "--dry-run"])
            .arg(&tmp.0)
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(0),
            "subcommand={sub} stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    let invalid = bin()
        .args(["scan", "--ecosystem", "invalid_eco"])
        .arg(&tmp.0)
        .output()
        .unwrap();
    assert_eq!(invalid.status.code(), Some(2));

    let repeated = bin()
        .args(["scan", "--ecosystem", "rust", "--ecosystem", "node"])
        .arg(&tmp.0)
        .output()
        .unwrap();
    assert_eq!(repeated.status.code(), Some(2));
}
