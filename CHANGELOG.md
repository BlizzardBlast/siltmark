# Changelog

All notable changes to Siltmark are documented in this file.

## [1.1.0] - 2026-12-26

Polish, ARM64 Windows support, and package-manager distribution.

### Added
- **Shell Tab Completions:** New `siltmark completions <shell>` subcommand (`powershell`, `bash`, `zsh`, `fish`, `elvish`) powered by `clap_complete`, with `ValueEnum` `--algo` candidates, file/directory/scalar `ValueHint` annotations, clean `BrokenPipe` exit handling (including `--json` outputs), `%APPDATA%\siltmark\config.toml` bypass, and hidden/rejected explicit `--config` (Exit Code `2`).
- **Windows PE Version Metadata:** `crates/siltmark-cli/build.rs` embeds `ProductName`, `FileDescription`, `FileVersion`, `ProductVersion`, `OriginalFilename`, `InternalName`, and `LegalCopyright` into `siltmark.exe` via `winresource` (`default-features = false`, `compile_for("siltmark")`).
- **ARM64 Windows Releases:** `.github/workflows/release.yml` now builds and tests both `x86_64-pc-windows-msvc` (`windows-latest`) and `aarch64-pc-windows-msvc` (`windows-11-arm`), verifies PE metadata and completions, and emits a unified `SHA256SUMS.txt`.
- **Package Manager & `crates.io` Readiness:** Added `[package.metadata.binstall]`, `[package.metadata.docs.rs]`, and full `crates.io` workspace metadata, `packaging/scoop/siltmark.json` (targeting live `v1.0.0` `64bit`; `arm64` is added after `v1.1.0` ships), WinGet `1.10.0` manifests under `packaging/winget/manifests/b/BlizzardBlast/Siltmark/1.0.0/`, optional `WINGET_TOKEN`-gated `winget-releaser` automation, and `packaging/README.md`.
- **Documentation & Security:** Added `docs/assets/tui-preview.svg` embedded in `README.md`, `SECURITY.md` (with SHA256 verification and SmartScreen/SignPath guidance), and updated `CLI_REFERENCE.md`, `PRD.md`, and `ARCHITECTURE.md`.

### Changed
- Removed hardcoded `targets = ["x86_64-pc-windows-msvc"]` from `rust-toolchain.toml` so x64 and ARM64 Windows hosts build natively.

### Fixed
- **CLI `--ecosystem <CSV>` Crash:** Wrapped the parsed ecosystem filter in `EcosystemList` so `clap` 4 uses `ArgAction::Set` / `remove_one` instead of downcasting `Vec<Ecosystem>` as `Ecosystem`, fixing unconditional panics across `scan`, `compact`, `decompress`, `purge`, and `ui` (and repeatable `*--ecosystem=` completion output in `zsh`).
- **Ancestor-Reparse Root Check (`INV-04`/`INV-06`):** Verified `final_path` matches `GetLongPathNameW`-expanded target paths in `WofCompactionBackend::validate_target_dir` and `Win32PurgeBackend::purge_dir_detailed` so intermediate ancestor junctions cannot redirect WOF or purge operations outside the approved path.

## [1.0.0] - 2026-12-25

First stable Windows (`x86_64-pc-windows-msvc`) release completing Phases 1–5.

### Added
- **Phase 1 — Core Domain & Unprivileged Scanner:** 4-crate SOLID workspace (`siltmark-core`, `siltmark-ntfs`, `siltmark-wof`, `siltmark-cli`), 8 built-in artifact ecosystems (17 detectors with project-marker verification, `INV-10`), `VerbatimPath` extended-length normalization (`INV-09`), `SystemDenyList` (`INV-02`), hardlink deduplication (`INV-08`), outer-wins rollup, `WalkDirScanner` (`rayon::scope` + `FindFirstFileExW`), `FsActivityReader` (`.git` worktree & shallow source mtimes), Ctrl-C handler, and `siltmark scan` (table + `schema_version: 1` JSON).
- **Phase 2 — Elevated `$MFT` & USN Activity:** `MftVolumeScanner` (`ntfs-reader::MftScan`, full 64-bit MFT reference-keyed `DirParentIndex`), `UsnActivityReader` filtering strictly to developer write/create/rename reasons (excluding WOF/metadata churn), L2 flat-NTFS image tests, and L4 elevated parity test.
- **Phase 3 — WOF Compaction & Safe Purge:** Handle-pinned `FSCTL_{GET,SET,DELETE}_EXTERNAL_BACKING` (`lzx`, `xpress16k`, `xpress8k`, `xpress4k`), RAII `ReadOnlyGuard` preserving NTFS timestamps (`-1`), `IFileOperation` Recycle Bin (`>= MAX_PATH` refusal without silent fallback, `INV-09`), bottom-up handle-pinned permanent purge, 512 MiB decompression headroom guard (`INV-12`), and CLI `inspect`, `compact`, `decompress`, and `purge` (all dry-run by default, `INV-01`).
- **Phase 4 — Interactive TUI, Strict User Config & Reference:** `ratatui` + `crossterm` TUI (`siltmark ui`) with elevation-before-TTY gating, `INV-12` `self_excluded` refusal, explicit `y` confirmation for permanent delete, generation-stamped workers with post-`join()` drain, strict `INV-13` user config loader (`%APPDATA%\siltmark\config.toml` / `--config`, `64 KiB` cap, UNC/device/reparse/cloud rejection, `deny_unknown_fields`, additive `safety.extra_deny_paths`), and `docs/CLI_REFERENCE.md`.
- **Pre-Phase-5 Hardening:** Pre-`CreateFileW` UNC/mixed-slash/device rejection in `canonicalize_{dir_root,file_path}`, `.git` `gitdir:` mixed-slash rejection, denied-subdir pruning in `WalkDirScanner::measure_artifact_subtree` and `FsActivityReader::scan_shallow_source`, `contains_denied_prefix` check on `PurgeMode::Trash`, memoized `has_blocked_ancestor` in `$MFT` Pass A, harmonized Win32 error/cloud-tag/cluster-size helpers, zero-allocation `eq_ascii_ci_str`, race-free retryable `install_ctrlc_handler`, `subst`-aware decompression headroom grouping, and stricter CI banned-crate (`crossbeam`) + smoke-test checks.
- **Phase 5 — `v1.0` Release Readiness:** L3 soak/chaos test suites (`soak_chaos.rs`, `soak_scanner.rs`), reproducible benchmark example (`bench_siltmark.rs`) with `docs/BENCHMARKS.md`, tag-triggered GitHub Actions release packaging (`.github/workflows/release.yml` producing `.zip` + `SHA256SUMS.txt`), `CHANGELOG.md`, and complete `README.md`.
