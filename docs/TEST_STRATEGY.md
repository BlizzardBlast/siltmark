# Siltmark — Test Strategy

## 1. Testing Pyramid

| Level | Scope | Elevation | Runs In |
| :--- | :--- | :--- | :--- |
| **L1 — Unit** | `siltmark-core` pure domain logic: `VerbatimPath`, `SystemDenyList`, `HardlinkLedger`, `rollup_outer_wins`, all 8 ecosystem detectors + false-positive guards + tie-breakers, `DormancyScorer` (including future-timestamp clamping), `SkipReason::is_partial_failure`, `ActionPlanner`; `siltmark-cli` parsers, exit-code precedence, `INV-13` user config loader, and `AppState` / `TestBackend` TUI render tests | None | Phases 1 & 4 (`cargo test --workspace`) |
| **L2 — Synthetic Image** | Flat NTFS volume image parsing via `MftVolumeScanner::scan_flat_image` (`ntfs-reader::MftScan`): multi-ecosystem detection, false-positive guards, `INV-02`/`INV-04`/`INV-05`, WOF compressed stream sizing, cross-artifact hardlink dedup, and `scope_roots` | None | Phase 2 (implemented: `mft_image_tests.rs`) |
| **L3 — Temp-Dir Integration & Soak/Chaos** | Real Windows NTFS filesystem tests via self-contained RAII `TestTempDir` (no `tempfile` crate): all 8 ecosystems, `> 260`-char paths (`INV-09`), real NTFS junctions (`mklink /J`, `INV-04`), real NTFS hardlinks (`std::fs::hard_link`, `INV-08`), nested vs monorepo rollup, pre-cancelled `CancellationToken`, WOF compact/recompress/decompress round-trip, `READONLY` RAII restoration with preserved mtime, ADS/hardlink/lock/NotBeneficial/TooSmall guards, Recycle Bin long-path & nested-deny-path refusal, bottom-up permanent purge, compiled CLI binary JSON/config/TUI/exit-code tests (`cli_scan.rs`, `cli_phase3.rs`, `cli_phase4.rs`), and Phase 5 soak/chaos suites (`soak_chaos.rs`, `soak_scanner.rs`) | None | Phases 1, 3, 4 & 5 (implemented) |
| **L4 — Elevated Parity & WOF** | Live NTFS `$MFT` vs `WalkDirScanner` parity, USN reason-flag filtering after WOF compaction, WOF round-trip (`compact` → verify byte reduction & file hash → `decompress` → verify expansion), `READONLY` RAII restoration, locked-file Exit Code `3` | Administrator | Phases 2–3 |
| **Benchmarks** | Reproducible std-only release benchmark harness (`cargo run --release -p siltmark-cli --example bench_siltmark`) measuring `WalkDirScanner` discovery, WOF compression ratios/throughput (`xpress4k`/`xpress8k`/`xpress16k`/`lzx` × 1/4 threads), `inspect_dir`, `decompress_dir`, and `purge_dir`; recorded in `docs/BENCHMARKS.md` | None | Phase 5 (implemented) |

---

## 2. Standard Verification Gate (No Admin Required)

All commands must pass cleanly:

1. `cargo fmt --all -- --check`
2. `cargo clippy --workspace --all-targets -- -D warnings`
3. `cargo test --workspace`
4. `cargo tree -d` — confirm zero duplicate Win32 crates; no `windows-sys`, `jwalk`, `crossbeam`, `tokio`, `ctrlc`, or `tempfile`
5. Verify `target/` directory size remains lean and report total size
6. Smoke test: `cargo run -p siltmark-cli -- scan . --json` — valid JSON `schema_version: 1` with `self_excluded: true` on Siltmark's own `target/`
