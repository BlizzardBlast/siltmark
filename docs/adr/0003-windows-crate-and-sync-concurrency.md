# ADR 0003: Single `windows` Crate (`0.62`) & Synchronous Concurrency

- **Status:** Accepted
- **Date:** 2026-12-24

## Context
Siltmark targets Windows 10/11 exclusively and plans to depend on `ntfs-reader = "0.6.0"` in Phase 2. `ntfs-reader 0.6.0` depends directly on `windows = "0.62"`. Introducing `windows-sys` in Phase 1 (or crates like `ctrlc` and `tempfile` that pull in older `windows-sys` versions) would compile duplicate Win32 binding crates and inflate `target/`.

## Decision
1. Use `windows = "0.62"` (`default-features = false`, minimal explicit features) across both `siltmark-ntfs` and `siltmark-wof`, matching `ntfs-reader 0.6.0`.
2. Do **not** add `windows-sys`, `jwalk`, `crossbeam`, `ctrlc`, `tokio`, or `tempfile`.
3. Use synchronous OS threads + `rayon` for parallelism (no async runtime).
4. Implement Ctrl-C handling directly via `SetConsoleCtrlHandler` (~20 lines in `siltmark-ntfs::signal`), and test temp directories via a small RAII `TestTempDir` helper that cleans up long `\\?\` paths safely.
5. Enforce lean workspace Cargo profiles (`debug = "line-tables-only"`, dependency `debug = false` and `opt-level = 1`, release `lto = "thin"`, `strip = "symbols"`, `panic = "abort"`).

## Consequences
- Single Win32 crate family across Phases 1–5 (`cargo tree -d` clean).
- Smaller `target/` directory and faster clean builds.
- Minimal dependency surface and easier security auditing.
