# ADR 0001: Dual-Tier NTFS Discovery (`WalkDirScanner` + `MftVolumeScanner`)

- **Status:** Accepted
- **Date:** 2026-12-24

## Context
Scanning a full developer NTFS volume with millions of files via standard OS directory traversal can take minutes, whereas reading the raw `$MFT` requires Administrator privileges. Siltmark must be fast for full-drive scans and still work cleanly without elevation on scoped folders.

## Decision
Define a `VolumeScanner` trait in `siltmark-core` with two Windows-native implementations in `siltmark-ntfs`:
1. **Phase 1 — `WalkDirScanner` (Unprivileged):** Lean parallel walker built directly on `rayon::scope` + Win32 `FindFirstFileExW` (`FindExInfoBasic`, `FIND_FIRST_EX_LARGE_FETCH`). Replaces deprecated `jwalk` (which also pulls in `crossbeam` and hides raw `dwReserved0` reparse tags).
2. **Phase 2 — `MftVolumeScanner` (Elevated):** Streams `$MFT` via `ntfs-reader::MftScan` + 64-bit MFT file-reference-keyed `DirNode`/`DirParentIndex` (avoiding freed-record sequence-reuse collisions) for low-memory, sub-5-second full-drive scans, paired with `UsnActivityReader`.

Both scanners share the exact same `(VolumeIdentity, FileId)` representation (`u64` volume serial + `u128` `FILE_ID_128`, whose lower 64 bits align with NTFS's 64-bit File Reference Number).

## Consequences
- Zero `jwalk` / `crossbeam` bloat in `target/`.
- Unprivileged users get safe, fast scoped scans with immediate reparse/cloud pruning from `WIN32_FIND_DATAW` without extra stat calls.
- Elevated `--mft` mode drops in cleanly behind the existing `VolumeScanner` trait in Phase 2.
