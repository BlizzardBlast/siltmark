# Siltmark — Product Requirements Document (PRD)

> **Status:** `v1.1` Implemented (Phases 1–5 Complete)
> **Target Platform:** Windows 10/11 (`x86_64-pc-windows-msvc` and `aarch64-pc-windows-msvc`) **only**. No macOS/Linux abstractions, CI targets, or cross-platform shims.

---

## 1. Vision & Core Differentiators

**Siltmark** is a Windows-native Rust CLI/TUI tool for discovering, scoring, transparently compacting (via Windows Overlay Filter `WOF`), and safely purging developer build artifacts (`target/`, `node_modules/`, `.venv/`, `bin/`, `obj/`, `.next/`, etc.) on NTFS volumes.

1. **Dual-Tier Discovery:**
   - **Elevated `$MFT` Streaming (Phase 2):** Raw `$MFT` scan via `ntfs-reader::MftScan` + 64-bit MFT file-reference-keyed `DirNode`/`DirParentIndex` for sub-5-second full-drive discovery.
   - **Unprivileged Fallback (Phase 1):** Lean parallel Win32 walker (`rayon::scope` + `FindFirstFileExW` with `FindExInfoBasic` and `FIND_FIRST_EX_LARGE_FETCH`) for scoped folder scans without elevation.
2. **True Dormancy Scoring:**
   - Combines NTFS USN Change Journal write recency (Phase 2, elevated, filtered to developer write/create/rename reasons) with Git metadata (`.git/index`, `.git/logs/HEAD`, `.git/HEAD`, `.git/FETCH_HEAD`, and `.git` worktree files) plus sibling manifest/source timestamps instead of unreliable NTFS `LastAccessTime`.
3. **Non-Destructive WOF Compaction (Phase 3):**
   - Compacts artifacts in-place via handle-pinned `DeviceIoControl(FSCTL_SET_EXTERNAL_BACKING)` (`LZX` default; `XPRESS16K`, `XPRESS8K`, `XPRESS4K` selectable) so projects stay 100% runnable while reclaiming 40–70% disk space.

---

## 2. Dormancy Bands & Activity Sources

### Dormancy Bands

| Band | Age Range | Meaning |
| :--- | :--- | :--- |
| `Active` | `< 7d` | Recently modified project (future timestamps clamped to `0d` / `Active`) |
| `Cooling` | `7–29d` | Moderately idle |
| `Dormant` | `30–89d` | Idle; primary candidate for compaction |
| `Stale` | `>= 90d` | Long-idle; candidate for compaction or purge |
| `Unknown` | `None` | No trustworthy timestamp available; excluded when `--min-age` is set unless explicitly opted in |

### `ActivitySource` (highest to lowest authority)
1. `UsnJournal` — NTFS USN Change Journal (filtered developer mutation reasons only; Phase 2)
2. `GitMetadata` — `.git/index`, `.git/logs/HEAD`, `.git/HEAD`, `.git/FETCH_HEAD`, or worktree gitdir file
3. `SourceMtime` — Shallow sibling source/manifest modification time
4. `ArtifactMtime` — Fallback maximum mtime inside the artifact directory
5. `Unknown` — No readable timestamp

---

## 3. CLI Contract

```text
siltmark [--config PATH] scan [PATH ...] [--mft] [--json] [--min-size 50MB] [--min-age 7d] [--ecosystem rust,node]
siltmark [--config PATH] inspect <DIR> [--json]
siltmark [--config PATH] compact [PATH ...] [--mft] [--algo lzx|xpress16k|xpress8k|xpress4k] [--min-size 50MB] [--min-age 7d] [--ecosystem rust,node] [--apply] [--dry-run] [--threads N] [--recompress] [--include-hardlinks] [--include-unknown-dormancy] [--json]
siltmark [--config PATH] decompress [PATH ...] [--mft] [--min-size 50MB] [--min-age 7d] [--ecosystem rust,node] [--apply] [--dry-run] [--threads N] [--include-unknown-dormancy] [--json]
siltmark [--config PATH] purge [PATH ...] [--mft] [--trash | --permanent] [--min-size 50MB] [--min-age 30d] [--ecosystem rust,node] [--apply] [--dry-run] [--include-unknown-dormancy] [--json]
siltmark [--config PATH] ui [PATH ...] [--mft] [--min-size 50MB] [--min-age 7d] [--ecosystem rust,node] [--algo lzx|xpress16k|xpress8k|xpress4k] [--threads N]
siltmark completions <powershell|bash|zsh|fish|elvish>
```

### CLI Behavioral Rules
- **Dry-Run by Default (`INV-01`):** `compact`, `decompress`, and `purge` perform zero writes unless `--apply` is passed.
- **Conflicting Flags:** `--apply` conflicts with `--dry-run` (Exit Code `2`). `--trash` conflicts with `--permanent` (Exit Code `2`).
- **Purge Default:** `purge` defaults to `--trash` (Recycle Bin), never `--permanent`. Never silently falls back from `--trash` to `--permanent`.
- **Omitted `[PATH ...]`:** Defaults to `.` (current working directory) in unprivileged walk mode. Fixed local NTFS volumes (or `C:\`) are scanned only when `--mft` is explicitly requested.
- **Algorithm Default:** `compact` defaults to `lzx`. Supported values: `lzx`, `xpress16k`, `xpress8k`, `xpress4k`.
- **Human Size Parsing:** Accepts `B`, `KB`, `KiB`, `MB`, `MiB`, `GB`, `GiB` (case-insensitive) with checked integer arithmetic (invalid values exit `2`).
- **Human Duration Parsing:** Accepts `h`, `d`, `w` (converted conservatively to whole days; invalid values exit `2`).
- **Output Streams:** When `--json` is passed, `stdout` emits **strictly valid JSON** only. All progress updates, warnings, and errors go to `stderr`.
- **JSON Schema (`schema_version: 1`):** Stable, versioned DTOs containing `schema_version`, `roots`, `artifacts`, `groups`, `total_sizes` (`logical_bytes`, `allocated_bytes`, `unique_allocated_bytes`, `shared_hardlink_bytes`, `file_count`, `hardlinked_file_count`), `skipped`, `warnings`, and `cancelled`. Non-UTF-8 paths are rendered lossily with `path_lossy: true`.

---

## 4. Exit Codes & Precedence

| Exit Code | Meaning |
| :--- | :--- |
| `0` | Success (including benign optimization skips like `NotBeneficial`, `TooSmall`, `AlreadyCompacted`) |
| `1` | Fatal runtime or unrecoverable I/O error |
| `2` | Invalid CLI arguments, conflicting flags, or malformed config |
| `3` | Partial completion: one or more actionable failures (`Locked`, `AccessDenied`, `TrashUnavailable`, `IoError`) |
| `4` | Elevation required (`--mft` requested without Administrator token) |
| `130` | Interrupted by user (`Ctrl+C`) after graceful cleanup |

**Precedence (highest to lowest):** `2 > 4 > 130 > 1 > 3 > 0`.

> **Important:** Exit Code `3` fires **only** for actionable partial failures (`SkipReason::is_partial_failure() == true`: `Locked`, `AccessDenied`, `TrashUnavailable`, `IoError`). Normal optimization skips (`NotBeneficial`, `TooSmall`, `AlreadyCompacted`, `Encrypted`, `Sparse`, `NtfsCompressed`, `AlternateDataStream`, `ReparsePoint`, `CloudPlaceholder`, `DeniedSystemPath`, `VolumeBoundary`, `HardlinkSkipped`, `SelfExcluded`, `SystemAttribute`, `UnknownDormancy`) keep Exit Code `0`.

---

## 5. Non-Goals (Out of Scope)
- Cross-platform support (Linux/macOS/WSL POSIX paths)
- Force-unlocking files held by other processes
- Modifying system directories, installed programs, or cloud-placeholder stubs
- Automatic background daemons or scheduled cleanup without user invocation
- Auto-loading untrusted configuration files from scanned project directories
