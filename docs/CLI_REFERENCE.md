# Siltmark — CLI & Configuration Reference

> **Target Platform:** Windows 10/11 (`x86_64-pc-windows-msvc` and `aarch64-pc-windows-msvc`) only.

---

## 1. Global Options

| Flag | Description |
| :--- | :--- |
| `--config <PATH>` | Load user config from an explicit TOML file (defaults to `%APPDATA%\siltmark\config.toml` if present). |
| `-h`, `--help` | Print command help (Exit Code `0`). |
| `-V`, `--version` | Print version information (Exit Code `0`). |

---

## 2. Subcommands

### `siltmark scan [PATH ...] [OPTIONS]`
Read-only discovery of developer build artifacts across 8 built-in ecosystems (`rust`, `node`/`js-ts`, `python`, `dotnet`, `java`, `cpp`, `flutter`/`dart-flutter`, `zig`).

- Omitted `[PATH ...]` defaults to `.` in walk mode; auto-discovers fixed local NTFS volumes when `--mft` is set.
- `--mft` — Elevated raw `$MFT` + USN journal scanner (requires Administrator; Exit Code `4` otherwise).
- `--min-size <SIZE>` — Minimum allocated artifact size (`B`, `KB`, `KiB`, `MB`, `MiB`, `GB`, `GiB`).
- `--min-age <DURATION>` — Minimum dormancy age (`h`, `d`, `w`, conservatively rounded up to whole days).
- `--ecosystem <CSV>` — Filter ecosystems (e.g., `rust,node,flutter,cpp`).
- `--json` — Emit strictly valid `schema_version: 1` JSON to `stdout` (warnings/errors go to `stderr`).

### `siltmark inspect <DIR> [--json]`
Read-only Windows Overlay Filter (`WOF`) compression inspection of a directory using pinned handles (`FILE_FLAG_OPEN_REPARSE_POINT`). Allowed on `self_excluded` directories (such as Siltmark's own `target/`).

### `siltmark compact [PATH ...] [OPTIONS]`
Transparently compacts build artifacts in-place via `DeviceIoControl(FSCTL_SET_EXTERNAL_BACKING)`. **Dry-run by default (`INV-01`).**

- `--algo <ALGO>` — `lzx` (default), `xpress16k`, `xpress8k`, `xpress4k`.
- `--apply` — Execute compaction (conflicts with `--dry-run`, Exit Code `2`).
- `--dry-run` — Explicitly preview planned actions without mutating disk.
- `--threads <N>` — Parallel worker count (`>= 1`).
- `--recompress` — Recompress files already WOF-compacted with a different algorithm.
- `--include-hardlinks` — Include files with `nNumberOfLinks > 1` (`INV-08`).
- `--include-unknown-dormancy` — Include artifacts with `Unknown` dormancy when `--min-age` is set.
- Also accepts `--mft`, `--min-size`, `--min-age`, `--ecosystem`, `--json`.

### `siltmark decompress [PATH ...] [OPTIONS]`
Decompresses WOF-backed build artifacts via `FSCTL_DELETE_EXTERNAL_BACKING` after verifying aggregate per-volume free-space headroom (`estimated_expansion + 512 MiB`, `INV-12`). **Dry-run by default (`INV-01`).**

- Accepts `--mft`, `--min-size`, `--min-age`, `--ecosystem`, `--apply` (conflicts with `--dry-run`), `--dry-run`, `--threads`, `--include-unknown-dormancy`, `--json`.

### `siltmark purge [PATH ...] [OPTIONS]`
Removes build artifacts safely. **Dry-run by default (`INV-01`), defaults to `--trash` (Recycle Bin).**

- `--trash` — Move to Recycle Bin via `IFileOperation` (conflicts with `--permanent`, Exit Code `2`). Refuses paths `>= MAX_PATH` (260) with `SkipReason::TrashUnavailable` and **never** falls back to permanent deletion (`INV-09`).
- `--permanent` — Iterative post-order bottom-up handle-pinned permanent delete, unlinking junctions without descending (`INV-04`, `INV-12`).
- Also accepts `--mft`, `--min-size`, `--min-age`, `--ecosystem`, `--apply` (conflicts with `--dry-run`), `--dry-run`, `--include-unknown-dormancy`, `--json`.

### `siltmark completions <SHELL>`
Generates shell tab-completion scripts for `powershell`, `bash`, `zsh`, `fish`, or `elvish` to `stdout`. Runs purely from static CLI metadata and does not read `%APPDATA%\siltmark\config.toml`; passing an explicit `--config <PATH>` is rejected with Exit Code `2`.

```powershell
# Enable completions in your PowerShell $PROFILE
siltmark completions powershell | Out-String | Invoke-Expression

# Or write a script file for bash
siltmark completions bash > ~/.local/share/bash-completion/completions/siltmark
```

### `siltmark ui [PATH ...] [OPTIONS]`
Launches the interactive `ratatui` terminal UI. When `--mft` is set, elevation is checked first (Exit Code `4` without Administrator privileges) before the interactive TTY check (`stdin` and `stdout`; Exit Code `1` cleanly if piped). All mutations require explicit in-UI confirmation, and permanent deletion requires pressing `y` explicitly (`Enter` is rejected).

- Accepts `--mft`, `--min-size`, `--min-age`, `--ecosystem`, `--algo`, `--threads`.

#### PowerShell Examples
```powershell
# Preview LZX compaction on projects older than 30 days
siltmark compact D:\dev --min-age 30d

# Apply XPRESS4K compaction with 4 worker threads and emit JSON
siltmark compact D:\dev --algo xpress4k --threads 4 --apply --json

# Inspect WOF status of a single build directory
siltmark inspect D:\dev\my-app\target

# Move stale artifacts to Recycle Bin (dry-run first, then --apply)
siltmark purge D:\dev --min-age 90d --trash
siltmark purge D:\dev --min-age 90d --trash --apply

# Launch interactive TUI
siltmark ui D:\dev
```

---

## 3. Configuration File (`INV-13`)

Siltmark reads configuration **only** from:
1. Explicit `--config <PATH>` (must exist; otherwise Exit Code `2`), or
2. `%APPDATA%\siltmark\config.toml` (optional; missing file uses built-in defaults).

**Security Guarantees (`INV-13`):**
- Siltmark **never** auto-loads `.siltmark.toml` from CWD or scanned project directories.
- Config files must be regular non-reparse, non-cloud-placeholder files `<= 64 KiB`. UNC (`\\server\share`, `//server/share`) and Win32 device namespace (`\\.\...`) config paths are rejected.
- All tables use strict schema validation (`deny_unknown_fields`); forbidden keys such as `apply = true` or `permanent = true` fail immediately with Exit Code `2`.
- `safety.extra_deny_paths` is strictly additive and can never weaken built-in `INV-02` protections.
- Explicit CLI flags always override config defaults.

### Schema Example (`%APPDATA%\siltmark\config.toml`)
```toml
[defaults]
algo = "lzx"                    # lzx | xpress16k | xpress8k | xpress4k
min_size = "10MiB"              # human size string
min_age = "14d"                 # human duration string (h, d, w)
threads = 4                     # >= 1
ecosystems = ["rust", "node"]   # non-empty array of valid ecosystem names
recompress = false              # applies to compact and ui compaction
include_hardlinks = false       # applies to compact and ui compaction
include_unknown_dormancy = false # applies to compact, decompress, and purge planning (not scan/ui)

[safety]
extra_deny_paths = ['D:\Archive\Keep']
```

---

## 4. Interactive TUI Keybindings

| Key(s) | Action |
| :--- | :--- |
| `j` / `k`, `↓` / `↑` | Move selection down / up |
| `g` / `G`, `Home` / `End` | Jump to first / last row |
| `PgDn` / `PgUp` | Jump 10 rows |
| `Space` | Toggle selection (refuses `self_excluded` artifacts, `INV-12`) |
| `a` / `n` | Select all eligible visible rows / clear selection |
| `s` | Cycle sort column (`size` → `age` → `eco` → `path`) |
| `f` | Cycle ecosystem filter (`all` → 8 ecosystems) |
| `c` | Cycle WOF compression algorithm |
| `i` | Read-only WOF inspect of highlighted directory |
| `r` | Rescan configured roots |
| `x` | Confirm & compact selected (or highlighted) artifact(s) |
| `u` | Confirm & decompress selected (or highlighted) artifact(s) |
| `d` | Confirm & purge to Recycle Bin |
| `D` (`Shift+D`) | Confirm & **permanently delete** (requires explicit `y`) |
| `?` | Toggle keybindings help overlay |
| `Esc` / `Ctrl+C` | Cancel active worker or quit |
| `q` | Quit |

---

## 5. Exit Codes & Precedence

| Code | Meaning |
| :--- | :--- |
| `0` | Success (including benign skips such as `NotBeneficial`, `TooSmall`, `AlreadyCompacted`, `SelfExcluded`) |
| `1` | Fatal runtime/I/O error or non-TTY `siltmark ui` |
| `2` | Invalid CLI args, conflicting flags, invalid config file, or missing explicit `--config` |
| `3` | Partial completion (`Locked`, `AccessDenied`, `TrashUnavailable`, `IoError`) |
| `4` | Elevation required (`--mft` without Administrator token) |
| `130` | Interrupted by user (`Ctrl+C`) |

Precedence (highest to lowest): `2 > 4 > 130 > 1 > 3 > 0`.

---

## 6. JSON Output Schemas (`schema_version: 1`)

All `--json` commands emit strictly valid JSON to `stdout`. Non-UTF-8 paths are rendered lossily with `path_lossy: true`.

- **`scan --json`:** `{ schema_version, roots, artifacts, groups, total_sizes, skipped, warnings, cancelled }`
- **`inspect --json`:** `{ schema_version, root, root_lossy, total_files, wof_compressed_files, logical_bytes, allocated_bytes, by_algorithm, skipped, cancelled }`
- **`compact` / `decompress` / `purge` (dry-run):** `{ schema_version, dry_run: true, action, actions, skipped, estimated_bytes, warnings, cancelled }`
- **`compact` / `decompress --apply --json`:** `{ schema_version, dry_run: false, action, outcomes, files_processed, files_modified, bytes_before, bytes_after, bytes_saved, skipped, warnings, cancelled }`
- **`purge --apply --json`:** `{ schema_version, dry_run: false, mode, outcomes, artifacts_deleted, files_deleted, dirs_deleted, skipped, warnings, cancelled }`
