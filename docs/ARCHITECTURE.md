# Siltmark — Architecture

## 1. Workspace Layout (SOLID & Dependency Inversion)

`siltmark` is a 4-crate Cargo workspace (`edition = "2024"`, `rust-version = "1.88"`, `resolver = "3"`). `siltmark-cli` is the sole composition root.

```text
siltmark/
├── Cargo.toml                  # Workspace root, strict lints, lean profiles
├── rust-toolchain.toml         # Stable Rust toolchain (x64 & ARM64 hosts)
├── clippy.toml                 # Test-only allowances for unwrap/expect/indexing
├── docs/                       # Phase 0 specifications & ADRs
└── crates/
    ├── siltmark-core/          # #![forbid(unsafe_code)] Pure domain, traits, detectors, scorer, planner
    ├── siltmark-ntfs/          # #![deny(unsafe_code)]   Win32 walker, canonicalizer, activity reader, Ctrl-C
    ├── siltmark-wof/           # #![deny(unsafe_code)]   WOF FSCTL compaction & purge backends (Phase 3)
    └── siltmark-cli/           # #![forbid(unsafe_code)] clap CLI, JSON/table output, TUI (Phase 4)
```

```mermaid
flowchart TD
    CLI["siltmark-cli (#![forbid(unsafe_code)])<br/>Composition root, clap, JSON/table, TUI"]
    CORE["siltmark-core (#![forbid(unsafe_code)])<br/>Domain types, traits, detectors, deny list, planner"]
    NTFS["siltmark-ntfs (#![deny(unsafe_code)])<br/>WalkDirScanner, FsActivityReader, MftVolumeScanner, UsnActivityReader"]
    WOF["siltmark-wof (#![deny(unsafe_code)])<br/>WofCompactionBackend, Win32PurgeBackend"]

    CLI --> CORE
    CLI --> NTFS
    CLI --> WOF
    NTFS --> CORE
    WOF --> CORE
```

---

## 2. Core Trait Boundaries (`siltmark-core::traits`)

| Trait | Responsibility | SOLID Role |
| :--- | :--- | :--- |
| `PathCanonicalizer` | Resolves CLI roots to canonical `VerbatimPath` + `VolumeIdentity` + filesystem name, rejecting reparse roots | DIP boundary for Win32 path resolution |
| `VolumeScanner` | Streams/prunes directories using injected `&DetectorRegistry`, `&SystemDenyList`, `&CancellationToken`, `&dyn ProgressSink` into `ScanSnapshot` | OCP/DIP for `WalkDirScanner` (Phase 1) and `MftVolumeScanner` (Phase 2) |
| `ActivityReader` | Resolves project-level last-active timestamp and `ActivitySource` into `ActivityMap` | DIP for `FsActivityReader` (Phase 1) and `UsnActivityReader` (Phase 2) |
| `ArtifactDetector` | `id()`, `ecosystem()`, `match_dir(&DirContext)` inside deterministic `DetectorRegistry` | OCP for built-in ecosystem rules |
| `CompactionInspector` | Read-only `inspect(&VerbatimPath)` | ISP split so read-only callers never receive mutators |
| `CompactionBackend: CompactionInspector` | `compact(...)`, `decompress(...)` | Phase 3 WOF FSCTL implementation |
| `PurgeBackend` | `purge_dir(...)` supporting `Trash` and `Permanent` | Phase 3 Recycle Bin / bottom-up Win32 deleter |
| `ProgressSink` | `Send + Sync` batched/atomic progress reporting (CLI stderr, TUI channel, no-op test sink) | Decouples UI from I/O |

---

## 3. Memory, Concurrency & Handle Hygiene

- **No Async Runtime:** Synchronous OS threads + `rayon`. No `tokio`, no `crossbeam`, no deprecated `jwalk`.
- **Streaming & Early Pruning:** `VolumeScanner::scan` never buffers every file on a volume into RAM. Denied trees, reparse-point directories, and cloud directories are pruned before recursion. `DetectorRegistry::could_match_dir_name` avoids enumerating children of unrelated directories, and cached `child_entries` prevent any directory from being enumerated twice. Overlapping CLI roots are collapsed before spawning, and direct artifact CLI roots (e.g., `siltmark scan ./target`) are supported.
- **Standard Library RAII Handles:** File and directory handles use `std::os::windows::io::OwnedHandle` after validating `!handle.is_invalid() && !handle.0.is_null()`. `FindFirstFileExW` search handles use a small RAII `FindHandle` calling `FindClose` on drop.
- **Zero Duplicate Win32 Crates:** Both `siltmark-ntfs` and `siltmark-wof` use `windows = "0.62"` with minimal explicit features matching `ntfs-reader = "0.6.0"` (Phase 2). No `windows-sys`, `ctrlc`, or `tempfile`.
- **Lean `target/` Hygiene:**
  - `debug = "line-tables-only"`, dependency `debug = false` and `opt-level = 1`
  - `siltmark-core` depends only on `thiserror` (JSON DTOs live in `siltmark-cli`)
  - `clap` uses `default-features = false` with only required features; `clap_complete` generates static shell completion scripts without runtime config I/O
  - `winresource` (`default-features = false`) embeds Windows PE `VERSIONINFO` metadata only into the `siltmark` binary via `crates/siltmark-cli/build.rs` (`compile_for("siltmark")`)
  - `ratatui` uses `default-features = false` (`crossterm_0_29`); benchmarks use a std-only example (`bench_siltmark.rs`) with no `criterion` dependency

---

## 4. Dormancy Signal Design

### Phase 1: `FsActivityReader`
For each matched artifact's `project_root`:
1. **Git metadata (`ActivitySource::GitMetadata`):**
   - Checks `root/.git`, and if absent walks up at most 3 non-system-denied ancestor directories to support monorepo subpackages.
   - If `.git` is a directory: inspect mtimes of `.git/index`, `.git/logs/HEAD`, `.git/HEAD`, and `.git/FETCH_HEAD` (`.git/HEAD` alone stays stale during normal commits on the same branch).
   - If `.git` is a file (git worktree / submodule): cap reads to 4 KiB, reject UNC (`\\` / `//`) `gitdir:` targets, canonicalize non-reparse `gitdir:` targets, and verify `!deny_list.is_system_denied(...)`.
2. **Sibling manifests & bounded source scan (`ActivitySource::SourceMtime`):**
   - Shallow walk of `project_root` (depth `<= 2`, max `64` files), skipping `.git`, reparse points, and known artifact directories.
3. **Recency combination:** Returns `max(GitMetadata, SourceMtime)` (preferring `GitMetadata` on ties) so uncommitted WIP edits in `src/` always keep a project classified as `Active`.
4. **Fallback (`ActivitySource::ArtifactMtime`):** Maximum observed mtime within the artifact subtree.
5. **Future-timestamp clamping:** Timestamps later than `now` are clamped to `0d` (`DormancyBand::Active`) to prevent clock-skew underflow.

### Phase 2: `MftVolumeScanner` & `UsnActivityReader` (Implemented)
- **`MftVolumeScanner` (2-pass streaming over `ntfs-reader::MftScan`):**
  - Keys directory topology, marker lists, blocked-directory sets, artifact lookup maps, and `DirParentIndex` by full **64-bit MFT file references** (`(sequence << 48) | record_num`) so freed-and-reused directory slots never misattribute stale child markers, files, or historical USN events.
  - Pass A parses `$STANDARD_INFORMATION` / `$REPARSE_POINT` attributes only for directories and deduplicates marker names per parent reference.
  - Pass B preserves per-link counts inside the same artifact (`file_count` / `hardlinked_file_count`) in parity with `WalkDirScanner`, while `HardlinkLedger` and `GlobalSizeAggregator` deduplicate bytes (`INV-08`).
  - Always invokes the injected `ActivityReader` and layers live USN journal results on top (`max(UsnJournal, injected)`).
  - **WOF vs non-WOF allocation sizing note:** `ntfs-reader 0.6` exposes WOF `WofCompressedData` named `$DATA` stream sizes directly, so WOF-compressed files report their compressed allocation accurately, and non-WOF sparse files are measured accurately via `StreamReader::extents()` (`ExtentLocation::Volume`). On live volumes, non-WOF NTFS-compressed (LZNT1) files query `FileCompressionInfo::CompressedFileSize` via a pinned handle (`inspect_file_pinned`, preserving `INV-02`/`INV-04`/`INV-06` and verifying `FileId`); offline flat-image scans fall back to cluster-rounded stream `data_size` because `ntfs-reader` keeps `nonresident_header` crate-private.
- **`UsnActivityReader`:**
  - Filters USN Change Journal records to developer content/lifecycle reasons only:
    - `USN_REASON_DATA_OVERWRITE`
    - `USN_REASON_DATA_EXTEND`
    - `USN_REASON_DATA_TRUNCATION`
    - `USN_REASON_FILE_CREATE`
    - `USN_REASON_RENAME_NEW_NAME`
  - Explicitly excludes `USN_REASON_COMPRESSION_CHANGE`, `USN_REASON_REPARSE_POINT_CHANGE`, `USN_REASON_BASIC_INFO_CHANGE`, `USN_REASON_SECURITY_CHANGE`, `USN_REASON_EA_CHANGE`, `USN_REASON_INDEXABLE_CHANGE`, and `USN_REASON_OBJECT_ID_CHANGE` so running `siltmark compact` never resets a project's dormancy to `0d`.
  - Uses `DirParentIndex` (keyed by full 64-bit MFT references) built in Pass A of `MftVolumeScanner` to resolve USN `parent_id` values with zero `OpenFileById` syscalls, and merges `max(UsnJournal, FsActivityReader)` so wrapped/recreated journals never lose source/git recency.

---

## 5. Pure Action Planning

`ActionPlanner::plan(&ScanSnapshot, &PlanPolicy) -> ActionPlan` lives in `siltmark-core` with zero I/O side effects:
- Excludes `self_excluded` artifacts from `compact`, `decompress`, and `purge`.
- Excludes `Unknown` dormancy artifacts whenever `min_age_days` is specified (unless explicitly opted in).
- Dry-run outputs are generated purely from `ActionPlan` without instantiating any mutating backend.

---

## 6. Roadmap
- **Phase 1 (`v0.1`):** Workspace scaffold, tightened Phase 0 docs, `siltmark-core`, `siltmark-ntfs` (`WalkDirScanner` + `FsActivityReader` + Ctrl-C), `siltmark-wof` stub, `siltmark-cli scan` (table + JSON v1).
- **Phase 2 (`v0.2`):** `MftVolumeScanner` (`ntfs-reader::MftScan` + 64-bit reference-keyed `DirNode` + `DirParentIndex`), `UsnActivityReader`, flat-NTFS image tests (L2), elevated parity tests (L4).
- **Phase 3 (`v0.3`, Implemented):** `siltmark-wof` handle-pinned `FSCTL_*_EXTERNAL_BACKING`, RAII read-only guard (`-1` timestamps), `IFileOperation` Recycle Bin (`>= MAX_PATH` refusal, no silent permanent fallback) + bottom-up handle-pinned permanent deleter, CLI `compact`, `decompress`, `purge`, `inspect`, and L3 WOF/purge/CLI tests.
- **Phase 4 (`v0.4`, Implemented):** `ratatui` + `crossterm` interactive TUI (`siltmark ui`), strict user config loader (`%APPDATA%\siltmark\config.toml` / `--config`, `INV-13`), and `docs/CLI_REFERENCE.md`.
- **Phase 5 (`v1.0`, Implemented):** L3 soak/chaos suites (`soak_chaos.rs`, `soak_scanner.rs`), reproducible benchmark example (`bench_siltmark.rs`) + `docs/BENCHMARKS.md`, tag-triggered release packaging (`.github/workflows/release.yml`), `CHANGELOG.md`, and `README.md` polish.
- **v1.1 (`v1.1.0`, Implemented):** Shell tab completions (`clap_complete` with `ValueEnum` `--algo` and path/scalar `ValueHint`s), Windows PE `VERSIONINFO` metadata (`crates/siltmark-cli/build.rs`), dual-arch `x64`/`arm64` release matrix with LF `SHA256SUMS.txt`, `[package.metadata.binstall]` and `[package.metadata.docs.rs]` metadata, Scoop/WinGet manifests + `WINGET_TOKEN`-gated `winget-releaser`, `SECURITY.md`, and `docs/assets/tui-preview.svg`.
