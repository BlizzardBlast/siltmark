# Siltmark

Windows-native Rust CLI & interactive TUI for discovering, scoring, transparently compacting (via Windows Overlay Filter `WOF`), and safely purging developer build artifacts on NTFS volumes.

> **Target Platform:** Windows 10/11 (`x86_64-pc-windows-msvc` and `aarch64-pc-windows-msvc`) only.

![Siltmark Interactive TUI](docs/assets/tui-preview.svg)

---

## Why Siltmark?

- **Dual-Tier Discovery:** Stream raw `$MFT` records (`--mft`, Administrator) for fast full-drive scans, or run unprivileged parallel Win32 traversal (`FindFirstFileExW` + `rayon::scope`) on scoped folders.
- **True Dormancy Scoring:** Uses NTFS USN Change Journal write/create/rename events (elevated, ignoring WOF/metadata churn) plus Git metadata and shallow source mtimes instead of unreliable `LastAccessTime`.
- **Non-Destructive WOF Compaction:** Compacts artifacts in-place with `FSCTL_SET_EXTERNAL_BACKING` (`lzx` default, or `xpress16k` / `xpress8k` / `xpress4k`) so projects stay runnable while reclaiming disk space.
- **Safety-First by Design:** Dry-run by default (`INV-01`), Recycle Bin by default for `purge`, strict handle pinning (`INV-06`), honest hardlink accounting (`INV-08`), and zero untrusted repo-local config auto-loading (`INV-13`).

---

## Supported Ecosystems (`INV-10`)

Every rule requires project-marker verification to avoid false positives on generic directories:

| Ecosystem | CLI Names | Artifact Directories | Marker Verification |
| :--- | :--- | :--- | :--- |
| Rust | `rust`, `cargo` | `target` | Sibling `Cargo.toml` |
| JS/TS | `node`, `js-ts`, `js`, `ts` | `node_modules`, `.next`, `.nuxt`, `.svelte-kit`, `.turbo`, `.parcel-cache` | Sibling `package.json` |
| Python | `python`, `py` | `.venv`, `venv`, `__pycache__`, `.pytest_cache`, `.mypy_cache`, `.ruff_cache`, `.tox`, `.nox` | Python manifest (plus internal `pyvenv.cfg` for venvs) |
| .NET | `dotnet`, `net`, `csharp`, `fsharp` | `bin`, `obj` | Sibling `*.csproj`, `*.fsproj`, or `*.vbproj` |
| Java | `java`, `maven`, `gradle` | `target`, `.gradle`, `build` | `pom.xml` / Gradle markers (plus Gradle sub-dirs for `build`) |
| C/C++ | `cpp`, `c`, `cmake` | `build`, `out`, `cmake-build-*` | Sibling `CMakeLists.txt` + internal `CMakeCache.txt` |
| Dart/Flutter | `flutter`, `dart`, `dart-flutter` | `.dart_tool`, `build` | Sibling `pubspec.yaml` (plus `.dart_tool` or Flutter sub-dirs for `build`) |
| Zig | `zig` | `.zig-cache`, `zig-out` | Sibling `build.zig` |

---

## Install & Build

### GitHub Releases (x64 & ARM64)
Download `siltmark-v*-x86_64-pc-windows-msvc.zip` (or `aarch64-pc-windows-msvc.zip` from `v1.1.0` onward) and `SHA256SUMS.txt` from [GitHub Releases](https://github.com/BlizzardBlast/siltmark/releases). Release binaries are currently unsigned open-source builds; verify `SHA256SUMS.txt` before running (see [SECURITY.md](SECURITY.md)).

### Scoop
```powershell
scoop bucket add blizzardblast https://github.com/BlizzardBlast/scoop-bucket
scoop install siltmark
```

### WinGet
Manifests for `BlizzardBlast.Siltmark` (`1.1.0`, `x64` and `arm64`) have been submitted to `microsoft/winget-pkgs` ([PR #520782](https://github.com/microsoft/winget-pkgs/pull/520782)). Once merged, install with:

```powershell
winget install BlizzardBlast.Siltmark
```

### Cargo / `cargo-binstall`
```powershell
cargo binstall siltmark-cli   # fast prebuilt binary from GitHub Releases
# or build from source:
cargo install siltmark-cli
```

Or build from a local checkout with Rust 1.88+:

```powershell
cargo build --release --locked -p siltmark-cli
# Binary: target\release\siltmark.exe
```

---

## Shell Completions

Generate tab-completion scripts for `powershell`, `bash`, `zsh`, `fish`, or `elvish`:

```powershell
# Add to your PowerShell $PROFILE:
siltmark completions powershell | Out-String | Invoke-Expression
```

---

## Quick Start (PowerShell)

```powershell
# 1. Read-only scan (human table or schema_version=1 JSON)
siltmark scan D:\dev --min-size 50MB
siltmark scan D:\dev --json

# 2. Fast full-drive scan via raw $MFT + USN journal (Administrator)
siltmark scan --mft --min-age 30d

# 3. Preview WOF LZX compaction (dry-run by default), then apply
siltmark compact D:\dev --min-age 30d
siltmark compact D:\dev --min-age 30d --algo lzx --threads 4 --apply

# 4. Inspect or decompress WOF-backed artifacts
siltmark inspect D:\dev\my-app\target
siltmark decompress D:\dev\my-app --apply

# 5. Purge stale artifacts (defaults to dry-run + Recycle Bin)
siltmark purge D:\dev --min-age 90d --trash
siltmark purge D:\dev --min-age 90d --trash --apply

# 6. Launch interactive TUI
siltmark ui D:\dev
```

---

## Safety Guarantees (`INV-01`–`INV-13`)

- **Dry-run default (`INV-01`)** & **explicit confirmation** in `siltmark ui` (permanent delete requires pressing `y`; `Enter` is rejected).
- **Hardcoded + dynamic OS deny list (`INV-02`)** plus strictly additive `safety.extra_deny_paths` (enforced across scanning, shallow source reads, WOF mutations, and both `--trash` and `--permanent` purge).
- **No reparse/cloud traversal (`INV-04`, `INV-05`)** — skips all reparse-point directories and cloud placeholders; allows `IO_REPARSE_TAG_WOF` on files only.
- **TOCTOU handle pinning (`INV-06`)** & **NTFS-only compaction (`INV-07`)** — validates attributes, final DOS path (defeating `subst`/8.3 aliases), and volume serial on pinned handles.
- **Honest hardlink accounting (`INV-08`)** — deduplicates bytes by `(volume_serial, file_id)` and skips hardlinked files during compaction unless `--include-hardlinks` is passed.
- **Safe long-path Recycle Bin (`INV-09`)** — refuses paths `>= MAX_PATH` with `SkipReason::TrashUnavailable` and never silently falls back to permanent deletion.
- **No untrusted repo config (`INV-13`)** — loads config only from `--config <PATH>` or `%APPDATA%\siltmark\config.toml`, with a `64 KiB` cap and `deny_unknown_fields`.
- **Pre-open UNC/device rejection** — blocks `\\`, `//`, `\/`, `/\`, `\\?\UNC\...`, and `\\.\...` before `CreateFileW`.

---

## Interactive TUI (`siltmark ui`)

Browse, sort (`s`), filter by ecosystem (`f`), cycle WOF algorithms (`c`), inspect (`i`), rescan (`r`), compact (`x`), decompress (`u`), trash (`d`), or permanently delete (`D`, requires explicit `y`) with live progress and cooperative `Esc` / `Ctrl+C` cancellation. See [docs/CLI_REFERENCE.md](docs/CLI_REFERENCE.md) for the full keybinding table.

---

## Documentation

- [CLI & Configuration Reference](docs/CLI_REFERENCE.md)
- [Safety Model (`INV-01`–`INV-13`)](docs/SAFETY_MODEL.md)
- [Architecture & Crate Boundaries](docs/ARCHITECTURE.md)
- [Detectors & Tie-Breakers](docs/DETECTORS.md)
- [Benchmarks](docs/BENCHMARKS.md)
- [Test Strategy](docs/TEST_STRATEGY.md)
- [Product Requirements](docs/PRD.md)
- [Packaging & Distribution](packaging/README.md)
- [Security Policy](SECURITY.md)
- [Changelog](CHANGELOG.md)

## Verification & License

```powershell
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --locked
```

Licensed under the [MIT License](LICENSE).
