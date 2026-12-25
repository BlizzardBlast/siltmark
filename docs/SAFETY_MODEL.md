# Siltmark — Safety Model & Non-Negotiable Invariants

Every invariant below is a hard requirement. Configuration, CLI convenience flags, and future features must **never** weaken `INV-01` through `INV-13`.

---

## Invariant Matrix

| ID | Name | Enforcement |
| :--- | :--- | :--- |
| `INV-01` | **Dry-Run by Default** | `compact`, `decompress`, and `purge` perform zero filesystem mutations without explicit `--apply`. `ActionPlanner::plan` is pure and read-only paths do not receive mutator traits. |
| `INV-02` | **Hardcoded System Deny List** | Never descend into or mutate OS/system trees. Matches exact paths **and** ancestors, case-insensitively, at component boundaries. Expanded dynamically from `%SystemRoot%`, `%ProgramFiles%`, `%ProgramFiles(x86)%`, and `%ProgramData%`. |
| `INV-03` | **Volume Boundary** | Never cross volume mount points. Verify 64-bit `VolumeSerialNumber` from `FileIdInfo` matches the canonical root's `VolumeIdentity`. |
| `INV-04` | **No Reparse-Point Traversal** | Never descend into **any** directory with `FILE_ATTRIBUTE_REPARSE_POINT` (symlinks, NTFS junctions, volume mount points, ProjFS, AppExecLink, and all `IO_REPARSE_TAG_CLOUD*` sync directories). Reject reparse-point CLI roots cleanly. |
| `INV-05` | **Cloud Placeholder Exclusion** | Skip all files with `FILE_ATTRIBUTE_OFFLINE`, `FILE_ATTRIBUTE_RECALL_ON_OPEN`, or `FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS`. Skip all `IO_REPARSE_TAG_CLOUD*` directories completely (strictest policy; see rationale below). |
| `INV-06` | **TOCTOU Handle Pinning** | Inspect and mutate files strictly via a pinned `HANDLE` opened with `FILE_FLAG_OPEN_REPARSE_POINT`. Reject non-WOF reparse points, verify `GetFinalPathNameByHandleW(..., VOLUME_NAME_DOS)` remains inside the approved artifact root at a component boundary, and issue `FileIdInfo`, `FileCompressionInfo`, and `FSCTL_*_EXTERNAL_BACKING` on that handle only. |
| `INV-07` | **NTFS-Only Compaction** | Verify filesystem name is `NTFS` via `GetVolumeInformationByHandleW`; reject ReFS, exFAT, FAT32, and UNC paths cleanly. |
| `INV-08` | **Hardlink Safety & Honest Accounting** | Deduplicate byte totals by `(VolumeIdentity, FileId)` (64-bit volume serial + 128-bit `FILE_ID_128`) both within each artifact **and** scan-wide across separate artifacts in `ScanSnapshot::total_sizes`. Track `unique_allocated_bytes` (`nNumberOfLinks == 1`, reclaimable) separately from `shared_hardlink_bytes` (`nNumberOfLinks > 1`, e.g., `pnpm` store links). Skip `nNumberOfLinks > 1` during compaction unless `--include-hardlinks` is explicitly passed. |
| `INV-09` | **Extended-Length Paths & Safe Recycle Bin** | Normalize all internal Win32 paths to `\\?\X:\...` (`VerbatimPath` newtype, uppercase drive letter, backslashes only, no `.`/`..`, rejects UNC/device namespaces). Never pass `\\?\` to Shell APIs: for `purge --trash`, strip `\\?\` only when length `< MAX_PATH` (`IFileOperation` with `FOFX_RECYCLEONDELETE \| FOFX_EARLYFAILURE \| FOF_NOERRORUI \| FOF_SILENT \| FOF_NOCONFIRMATION`). Never silently fall back from `--trash` to `--permanent`; report `SkipReason::TrashUnavailable` (Exit Code `3`). |
| `INV-10` | **Project-Marker Verification** | Only flag artifact directories when required sibling project markers (and internal verification markers where ambiguous) exist. See `DETECTORS.md`. |
| `INV-11` | **Active-Build & Lock Safety** | Open mutation handles with `FILE_SHARE_READ` (inspection handles with `FILE_SHARE_READ \| FILE_SHARE_WRITE \| FILE_SHARE_DELETE`). Map `ERROR_SHARING_VIOLATION` (`32`), `ERROR_LOCK_VIOLATION` (`33`), and `ERROR_USER_MAPPED_FILE` (`1224`) to `SkipReason::Locked` (Exit Code `3`) and continue. Never force-unlock. |
| `INV-12` | **No-Benefit, Special-Stream & Environment Guards** | Query actual cluster size via `GetDiskFreeSpaceW` / `FileFsSizeInfo` (never hardcode 4,096 B). Skip files `< cluster_size`, `FILE_ATTRIBUTE_ENCRYPTED`, `FILE_ATTRIBUTE_SPARSE_FILE`, `FILE_ATTRIBUTE_COMPRESSED` (legacy NTFS LZNT1), `FILE_ATTRIBUTE_SYSTEM`, and Alternate Data Streams. Map `ERROR_COMPRESSION_NOT_BENEFICIAL` (`344`) to `SkipReason::NotBeneficial` and `ERROR_OBJECT_NOT_EXTERNALLY_BACKED` (`342`) to uncompressed/no-op. Enforce ancestor self-exclusion (`current_exe()` canonical path), 512 MiB decompression headroom (`GetDiskFreeSpaceExW`), and RAII read-only restore guard (below). |
| `INV-13` | **Untrusted Repository Config Prohibition** | Never auto-load `.siltmark.toml` from scanned project subdirectories. Load configuration only from `%APPDATA%\siltmark\config.toml` or explicit `--config <PATH>`. Config may never enable `--apply` by default or weaken `SystemDenyList` / `INV-01`–`INV-12`. |

---

## Detailed Edge-Case Policies

### `INV-02`: System Deny List & Alias Bypass Defense
Hardcoded volume-relative deny prefixes (matched ASCII case-insensitively with strict path-component boundaries):
- `\Windows`
- `\Windows.old`
- `\Program Files`
- `\Program Files (x86)`
- `\ProgramData`
- `\$Recycle.Bin`
- `\System Volume Information`
- `\Recovery`
- `\PerfLogs`
- `\Boot`
- `\EFI`
- `\MSOCache`
- `\Users\*\AppData\Local\Microsoft`
- `\Users\*\AppData\Local\Packages`
- `\Users\*\AppData\Local\Programs` (protects user-scoped apps such as VS Code / Electron apps containing `node_modules`)
- `\Users\*\AppData\Roaming\Microsoft`

Additional hard blocks:
- Dynamic environment roots: `%SystemRoot%`, `%ProgramFiles%`, `%ProgramFiles(x86)%`, `%ProgramData%` (handles non-`C:` OS installations).
- Exact root guards: volume roots (`X:\`) and `%USERPROFILE%` itself are never matchable as artifacts.
- `.git` directories: any path containing a `.git` component is never matched or mutated as an artifact.
- **`subst` & 8.3 short-name bypass defense:** Deny-list and approved-root checks run against the resolved `GetFinalPathNameByHandleW(..., VOLUME_NAME_DOS)` path, which expands `subst` drives, junctions, and `PROGRA~1` 8.3 aliases.

### `INV-04` / `INV-05`: Cloud Directories & WOF Reparse Points
- **Cloud-Synced Directories (Strictest Policy):** Siltmark skips **all** directories carrying `FILE_ATTRIBUTE_REPARSE_POINT` — including all `IO_REPARSE_TAG_CLOUD*` tags (OneDrive, iCloud, Dropbox Smart Sync, etc.).
  - *Rationale:* Even "hydrated" cloud sync folders can trigger unintended cloud hydration, sync conflicts, or bandwidth spikes when recursively enumerated or mutated. Skipping them completely eliminates accidental cloud recalls and keeps scans deterministic and safe.
  - Cloud-placeholder files (`FILE_ATTRIBUTE_OFFLINE`, `FILE_ATTRIBUTE_RECALL_ON_OPEN`, `FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS`) are also unconditionally skipped even outside cloud-tagged directories.
- **WOF File Exception:** Windows Overlay Filter (WOF) compressed files carry `FILE_ATTRIBUTE_REPARSE_POINT` with tag **`IO_REPARSE_TAG_WOF` (`0x8000_0017`)**. Files with this exact reparse tag are **allowed** for `inspect`, `decompress`, and algorithm-check operations. All other file reparse tags are rejected.

### `INV-06`: Pinned-Handle Operation Sequence
1. Open target with `CreateFileW` passing `FILE_FLAG_OPEN_REPARSE_POINT` (and `FILE_FLAG_BACKUP_SEMANTICS` for directories).
2. Query `GetFileInformationByHandleEx(FileAttributeTagInfo)`: reject disallowed reparse tags and cloud placeholders.
3. Query `GetFinalPathNameByHandleW(..., VOLUME_NAME_DOS)`: verify normalized `VerbatimPath` passes `SystemDenyList` and starts with the approved artifact root at a component boundary (e.g., `C:\foo\target2` does **not** match `C:\foo\target`).
4. Query `GetFileInformationByHandleEx(FileIdInfo)`: verify `VolumeSerialNumber` matches `expected_volume`, record 128-bit `FileId`.
5. Query `GetFileInformationByHandleEx(FileStandardInfo)`: use `AllocationSize` for true cluster-aligned disk allocation on uncompressed, non-sparse files; query `FileCompressionInfo::CompressedFileSize` specifically for WOF-backed, NTFS-compressed, or sparse files (falling back to `AllocationSize` only on `ERROR_INVALID_FUNCTION`/`ERROR_NOT_SUPPORTED`). Never use path-based `GetCompressedFileSizeW` or `WofIsExternalFile` in the handle-pinned path.
6. Verify `!deny_list.is_denied(&final_path)` on every inspected file handle, and classify `NotFound` races as benign rather than partial failures.
7. In Phase 3, execute `FSCTL_GET_EXTERNAL_BACKING`, `FSCTL_SET_EXTERNAL_BACKING`, or `FSCTL_DELETE_EXTERNAL_BACKING` directly via `DeviceIoControl` on the pinned handle.

### Untrusted Repository `.git` Worktree Hardening
- Verify Win32 attributes (`!FILE_ATTRIBUTE_REPARSE_POINT`, no cloud placeholders) on `.git` and all `.git/*` files before reading.
- Cap `.git` worktree file reads at `4 KiB`.
- Reject `gitdir:` targets with any two-separator prefix (`\\`, `//`, `\/`, `/\`) or `\??\` (prevents SMB/UNC NTLM credential leaks and hangs), and validate resolved paths refer to local drives (`X:\...` or `\\?\X:\...`) *before* calling `CreateFileW` in `canonicalize_dir_root` / `canonicalize_file_path`.
- Canonicalize resolved `gitdir:` targets via `canonicalize_dir_root` (rejecting junctions/symlinks/UNC) and verify `!deny_list.is_system_denied(&info.path)`.

### `INV-12`: Read-Only Files, Self-Exclusion & Recompression
- **Read-Only Attributes (Phase 3):** Build caches (Cargo, npm, NuGet) frequently contain `FILE_ATTRIBUTE_READONLY` files. During `compact --apply` / `decompress --apply`, Siltmark clears `FILE_ATTRIBUTE_READONLY` on the pinned handle via `SetFileInformationByHandle(FileBasicInfo)` passing `-1` for all timestamp fields (preserving original mtime/ctime/atime), and restores `FILE_ATTRIBUTE_READONLY` unconditionally inside a RAII `Drop` guard.
- **Already-WOF-Compressed Files (Phase 3):** Files already compacted with the requested algorithm are skipped (`SkipReason::AlreadyCompacted`, Exit Code `0`). Files compacted with a different algorithm are skipped unless `--recompress` is set, which runs `FSCTL_DELETE_EXTERNAL_BACKING` before re-applying.
- **Self-Exclusion (Ancestor Check):** `std::env::current_exe()` is canonicalized at startup. Any artifact path equal to or a **strict ancestor** of the running binary is marked `self_excluded = true` and excluded from `compact` / `decompress` / `purge` (covering `target/debug/siltmark.exe` excluding `target/`, not just `target/debug/`).
- **Decompression Disk Headroom:** Before `decompress --apply`, verify `GetDiskFreeSpaceExW` reports `free_bytes > estimated_expansion + 512 MiB`.
- **Permanent Purge (`purge --permanent`, Phase 3):** Bottom-up Win32 deletion using `FILE_FLAG_OPEN_REPARSE_POINT`, removing junctions without descending, re-verifying `INV-06` per entry, clearing `READONLY`, and recording `SkipReason::Locked` on failures rather than aborting the entire run.
