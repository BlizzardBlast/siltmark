# ADR 0002: Handle-Pinned WOF FSCTL Compaction & Inspection

- **Status:** Accepted
- **Date:** 2026-12-24

## Context
Path-based Win32 APIs (`GetCompressedFileSizeW`, `WofIsExternalFile`, `WofSetFileDataLocation`) suffer from TOCTOU races between checking a file's attributes/reparse state and acting on it, and `Wof*` wrappers require linking `Wofutil.lib`. Additionally, WOF-compressed files carry `FILE_ATTRIBUTE_REPARSE_POINT` (`IO_REPARSE_TAG_WOF = 0x8000_0017`), which collides with naive reparse-point rejection.

## Decision
Perform all metadata inspection, physical-size accounting, and WOF compaction/decompression strictly on a pinned `std::os::windows::io::OwnedHandle` opened with `FILE_FLAG_OPEN_REPARSE_POINT`:
- Validate `FileAttributeTagInfo` (allow `IO_REPARSE_TAG_WOF` on files; reject all other reparse tags).
- Validate `GetFinalPathNameByHandleW(..., VOLUME_NAME_DOS)` against `SystemDenyList` and the approved artifact root at a component boundary.
- Read physical on-disk size via `GetFileInformationByHandleEx(FileStandardInfo)` (`AllocationSize` for true cluster-aligned allocation on uncompressed, non-sparse files) and query `GetFileInformationByHandleEx(FileCompressionInfo)` (native 64-bit `CompressedFileSize`) specifically for WOF-backed, NTFS-compressed, or sparse files, falling back to `FileStandardInfo::AllocationSize` on `ERROR_INVALID_FUNCTION` / `ERROR_NOT_SUPPORTED`.
- In Phase 3, execute `FSCTL_GET_EXTERNAL_BACKING`, `FSCTL_SET_EXTERNAL_BACKING`, and `FSCTL_DELETE_EXTERNAL_BACKING` directly via `DeviceIoControl` on the pinned handle.
- Treat `ERROR_OBJECT_NOT_EXTERNALLY_BACKED` (`342`) as uncompressed/no-op and `ERROR_COMPRESSION_NOT_BENEFICIAL` (`344`) as `SkipReason::NotBeneficial` (Exit Code `0`).
- Temporarily clear `FILE_ATTRIBUTE_READONLY` via `SetFileInformationByHandle(FileBasicInfo)` (passing `-1` for timestamps) and restore it unconditionally in a RAII drop guard.

## Consequences
- Eliminates path-re-resolution TOCTOU bugs (`INV-06`) and 32-bit size splitting bugs (>4 GiB files).
- Avoids linking `Wofutil.lib`.
- Allows inspecting and decompressing already-WOF-compacted files safely without weakening symlink/junction protection.
