use std::borrow::Cow;
use std::ffi::{OsStr, OsString};
use std::mem::size_of;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};

use siltmark_core::{
    CompressionAlgorithm, FileId, FileIdentity, SkipReason, SystemDenyList, VerbatimPath,
    VolumeIdentity,
};
use windows::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND, ERROR_HANDLE_EOF, ERROR_INVALID_FUNCTION,
    ERROR_LOCK_VIOLATION, ERROR_MORE_DATA, ERROR_NO_MORE_FILES, ERROR_NOT_SUPPORTED,
    ERROR_PATH_NOT_FOUND, ERROR_SHARING_VIOLATION, ERROR_USER_MAPPED_FILE, GetLastError, HANDLE,
    INVALID_HANDLE_VALUE,
};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, FILE_ACCESS_RIGHTS, FILE_ATTRIBUTE_COMPRESSED, FILE_ATTRIBUTE_DIRECTORY,
    FILE_ATTRIBUTE_ENCRYPTED, FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_OFFLINE,
    FILE_ATTRIBUTE_READONLY, FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS, FILE_ATTRIBUTE_RECALL_ON_OPEN,
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_ATTRIBUTE_SPARSE_FILE, FILE_ATTRIBUTE_SYSTEM,
    FILE_ATTRIBUTE_TAG_INFO, FILE_BASIC_INFO, FILE_COMPRESSION_INFO, FILE_DISPOSITION_INFO,
    FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_ID_INFO, FILE_READ_ATTRIBUTES,
    FILE_SHARE_DELETE, FILE_SHARE_MODE, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_STANDARD_INFO,
    FILE_STREAM_INFO, FIND_FIRST_EX_LARGE_FETCH, FileAttributeTagInfo, FileBasicInfo,
    FileCompressionInfo, FileDispositionInfo, FileIdInfo, FileStandardInfo, FileStreamInfo,
    FindClose, FindExInfoBasic, FindExSearchNameMatch, FindFirstFileExW, FindNextFileW,
    GetDiskFreeSpaceExW, GetDiskFreeSpaceW, GetFileInformationByHandleEx,
    GetFinalPathNameByHandleW, GetLongPathNameW, GetVolumeInformationByHandleW, GetVolumePathNameW,
    OPEN_EXISTING, SetFileInformationByHandle, VOLUME_NAME_DOS, WIN32_FIND_DATAW,
};
use windows::core::PCWSTR;

/// Windows Overlay Filter (`WOF`) reparse point tag (`winnt.h`).
pub const IO_REPARSE_TAG_WOF: u32 = 0x8000_0017;

/// Windows cloud-files reparse tags (`IO_REPARSE_TAG_CLOUD`..=`IO_REPARSE_TAG_CLOUD_F`).
const IO_REPARSE_TAG_CLOUD_BASE: u32 = 0x9000_001A;
const IO_REPARSE_TAG_CLOUD_MASK: u32 = 0xFFFF_0FFF;

/// `WOF_PROVIDER_FILE` (`wofapi.h` — single-file overlay backing provider).
pub const WOF_PROVIDER_FILE: u32 = 2;

/// `FILE_PROVIDER_COMPRESSION_*` constants (`wofapi.h`).
pub const FILE_PROVIDER_COMPRESSION_XPRESS4K: u32 = 0;
pub const FILE_PROVIDER_COMPRESSION_LZX: u32 = 1;
pub const FILE_PROVIDER_COMPRESSION_XPRESS8K: u32 = 2;
pub const FILE_PROVIDER_COMPRESSION_XPRESS16K: u32 = 3;

/// Win32 `ERROR_OBJECT_NOT_EXTERNALLY_BACKED` (`342`).
pub const ERROR_OBJECT_NOT_EXTERNALLY_BACKED: u32 = 342;
/// Win32 `ERROR_COMPRESSION_NOT_BENEFICIAL` (`344`).
pub const ERROR_COMPRESSION_NOT_BENEFICIAL: u32 = 344;

/// Mandatory decompression free-space headroom (`INV-12`: 512 MiB).
pub const DECOMPRESS_HEADROOM_BYTES: u64 = 512 * 1024 * 1024;

/// Max `FILE_STREAM_INFO` buffer size (1 MiB defensive cap).
const MAX_STREAM_INFO_BYTES: usize = 1024 * 1024;

/// RAII wrapper around a Win32 `FindFirstFileExW` search handle.
struct FindHandle(HANDLE);

impl FindHandle {
    fn new(raw: HANDLE) -> Option<Self> {
        if raw.is_invalid() || raw.0.is_null() {
            None
        } else {
            Some(Self(raw))
        }
    }

    fn raw(&self) -> HANDLE {
        self.0
    }
}

impl Drop for FindHandle {
    fn drop(&mut self) {
        #[allow(unsafe_code)]
        // SAFETY: `self.0` was validated non-null and non-invalid in `FindHandle::new`.
        unsafe {
            let _ = FindClose(self.0);
        }
    }
}

/// RAII guard that temporarily clears `FILE_ATTRIBUTE_READONLY` on a pinned handle using `-1`
/// timestamps (preserving original creation/access/write/change times) and restores the original
/// attributes on drop unless explicitly disarmed (e.g., after a successful delete).
pub struct ReadOnlyGuard<'a> {
    handle: &'a OwnedHandle,
    original_attrs: u32,
    active: bool,
}

impl<'a> ReadOnlyGuard<'a> {
    pub fn clear_if_readonly(handle: &'a OwnedHandle, original_attrs: u32) -> Result<Self, u32> {
        if original_attrs & FILE_ATTRIBUTE_READONLY.0 == 0 {
            return Ok(Self {
                handle,
                original_attrs,
                active: false,
            });
        }
        let cleared = original_attrs & !FILE_ATTRIBUTE_READONLY.0;
        // Passing `-1` instructs NTFS to preserve all four timestamps (`INV-12`).
        let info = FILE_BASIC_INFO {
            CreationTime: -1,
            LastAccessTime: -1,
            LastWriteTime: -1,
            ChangeTime: -1,
            FileAttributes: if cleared == 0 {
                FILE_ATTRIBUTE_NORMAL.0
            } else {
                cleared
            },
        };
        set_basic_info(handle, &info)?;
        Ok(Self {
            handle,
            original_attrs,
            active: true,
        })
    }

    pub fn disarm(&mut self) {
        self.active = false;
    }
}

impl Drop for ReadOnlyGuard<'_> {
    fn drop(&mut self) {
        if !self.active {
            return;
        }
        // Re-query current attributes so post-op WOF flags (e.g., sparse/reparse) are preserved.
        let attrs = (query_attr_tag(self.handle).map_or(self.original_attrs, |t| t.FileAttributes)
            & !FILE_ATTRIBUTE_NORMAL.0)
            | FILE_ATTRIBUTE_READONLY.0;
        let info = FILE_BASIC_INFO {
            CreationTime: -1,
            LastAccessTime: -1,
            LastWriteTime: -1,
            ChangeTime: -1,
            FileAttributes: attrs,
        };
        let _ = set_basic_info(self.handle, &info);
    }
}

#[derive(Debug, Clone)]
pub struct Win32DirEntry {
    pub name: OsString,
    pub attributes: u32,
    pub reparse_tag: u32,
}

pub fn to_wide_null(os: &OsStr) -> Vec<u16> {
    let mut wide: Vec<u16> = os.encode_wide().collect();
    wide.push(0);
    wide
}

fn owned_from_raw(raw: HANDLE) -> Option<OwnedHandle> {
    if raw == INVALID_HANDLE_VALUE || raw.0.is_null() {
        return None;
    }
    #[allow(unsafe_code)]
    // SAFETY: `raw` is a newly acquired, non-null, valid Win32 handle transferred exclusively here.
    Some(unsafe { OwnedHandle::from_raw_handle(raw.0) })
}

pub fn win32_code_from_err(err: &windows::core::Error) -> u32 {
    let raw = err.code().0.cast_unsigned();
    if raw & 0xFFFF_0000 == 0x8007_0000 {
        raw & 0xFFFF
    } else {
        raw
    }
}

/// Map a Win32 error code to an actionable/benign `SkipReason` (`None` = benign race `NotFound`).
pub fn map_win32_code_to_skip(code: u32) -> Option<SkipReason> {
    match code {
        c if c == ERROR_FILE_NOT_FOUND.0 || c == ERROR_PATH_NOT_FOUND.0 => None,
        c if c == ERROR_SHARING_VIOLATION.0
            || c == ERROR_LOCK_VIOLATION.0
            || c == ERROR_USER_MAPPED_FILE.0 =>
        {
            Some(SkipReason::Locked)
        }
        c if c == ERROR_ACCESS_DENIED.0 => Some(SkipReason::AccessDenied),
        _ => Some(SkipReason::IoError),
    }
}

pub const fn is_dir(attrs: u32) -> bool {
    attrs & FILE_ATTRIBUTE_DIRECTORY.0 != 0
}

pub const fn is_reparse_point(attrs: u32) -> bool {
    attrs & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0
}

pub const fn is_wof_tag(tag: u32) -> bool {
    tag == IO_REPARSE_TAG_WOF
}

pub const fn is_cloud_tag(tag: u32) -> bool {
    (tag & IO_REPARSE_TAG_CLOUD_MASK) == IO_REPARSE_TAG_CLOUD_BASE
}

pub const fn is_cloud_placeholder(attrs: u32) -> bool {
    let mask = FILE_ATTRIBUTE_OFFLINE.0
        | FILE_ATTRIBUTE_RECALL_ON_OPEN.0
        | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS.0;
    attrs & mask != 0
}

pub const fn is_encrypted(attrs: u32) -> bool {
    attrs & FILE_ATTRIBUTE_ENCRYPTED.0 != 0
}

pub const fn is_sparse(attrs: u32) -> bool {
    attrs & FILE_ATTRIBUTE_SPARSE_FILE.0 != 0
}

pub const fn is_ntfs_compressed(attrs: u32) -> bool {
    attrs & FILE_ATTRIBUTE_COMPRESSED.0 != 0
}

pub const fn is_system_attr(attrs: u32) -> bool {
    attrs & FILE_ATTRIBUTE_SYSTEM.0 != 0
}

pub const fn algo_to_wof_code(algo: CompressionAlgorithm) -> u32 {
    match algo {
        CompressionAlgorithm::Xpress4k => FILE_PROVIDER_COMPRESSION_XPRESS4K,
        CompressionAlgorithm::Lzx => FILE_PROVIDER_COMPRESSION_LZX,
        CompressionAlgorithm::Xpress8k => FILE_PROVIDER_COMPRESSION_XPRESS8K,
        CompressionAlgorithm::Xpress16k => FILE_PROVIDER_COMPRESSION_XPRESS16K,
    }
}

pub const fn wof_code_to_algo(code: u32) -> Option<CompressionAlgorithm> {
    match code {
        FILE_PROVIDER_COMPRESSION_XPRESS4K => Some(CompressionAlgorithm::Xpress4k),
        FILE_PROVIDER_COMPRESSION_LZX => Some(CompressionAlgorithm::Lzx),
        FILE_PROVIDER_COMPRESSION_XPRESS8K => Some(CompressionAlgorithm::Xpress8k),
        FILE_PROVIDER_COMPRESSION_XPRESS16K => Some(CompressionAlgorithm::Xpress16k),
        _ => None,
    }
}

pub fn open_pinned(
    path: &VerbatimPath,
    desired_access: FILE_ACCESS_RIGHTS,
    share_mode: FILE_SHARE_MODE,
    is_directory: bool,
) -> Result<OwnedHandle, u32> {
    let wide = to_wide_null(path.as_os_str());
    let mut flags = FILE_FLAG_OPEN_REPARSE_POINT;
    if is_directory {
        flags |= FILE_FLAG_BACKUP_SEMANTICS;
    }
    #[allow(unsafe_code)]
    // SAFETY: `wide` is null-terminated; `FILE_FLAG_OPEN_REPARSE_POINT` prevents following links.
    let raw = unsafe {
        CreateFileW(
            PCWSTR(wide.as_ptr()),
            desired_access.0,
            share_mode,
            None,
            OPEN_EXISTING,
            flags,
            None,
        )
    }
    .map_err(|e| win32_code_from_err(&e))?;
    owned_from_raw(raw).ok_or(ERROR_INVALID_FUNCTION.0)
}

pub fn query_attr_tag(handle: &OwnedHandle) -> Result<FILE_ATTRIBUTE_TAG_INFO, u32> {
    let mut info = FILE_ATTRIBUTE_TAG_INFO::default();
    let size = u32::try_from(size_of::<FILE_ATTRIBUTE_TAG_INFO>()).unwrap_or(0);
    #[allow(unsafe_code)]
    // SAFETY: `handle` is live and `info` has exact byte size `size`.
    unsafe {
        GetFileInformationByHandleEx(
            HANDLE(handle.as_raw_handle()),
            FileAttributeTagInfo,
            std::ptr::from_mut(&mut info).cast(),
            size,
        )
    }
    .map_err(|e| win32_code_from_err(&e))?;
    Ok(info)
}

pub fn final_path_by_handle(handle: &OwnedHandle) -> Result<VerbatimPath, u32> {
    let mut buf = vec![0u16; 512];
    loop {
        #[allow(unsafe_code)]
        // SAFETY: `handle` is live and `buf` is writable UTF-16 storage.
        let len = unsafe {
            GetFinalPathNameByHandleW(HANDLE(handle.as_raw_handle()), &mut buf, VOLUME_NAME_DOS)
        };
        if len == 0 {
            #[allow(unsafe_code)]
            // SAFETY: `GetLastError` reads thread-local Win32 error state.
            let code = unsafe { GetLastError() }.0;
            return Err(if code == 0 {
                ERROR_INVALID_FUNCTION.0
            } else {
                code
            });
        }
        let len_usize = len as usize;
        if len_usize < buf.len() {
            let os = OsString::from_wide(buf.get(..len_usize).unwrap_or(&[]));
            return VerbatimPath::from_verbatim_os(&os).map_err(|_| ERROR_INVALID_FUNCTION.0);
        }
        buf.resize(len_usize + 1, 0);
    }
}

pub fn query_file_id(handle: &OwnedHandle) -> Result<FileIdentity, u32> {
    let mut info = FILE_ID_INFO::default();
    let size = u32::try_from(size_of::<FILE_ID_INFO>()).unwrap_or(0);
    #[allow(unsafe_code)]
    // SAFETY: `handle` is live and `info` has exact byte size `size`.
    unsafe {
        GetFileInformationByHandleEx(
            HANDLE(handle.as_raw_handle()),
            FileIdInfo,
            std::ptr::from_mut(&mut info).cast(),
            size,
        )
    }
    .map_err(|e| win32_code_from_err(&e))?;
    Ok(FileIdentity {
        volume: VolumeIdentity(info.VolumeSerialNumber),
        file_id: FileId(u128::from_le_bytes(info.FileId.Identifier)),
    })
}

pub fn query_standard_info(handle: &OwnedHandle) -> Result<FILE_STANDARD_INFO, u32> {
    let mut info = FILE_STANDARD_INFO::default();
    let size = u32::try_from(size_of::<FILE_STANDARD_INFO>()).unwrap_or(0);
    #[allow(unsafe_code)]
    // SAFETY: `handle` is live and `info` has exact byte size `size`.
    unsafe {
        GetFileInformationByHandleEx(
            HANDLE(handle.as_raw_handle()),
            FileStandardInfo,
            std::ptr::from_mut(&mut info).cast(),
            size,
        )
    }
    .map_err(|e| win32_code_from_err(&e))?;
    Ok(info)
}

pub fn query_compression_info(handle: &OwnedHandle) -> Result<Option<u64>, u32> {
    let mut info = FILE_COMPRESSION_INFO::default();
    let size = u32::try_from(size_of::<FILE_COMPRESSION_INFO>()).unwrap_or(0);
    #[allow(unsafe_code)]
    // SAFETY: `handle` is live and `info` has exact byte size `size`.
    let res = unsafe {
        GetFileInformationByHandleEx(
            HANDLE(handle.as_raw_handle()),
            FileCompressionInfo,
            std::ptr::from_mut(&mut info).cast(),
            size,
        )
    };
    match res {
        Ok(()) => Ok(u64::try_from(info.CompressedFileSize).ok()),
        Err(err) => {
            let code = win32_code_from_err(&err);
            if code == ERROR_INVALID_FUNCTION.0 || code == ERROR_NOT_SUPPORTED.0 {
                Ok(None)
            } else {
                Err(code)
            }
        }
    }
}

pub fn query_volume_fs_name(handle: &OwnedHandle) -> Result<String, u32> {
    let mut fs_name = [0u16; 64];
    #[allow(unsafe_code)]
    // SAFETY: `handle` is live and `fs_name` is writable UTF-16 storage.
    unsafe {
        GetVolumeInformationByHandleW(
            HANDLE(handle.as_raw_handle()),
            None,
            None,
            None,
            None,
            Some(&mut fs_name),
        )
    }
    .map_err(|e| win32_code_from_err(&e))?;
    let end = fs_name
        .iter()
        .position(|c| *c == 0)
        .unwrap_or(fs_name.len());
    Ok(OsString::from_wide(fs_name.get(..end).unwrap_or(&[]))
        .to_string_lossy()
        .into_owned())
}

/// Verify that opening `requested` did not traverse an intermediate ancestor reparse point.
///
/// `FILE_FLAG_OPEN_REPARSE_POINT` suppresses reparse traversal only on the leaf component;
/// expanding 8.3 short segments on `requested` via `GetLongPathNameW` (which does not
/// dereference junctions/symlinks) and comparing against `final_path` detects ancestor
/// redirection while preserving compatibility with 8.3 caller paths (`INV-04`, `INV-06`).
pub(crate) fn verify_no_ancestor_reparse(
    requested: &VerbatimPath,
    final_path: &VerbatimPath,
) -> Result<bool, u32> {
    let wide = to_wide_null(requested.as_os_str());
    let mut buf = vec![0u16; wide.len().max(260).saturating_add(16)];
    for _ in 0..8 {
        #[allow(unsafe_code)]
        // SAFETY: `wide` is null-terminated; `buf` is writable UTF-16 storage of length `buf.len()`.
        let len = unsafe { GetLongPathNameW(PCWSTR(wide.as_ptr()), Some(&mut buf)) };
        if len == 0 {
            #[allow(unsafe_code)]
            // SAFETY: Reads the calling thread's last-error code after `GetLongPathNameW` failed.
            let code = unsafe { GetLastError().0 };
            return Err(if code == 0 {
                ERROR_INVALID_FUNCTION.0
            } else {
                code
            });
        }
        let needed = len as usize;
        if needed < buf.len() {
            let expanded = OsString::from_wide(buf.get(..needed).unwrap_or(&[]));
            let expected_long =
                VerbatimPath::from_verbatim_os(&expanded).map_err(|_| ERROR_INVALID_FUNCTION.0)?;
            return Ok(final_path.eq_ci(&expected_long));
        }
        buf.resize(needed.saturating_add(1), 0);
    }
    Err(ERROR_INVALID_FUNCTION.0)
}

fn query_volume_mount_root(path: &VerbatimPath) -> Option<Vec<u16>> {
    let dos_wide = to_wide_null(path.as_os_str());
    let mut mount_buf = vec![0u16; dos_wide.len().max(260).saturating_add(4)];
    #[allow(unsafe_code)]
    // SAFETY: `dos_wide` is null-terminated; `mount_buf` is valid writable UTF-16 storage.
    let ok = unsafe { GetVolumePathNameW(PCWSTR(dos_wide.as_ptr()), &mut mount_buf) };
    if ok.is_err() {
        return None;
    }
    let end = mount_buf.iter().position(|&c| c == 0)?;
    if end == 0 {
        return None;
    }
    mount_buf.truncate(end + 1);
    Some(mount_buf)
}

/// Resolve the canonical volume mount root (`\\?\C:\` or `\\?\C:\mnt\volB`) for `path`.
pub fn resolve_volume_mount_root(path: &VerbatimPath) -> Option<VerbatimPath> {
    let wide = query_volume_mount_root(path)?;
    let body = wide.strip_suffix(&[0]).unwrap_or(&wide);
    let os = OsString::from_wide(body);
    VerbatimPath::from_verbatim_os(&os).ok()
}

/// Augment `base` with any non-drive-root volume mount points resolved from `paths` so
/// volume-relative `INV-02` deny rules apply on folder-mounted NTFS volumes.
pub fn effective_deny_list<'a>(
    base: &'a SystemDenyList,
    paths: &[&VerbatimPath],
) -> Cow<'a, SystemDenyList> {
    let mounts: Vec<VerbatimPath> = paths
        .iter()
        .filter_map(|p| resolve_volume_mount_root(p))
        .filter(|m| !m.is_volume_root())
        .collect();
    if mounts.is_empty() {
        Cow::Borrowed(base)
    } else {
        Cow::Owned(base.clone().with_volume_mount_roots(mounts))
    }
}

pub fn query_cluster_size(path: &VerbatimPath) -> u64 {
    let wide = query_volume_mount_root(path).unwrap_or_else(|| {
        let root = format!(r"\\?\{}:\", path.drive_letter());
        to_wide_null(OsStr::new(&root))
    });
    let mut sectors_per_cluster = 0u32;
    let mut bytes_per_sector = 0u32;
    let mut free_clusters = 0u32;
    let mut total_clusters = 0u32;
    #[allow(unsafe_code)]
    // SAFETY: `wide` is null-terminated; all out pointers are writable stack locals.
    let ok = unsafe {
        GetDiskFreeSpaceW(
            PCWSTR(wide.as_ptr()),
            Some(&raw mut sectors_per_cluster),
            Some(&raw mut bytes_per_sector),
            Some(&raw mut free_clusters),
            Some(&raw mut total_clusters),
        )
    };
    if ok.is_ok() {
        let size = u64::from(sectors_per_cluster).saturating_mul(u64::from(bytes_per_sector));
        if size > 0 { size } else { 4_096 }
    } else {
        4_096
    }
}

pub fn query_free_disk_bytes(path: &VerbatimPath) -> Result<u64, u32> {
    // Pass the directory path directly so Win32 resolves NTFS folder mount points (`INV-12`).
    let wide = to_wide_null(path.as_os_str());
    let mut free_available = 0u64;
    #[allow(unsafe_code)]
    // SAFETY: `wide` is null-terminated; `free_available` is a writable stack local.
    unsafe {
        GetDiskFreeSpaceExW(
            PCWSTR(wide.as_ptr()),
            Some(&raw mut free_available),
            None,
            None,
        )
    }
    .map_err(|e| win32_code_from_err(&e))?;
    Ok(free_available)
}

/// Returns `true` if the file has any Alternate Data Stream other than the default `::$DATA`
/// or WOF's `:WofCompressedData:$DATA`.
pub fn has_non_wof_ads(handle: &OwnedHandle) -> Result<bool, u32> {
    let mut buf_size = 4_096usize;
    loop {
        let word_count = buf_size.div_ceil(size_of::<u64>());
        let mut words = vec![0u64; word_count];
        let byte_len = u32::try_from(word_count * size_of::<u64>()).unwrap_or(u32::MAX);
        #[allow(unsafe_code)]
        // SAFETY: `words` is 8-byte aligned and writable for `byte_len` bytes.
        let res = unsafe {
            GetFileInformationByHandleEx(
                HANDLE(handle.as_raw_handle()),
                FileStreamInfo,
                words.as_mut_ptr().cast(),
                byte_len,
            )
        };
        match res {
            Ok(()) => {
                // SAFETY: reinterpreting our initialized `Vec<u64>` buffer as a byte slice.
                #[allow(unsafe_code)]
                let bytes = unsafe {
                    std::slice::from_raw_parts(words.as_ptr().cast::<u8>(), byte_len as usize)
                };
                return Ok(parse_has_non_wof_ads(bytes));
            }
            Err(err) => {
                let code = win32_code_from_err(&err);
                if code == ERROR_HANDLE_EOF.0 {
                    return Ok(false);
                }
                if code == ERROR_MORE_DATA.0 && buf_size < MAX_STREAM_INFO_BYTES {
                    buf_size = (buf_size * 2).min(MAX_STREAM_INFO_BYTES);
                    continue;
                }
                if code == ERROR_INVALID_FUNCTION.0 || code == ERROR_NOT_SUPPORTED.0 {
                    return Ok(false);
                }
                return Err(code);
            }
        }
    }
}

fn parse_has_non_wof_ads(bytes: &[u8]) -> bool {
    let mut offset = 0usize;
    let name_field_offset = std::mem::offset_of!(FILE_STREAM_INFO, StreamName);
    while let Some(slice) = bytes.get(offset..) {
        if slice.len() < name_field_offset {
            break;
        }
        let next_off = slice
            .first_chunk::<4>()
            .map_or(0, |c| u32::from_le_bytes(*c));
        let name_len = slice
            .get(4..8)
            .and_then(|s| s.first_chunk::<4>())
            .map_or(0, |c| u32::from_le_bytes(*c) as usize);
        if let Some(name_bytes) = name_field_offset
            .checked_add(name_len)
            .and_then(|end| slice.get(name_field_offset..end))
        {
            let units: Vec<u16> = name_bytes
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| u16::from_le_bytes(*c))
                .collect();
            let stream_name = OsString::from_wide(&units).to_string_lossy().into_owned();
            if !stream_name.is_empty()
                && !stream_name.eq_ignore_ascii_case("::$DATA")
                && !stream_name.eq_ignore_ascii_case(":WofCompressedData:$DATA")
            {
                return true;
            }
        }
        if next_off == 0 {
            break;
        }
        let Some(next) = offset.checked_add(next_off as usize) else {
            break;
        };
        offset = next;
    }
    false
}

pub fn set_basic_info(handle: &OwnedHandle, info: &FILE_BASIC_INFO) -> Result<(), u32> {
    let size = u32::try_from(size_of::<FILE_BASIC_INFO>()).unwrap_or(0);
    #[allow(unsafe_code)]
    // SAFETY: `handle` is live and `info` has exact byte size `size`.
    unsafe {
        SetFileInformationByHandle(
            HANDLE(handle.as_raw_handle()),
            FileBasicInfo,
            std::ptr::from_ref(info).cast(),
            size,
        )
    }
    .map_err(|e| win32_code_from_err(&e))
}

pub fn delete_pinned_handle(handle: &OwnedHandle) -> Result<(), u32> {
    let info = FILE_DISPOSITION_INFO { DeleteFile: true };
    let size = u32::try_from(size_of::<FILE_DISPOSITION_INFO>()).unwrap_or(0);
    #[allow(unsafe_code)]
    // SAFETY: `handle` is live and opened with `DELETE`; `info` is exact size.
    unsafe {
        SetFileInformationByHandle(
            HANDLE(handle.as_raw_handle()),
            FileDispositionInfo,
            std::ptr::from_ref(&info).cast(),
            size,
        )
    }
    .map_err(|e| win32_code_from_err(&e))
}

pub fn read_dir_entries(dir: &VerbatimPath) -> Result<Vec<Win32DirEntry>, u32> {
    let pattern = if dir.is_volume_root() {
        let mut p = dir.as_wide().to_vec();
        p.push(u16::from(b'*'));
        p.push(0);
        p
    } else {
        let mut p = dir.as_wide().to_vec();
        p.push(u16::from(b'\\'));
        p.push(u16::from(b'*'));
        p.push(0);
        p
    };

    let mut data = WIN32_FIND_DATAW::default();
    #[allow(unsafe_code)]
    // SAFETY: `pattern` is null-terminated; `data` is writable stack storage.
    let raw = unsafe {
        FindFirstFileExW(
            PCWSTR(pattern.as_ptr()),
            FindExInfoBasic,
            std::ptr::from_mut(&mut data).cast(),
            FindExSearchNameMatch,
            None,
            FIND_FIRST_EX_LARGE_FETCH,
        )
    }
    .map_err(|e| win32_code_from_err(&e))?;

    let Some(find) = FindHandle::new(raw) else {
        return Ok(Vec::new());
    };

    let mut entries = Vec::new();
    loop {
        let end = data
            .cFileName
            .iter()
            .position(|c| *c == 0)
            .unwrap_or(data.cFileName.len());
        let name_units = data.cFileName.get(..end).unwrap_or(&[]);
        let is_dot =
            name_units == [u16::from(b'.')] || name_units == [u16::from(b'.'), u16::from(b'.')];
        if !is_dot && !name_units.is_empty() {
            entries.push(Win32DirEntry {
                name: OsString::from_wide(name_units),
                attributes: data.dwFileAttributes,
                reparse_tag: if is_reparse_point(data.dwFileAttributes) {
                    data.dwReserved0
                } else {
                    0
                },
            });
        }

        #[allow(unsafe_code)]
        // SAFETY: `find` is a valid open search handle; `data` is writable stack storage.
        let next = unsafe { FindNextFileW(find.raw(), &raw mut data) };
        if let Err(err) = next {
            let code = win32_code_from_err(&err);
            if code == ERROR_NO_MORE_FILES.0 {
                break;
            }
            return Err(code);
        }
    }

    Ok(entries)
}

pub fn physical_size_on_handle(handle: &OwnedHandle, attrs: u32) -> Result<(u64, u64), u32> {
    let std_info = query_standard_info(handle)?;
    let logical = u64::try_from(std_info.EndOfFile).unwrap_or(0);
    let alloc_fallback = u64::try_from(std_info.AllocationSize).unwrap_or(0);
    let needs_compression_query =
        is_reparse_point(attrs) || is_ntfs_compressed(attrs) || is_sparse(attrs);
    let allocated = if needs_compression_query {
        query_compression_info(handle)
            .ok()
            .flatten()
            .unwrap_or(alloc_fallback)
    } else {
        alloc_fallback
    };
    Ok((logical, allocated))
}

/// Validate a subdirectory via a pinned handle before enumerating or descending (`INV-02`–`INV-06`).
/// Returns `Err(None)` for benign `NotFound` races.
pub fn validate_sub_dir(
    dir: &VerbatimPath,
    approved_root: &VerbatimPath,
    expected_volume: VolumeIdentity,
    deny_list: &siltmark_core::SystemDenyList,
    enforce_self_exclusion: bool,
) -> Result<VerbatimPath, Option<SkipReason>> {
    let handle = open_pinned(
        dir,
        FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        true,
    )
    .map_err(map_win32_code_to_skip)?;
    let attr_tag = query_attr_tag(&handle).map_err(map_win32_code_to_skip)?;
    if is_cloud_placeholder(attr_tag.FileAttributes)
        || (is_reparse_point(attr_tag.FileAttributes) && is_cloud_tag(attr_tag.ReparseTag))
    {
        return Err(Some(SkipReason::CloudPlaceholder));
    }
    if is_reparse_point(attr_tag.FileAttributes) || !is_dir(attr_tag.FileAttributes) {
        return Err(Some(SkipReason::ReparsePoint));
    }
    let final_path = final_path_by_handle(&handle).map_err(map_win32_code_to_skip)?;
    if deny_list.is_denied(&final_path) {
        return Err(Some(SkipReason::DeniedSystemPath));
    }
    if enforce_self_exclusion && deny_list.is_self_excluded(&final_path) {
        return Err(Some(SkipReason::SelfExcluded));
    }
    if !final_path.starts_with_component_ci(approved_root) {
        return Err(Some(SkipReason::ReparsePoint));
    }
    let id = query_file_id(&handle).map_err(map_win32_code_to_skip)?;
    if id.volume != expected_volume {
        return Err(Some(SkipReason::VolumeBoundary));
    }
    Ok(final_path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn effective_deny_list_matches_volume_mount_root_kind() {
        let tmp = std::fs::canonicalize(std::env::temp_dir()).unwrap();
        let verbatim = VerbatimPath::from_verbatim_os(tmp.as_os_str()).unwrap();
        let handle = open_pinned(
            &verbatim,
            FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            true,
        )
        .unwrap();
        let final_path = final_path_by_handle(&handle).unwrap();
        drop(handle);

        let mount = resolve_volume_mount_root(&final_path).expect("mount root must resolve");
        let base = SystemDenyList::default_windows();
        let eff = effective_deny_list(&base, &[&final_path]);
        assert_eq!(matches!(eff, Cow::Borrowed(_)), mount.is_volume_root());
    }
}
