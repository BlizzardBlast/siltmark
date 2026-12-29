use std::ffi::{OsStr, OsString};
use std::io;
use std::mem::size_of;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use siltmark_core::path::eq_ascii_ci_units;
use siltmark_core::{
    CanonicalRootInfo, FileId, PathError, ScanError, SkipReason, SystemDenyList, VerbatimPath,
    VolumeIdentity,
};
use windows::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND, ERROR_INVALID_FUNCTION, ERROR_LOCK_VIOLATION,
    ERROR_NO_MORE_FILES, ERROR_NOT_SUPPORTED, ERROR_PATH_NOT_FOUND, ERROR_SHARING_VIOLATION,
    ERROR_USER_MAPPED_FILE, FILETIME, HANDLE, INVALID_HANDLE_VALUE,
};
use windows::Win32::Security::{GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, FILE_ATTRIBUTE_COMPRESSED, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_OFFLINE,
    FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS, FILE_ATTRIBUTE_RECALL_ON_OPEN,
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_ATTRIBUTE_SPARSE_FILE, FILE_ATTRIBUTE_TAG_INFO,
    FILE_COMPRESSION_INFO, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
    FILE_FLAGS_AND_ATTRIBUTES, FILE_ID_INFO, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE,
    FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_STANDARD_INFO, FIND_FIRST_EX_LARGE_FETCH,
    FileAttributeTagInfo, FileCompressionInfo, FileIdInfo, FileStandardInfo, FindClose,
    FindExInfoBasic, FindExSearchNameMatch, FindFirstFileExW, FindNextFileW, GetDiskFreeSpaceW,
    GetDriveTypeW, GetFileInformationByHandleEx, GetFinalPathNameByHandleW, GetFullPathNameW,
    GetLogicalDriveStringsW, GetVolumeInformationByHandleW, GetVolumeNameForVolumeMountPointW,
    GetVolumePathNameW, OPEN_EXISTING, VOLUME_NAME_DOS, WIN32_FIND_DATAW,
};
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows::core::PCWSTR;

/// Windows Overlay Filter (`WOF`) reparse point tag (`winnt.h`).
pub const IO_REPARSE_TAG_WOF: u32 = 0x8000_0017;

/// Win32 `DRIVE_FIXED` return value from `GetDriveTypeW`.
const DRIVE_FIXED: u32 = 3;

/// Windows cloud-files reparse tags (`IO_REPARSE_TAG_CLOUD`..=`IO_REPARSE_TAG_CLOUD_F`).
const IO_REPARSE_TAG_CLOUD_BASE: u32 = 0x9000_001A;
const IO_REPARSE_TAG_CLOUD_MASK: u32 = 0xFFFF_0FFF;

/// 100-nanosecond intervals between 1601-01-01 (Win32 FILETIME epoch) and 1970-01-01 (Unix epoch).
const FILETIME_UNIX_DIFF_100NS: u64 = 116_444_736_000_000_000;

const CLOUD_PLACEHOLDER_ATTRS: u32 = FILE_ATTRIBUTE_OFFLINE.0
    | FILE_ATTRIBUTE_RECALL_ON_OPEN.0
    | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS.0;

#[derive(Debug, Clone)]
pub struct Win32DirEntry {
    pub name: OsString,
    pub attributes: u32,
    pub reparse_tag: u32,
    pub logical_size: u64,
    pub last_write: Option<SystemTime>,
}

#[derive(Debug, Clone, Copy)]
pub struct PinnedFileStats {
    pub file_id: FileId,
    pub volume: VolumeIdentity,
    pub logical_bytes: u64,
    pub allocated_bytes: u64,
    pub link_count: u32,
}

/// RAII wrapper for `FindFirstFileExW` search handles.
struct FindHandle(HANDLE);

impl Drop for FindHandle {
    fn drop(&mut self) {
        if !self.0.is_invalid() && !self.0.0.is_null() {
            #[allow(unsafe_code)]
            // SAFETY: `self.0` was returned by `FindFirstFileExW` and is closed exactly once on drop.
            unsafe {
                let _ = FindClose(self.0);
            }
        }
    }
}

pub fn to_wide_null(s: &OsStr) -> Vec<u16> {
    s.encode_wide().chain(std::iter::once(0)).collect()
}

pub const fn is_dir(attrs: u32) -> bool {
    attrs & FILE_ATTRIBUTE_DIRECTORY.0 != 0
}

pub const fn is_reparse_point(attrs: u32) -> bool {
    attrs & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0
}

pub const fn is_cloud_placeholder(attrs: u32) -> bool {
    attrs & CLOUD_PLACEHOLDER_ATTRS != 0
}

pub const fn is_wof_tag(tag: u32) -> bool {
    tag == IO_REPARSE_TAG_WOF
}

pub const fn is_cloud_tag(tag: u32) -> bool {
    (tag & IO_REPARSE_TAG_CLOUD_MASK) == IO_REPARSE_TAG_CLOUD_BASE
}

fn owned_from_raw(raw: HANDLE) -> Option<OwnedHandle> {
    if raw == INVALID_HANDLE_VALUE || raw.0.is_null() {
        return None;
    }
    #[allow(unsafe_code)]
    // SAFETY: Caller verified `raw` is a valid Win32 handle returned by `CreateFileW`.
    Some(unsafe { OwnedHandle::from_raw_handle(raw.0) })
}

fn win32_last_error() -> io::Error {
    io::Error::last_os_error()
}

/// Extract a Win32 error code from an `HRESULT_FROM_WIN32` (`0x8007_xxxx`) error.
fn win32_code_from_windows_err(err: &windows::core::Error) -> Option<u32> {
    let hr = err.code().0.cast_unsigned();
    if (hr & 0xFFFF_0000) == 0x8007_0000 {
        Some(hr & 0xFFFF)
    } else {
        None
    }
}

fn windows_err_to_io(err: &windows::core::Error) -> io::Error {
    win32_code_from_windows_err(err).map_or_else(
        || io::Error::other(err.to_string()),
        |code| io::Error::from_raw_os_error(code.cast_signed()),
    )
}

fn map_open_error_to_skip(err: u32) -> SkipReason {
    if err == ERROR_SHARING_VIOLATION.0
        || err == ERROR_LOCK_VIOLATION.0
        || err == ERROR_USER_MAPPED_FILE.0
    {
        SkipReason::Locked
    } else if err == ERROR_ACCESS_DENIED.0 {
        SkipReason::AccessDenied
    } else {
        SkipReason::IoError
    }
}

/// Classify a filesystem `io::Error` into an optional `SkipReason`.
/// Returns `None` for benign mid-scan disappearance (`NotFound`).
pub fn map_io_error_to_skip(err: &io::Error) -> Option<SkipReason> {
    match err.kind() {
        io::ErrorKind::NotFound => None,
        io::ErrorKind::PermissionDenied => Some(SkipReason::AccessDenied),
        _ => match err.raw_os_error() {
            Some(code)
                if u32::try_from(code).ok() == Some(ERROR_SHARING_VIOLATION.0)
                    || u32::try_from(code).ok() == Some(ERROR_LOCK_VIOLATION.0)
                    || u32::try_from(code).ok() == Some(ERROR_USER_MAPPED_FILE.0) =>
            {
                Some(SkipReason::Locked)
            }
            _ => Some(SkipReason::IoError),
        },
    }
}

pub fn is_sparse(attrs: u32) -> bool {
    attrs & FILE_ATTRIBUTE_SPARSE_FILE.0 != 0
}

pub fn is_ntfs_compressed(attrs: u32) -> bool {
    attrs & FILE_ATTRIBUTE_COMPRESSED.0 != 0
}

fn full_path_name_wide(path: &Path) -> Result<Vec<u16>, ScanError> {
    if path.as_os_str().encode_wide().any(|u| u == 0) {
        return Err(ScanError::InvalidPath {
            path: path.to_path_buf(),
            source: PathError::EmbeddedNul,
        });
    }
    let wide = to_wide_null(path.as_os_str());
    let mut buf = vec![0u16; 260];
    loop {
        #[allow(unsafe_code)]
        // SAFETY: `wide` is null-terminated; `buf` has valid writable capacity.
        let needed = unsafe { GetFullPathNameW(PCWSTR(wide.as_ptr()), Some(&mut buf), None) };
        if needed == 0 {
            return Err(ScanError::RootAccess {
                path: path.to_path_buf(),
                source: win32_last_error(),
            });
        }
        let needed_usize = needed as usize;
        if needed_usize < buf.len() {
            buf.truncate(needed_usize + 1);
            return Ok(buf);
        }
        buf.resize(needed_usize + 1, 0);
    }
}

fn final_path_by_handle(handle: &OwnedHandle, orig_path: &Path) -> Result<VerbatimPath, ScanError> {
    let h = HANDLE(handle.as_raw_handle());
    let mut buf = vec![0u16; 260];
    loop {
        #[allow(unsafe_code)]
        // SAFETY: `h` is a live `OwnedHandle`; `buf` is a writable UTF-16 buffer.
        let needed = unsafe { GetFinalPathNameByHandleW(h, &mut buf, VOLUME_NAME_DOS) };
        if needed == 0 {
            return Err(ScanError::Canonicalize {
                path: orig_path.to_path_buf(),
                message: win32_last_error().to_string(),
            });
        }
        let needed_usize = needed as usize;
        if needed_usize < buf.len() {
            let slice = buf.get(..needed_usize).unwrap_or(&[]);
            let os = OsString::from_wide(slice);
            return VerbatimPath::from_verbatim_os(&os).map_err(|source| ScanError::InvalidPath {
                path: std::path::PathBuf::from(os),
                source,
            });
        }
        buf.resize(needed_usize + 1, 0);
    }
}

fn query_attr_tag(handle: &OwnedHandle) -> io::Result<FILE_ATTRIBUTE_TAG_INFO> {
    let mut info = FILE_ATTRIBUTE_TAG_INFO::default();
    let size = u32::try_from(size_of::<FILE_ATTRIBUTE_TAG_INFO>()).unwrap_or(0);
    #[allow(unsafe_code)]
    // SAFETY: `handle` is live and `info` has exact byte size `size`.
    let res = unsafe {
        GetFileInformationByHandleEx(
            HANDLE(handle.as_raw_handle()),
            FileAttributeTagInfo,
            std::ptr::from_mut(&mut info).cast(),
            size,
        )
    };
    res.map(|()| info).map_err(|err| windows_err_to_io(&err))
}

fn query_file_id(handle: &OwnedHandle) -> io::Result<FILE_ID_INFO> {
    let mut info = FILE_ID_INFO::default();
    let size = u32::try_from(size_of::<FILE_ID_INFO>()).unwrap_or(0);
    #[allow(unsafe_code)]
    // SAFETY: `handle` is live and `info` has exact byte size `size`.
    let res = unsafe {
        GetFileInformationByHandleEx(
            HANDLE(handle.as_raw_handle()),
            FileIdInfo,
            std::ptr::from_mut(&mut info).cast(),
            size,
        )
    };
    res.map(|()| info).map_err(|err| windows_err_to_io(&err))
}

fn query_standard_info(handle: &OwnedHandle) -> io::Result<FILE_STANDARD_INFO> {
    let mut info = FILE_STANDARD_INFO::default();
    let size = u32::try_from(size_of::<FILE_STANDARD_INFO>()).unwrap_or(0);
    #[allow(unsafe_code)]
    // SAFETY: `handle` is live and `info` has exact byte size `size`.
    let res = unsafe {
        GetFileInformationByHandleEx(
            HANDLE(handle.as_raw_handle()),
            FileStandardInfo,
            std::ptr::from_mut(&mut info).cast(),
            size,
        )
    };
    res.map(|()| info).map_err(|err| windows_err_to_io(&err))
}

fn query_compression_info(handle: &OwnedHandle) -> Result<Option<u64>, io::Error> {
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
        Ok(()) => Ok(Some(u64::try_from(info.CompressedFileSize).unwrap_or(0))),
        Err(err) => {
            if matches!(
                win32_code_from_windows_err(&err),
                Some(code) if code == ERROR_INVALID_FUNCTION.0 || code == ERROR_NOT_SUPPORTED.0
            ) {
                Ok(None)
            } else {
                Err(windows_err_to_io(&err))
            }
        }
    }
}

fn query_volume_fs_name(handle: &OwnedHandle) -> io::Result<String> {
    let mut fs_buf = [0u16; 64];
    #[allow(unsafe_code)]
    // SAFETY: `handle` is live; `fs_buf` is a writable UTF-16 buffer for filesystem name.
    let res = unsafe {
        GetVolumeInformationByHandleW(
            HANDLE(handle.as_raw_handle()),
            None,
            None,
            None,
            None,
            Some(&mut fs_buf),
        )
    };
    res.map_err(|err| windows_err_to_io(&err))?;
    let end = fs_buf.iter().position(|c| *c == 0).unwrap_or(fs_buf.len());
    Ok(OsString::from_wide(fs_buf.get(..end).unwrap_or(&[]))
        .to_string_lossy()
        .into_owned())
}

fn query_volume_mount_root(root: &VerbatimPath) -> Option<Vec<u16>> {
    let dos_wide = to_wide_null(root.as_os_str());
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

/// Resolve the canonical volume mount root (`\\?\C:\` or `\\?\C:\mnt\volB`) for `root`.
pub fn resolve_volume_mount_root(root: &VerbatimPath) -> Option<VerbatimPath> {
    let wide = query_volume_mount_root(root)?;
    let body = wide.strip_suffix(&[0]).unwrap_or(&wide);
    let os = OsString::from_wide(body);
    VerbatimPath::from_verbatim_os(&os).ok()
}

/// Resolve the Win32 volume device path (`\\?\Volume{GUID}`) for a canonical local path,
/// supporting NTFS volumes mounted at folder mount points with no drive letter.
pub fn resolve_volume_device_path(root: &VerbatimPath) -> Option<String> {
    let mount_root = query_volume_mount_root(root)?;
    let mut guid_buf = [0u16; 64];
    #[allow(unsafe_code)]
    // SAFETY: `mount_root` is null-terminated; `guid_buf` is valid writable UTF-16 storage.
    let ok =
        unsafe { GetVolumeNameForVolumeMountPointW(PCWSTR(mount_root.as_ptr()), &mut guid_buf) };
    if ok.is_err() {
        return None;
    }
    let end = guid_buf
        .iter()
        .position(|&c| c == 0)
        .unwrap_or(guid_buf.len());
    let units = guid_buf.get(..end)?;
    let s = String::from_utf16(units).ok()?;
    let trimmed = s.strip_suffix('\\').unwrap_or(&s);
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_owned())
    }
}

fn query_cluster_size(root: &VerbatimPath) -> u64 {
    let wide = query_volume_mount_root(root).unwrap_or_else(|| {
        let root_str = format!(r"\\?\{}:\", root.drive_letter());
        to_wide_null(OsStr::new(&root_str))
    });
    let mut sectors_per_cluster = 0u32;
    let mut bytes_per_sector = 0u32;
    let mut free_clusters = 0u32;
    let mut total_clusters = 0u32;
    #[allow(unsafe_code)]
    // SAFETY: `wide` is null-terminated; output pointers reference stack locals.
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

/// Validate that a resolved UTF-16 path refers to a local drive (`X:\...` or `\\?\X:\...`)
/// BEFORE issuing `CreateFileW`, preventing outbound SMB/UNC connections or device access.
fn validate_and_prefix_local_drive(path: &Path, full: Vec<u16>) -> Result<Vec<u16>, ScanError> {
    let body = full.strip_suffix(&[0]).unwrap_or(&full);
    let is_sep = |u: u16| u == u16::from(b'\\') || u == u16::from(b'/');
    let is_ascii_alpha = |u: u16| u8::try_from(u).is_ok_and(|b| b.is_ascii_alphabetic());

    // Reject Win32 device namespace paths (`\\.\...`).
    if body.starts_with(&[
        u16::from(b'\\'),
        u16::from(b'\\'),
        u16::from(b'.'),
        u16::from(b'\\'),
    ]) {
        return Err(ScanError::InvalidPath {
            path: path.to_path_buf(),
            source: PathError::DevicePathNotSupported,
        });
    }

    // Allow already-verbatim local drive paths `\\?\X:\...`, rejecting `\\?\UNC\...`.
    let verbatim_prefix = [
        u16::from(b'\\'),
        u16::from(b'\\'),
        u16::from(b'?'),
        u16::from(b'\\'),
    ];
    if body.starts_with(&verbatim_prefix) {
        let rest = body.get(4..).unwrap_or(&[]);
        let unc_tag = [
            u16::from(b'U'),
            u16::from(b'N'),
            u16::from(b'C'),
            u16::from(b'\\'),
        ];
        if rest
            .get(..4)
            .is_some_and(|head| eq_ascii_ci_units(head, &unc_tag))
        {
            return Err(ScanError::InvalidPath {
                path: path.to_path_buf(),
                source: PathError::UncNotSupported,
            });
        }
        let is_valid_drive = rest.first().is_some_and(|u| is_ascii_alpha(*u))
            && rest.get(1) == Some(&u16::from(b':'))
            && rest.get(2) == Some(&u16::from(b'\\'));
        if is_valid_drive {
            return Ok(full);
        }
        return Err(ScanError::InvalidPath {
            path: path.to_path_buf(),
            source: PathError::MissingVerbatimPrefix,
        });
    }

    // Reject UNC and mixed-slash UNC prefixes (`\\`, `//`, `\/`, `/\`).
    if let (Some(&first), Some(&second)) = (body.first(), body.get(1))
        && is_sep(first)
        && is_sep(second)
    {
        return Err(ScanError::InvalidPath {
            path: path.to_path_buf(),
            source: PathError::UncNotSupported,
        });
    }

    // Accept local drive paths `X:\...` and prepend `\\?\`.
    let is_local_drive = body.len() >= 3
        && body.first().is_some_and(|u| is_ascii_alpha(*u))
        && body.get(1) == Some(&u16::from(b':'))
        && body.get(2) == Some(&u16::from(b'\\'));
    if !is_local_drive {
        return Err(ScanError::InvalidPath {
            path: path.to_path_buf(),
            source: PathError::MissingVerbatimPrefix,
        });
    }

    let mut out = Vec::with_capacity(full.len() + 4);
    out.extend_from_slice(&verbatim_prefix);
    out.extend_from_slice(&full);
    Ok(out)
}

/// Canonicalize a directory root using a pinned handle (`INV-03`, `INV-04`, `INV-06`, `INV-09`).
/// Rejects UNC/device paths before opening and rejects reparse-point roots cleanly.
pub fn canonicalize_dir_root(path: &Path) -> Result<CanonicalRootInfo, ScanError> {
    let full = validate_and_prefix_local_drive(path, full_path_name_wide(path)?)?;
    #[allow(unsafe_code)]
    // SAFETY: `full` is null-terminated; opens metadata-only handle without traversing reparse points.
    let raw = unsafe {
        CreateFileW(
            PCWSTR(full.as_ptr()),
            0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            None,
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            None,
        )
    }
    .map_err(|err| ScanError::RootAccess {
        path: path.to_path_buf(),
        source: windows_err_to_io(&err),
    })?;
    let handle = owned_from_raw(raw).ok_or_else(|| ScanError::RootAccess {
        path: path.to_path_buf(),
        source: win32_last_error(),
    })?;

    let attr_tag = query_attr_tag(&handle).map_err(|source| ScanError::RootAccess {
        path: path.to_path_buf(),
        source,
    })?;
    if is_reparse_point(attr_tag.FileAttributes) {
        return Err(ScanError::ReparsePointRoot {
            path: path.to_path_buf(),
        });
    }
    if is_cloud_placeholder(attr_tag.FileAttributes) {
        return Err(ScanError::RootAccess {
            path: path.to_path_buf(),
            source: io::Error::new(
                io::ErrorKind::Unsupported,
                "cloud placeholder directory is not supported as a scan root",
            ),
        });
    }
    if !is_dir(attr_tag.FileAttributes) {
        return Err(ScanError::RootAccess {
            path: path.to_path_buf(),
            source: io::Error::new(io::ErrorKind::NotADirectory, "path is not a directory"),
        });
    }

    let verbatim = final_path_by_handle(&handle, path)?;
    let id_info = query_file_id(&handle).map_err(|source| ScanError::RootAccess {
        path: path.to_path_buf(),
        source,
    })?;
    let filesystem = query_volume_fs_name(&handle).unwrap_or_default();
    let cluster_size_bytes = query_cluster_size(&verbatim);

    Ok(CanonicalRootInfo {
        path: verbatim,
        volume: VolumeIdentity(id_info.VolumeSerialNumber),
        filesystem,
        cluster_size_bytes,
    })
}

/// Canonicalize a file path (for example `current_exe()`) via a pinned handle.
/// Follows symlinks so a symlinked executable resolves to its real target (`INV-12`),
/// while rejecting UNC/device paths before opening and after resolution.
pub fn canonicalize_file_path(path: &Path) -> Result<VerbatimPath, ScanError> {
    let full = validate_and_prefix_local_drive(path, full_path_name_wide(path)?)?;
    #[allow(unsafe_code)]
    // SAFETY: `full` is null-terminated; opens metadata-only handle following symlinks for real target resolution.
    let raw = unsafe {
        CreateFileW(
            PCWSTR(full.as_ptr()),
            0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            None,
            OPEN_EXISTING,
            FILE_FLAGS_AND_ATTRIBUTES(0),
            None,
        )
    }
    .map_err(|err| ScanError::RootAccess {
        path: path.to_path_buf(),
        source: windows_err_to_io(&err),
    })?;
    let handle = owned_from_raw(raw).ok_or_else(|| ScanError::RootAccess {
        path: path.to_path_buf(),
        source: win32_last_error(),
    })?;
    final_path_by_handle(&handle, path)
}

/// Enumerate direct children of a `VerbatimPath` directory using `FindFirstFileExW`
/// (`FindExInfoBasic` + `FIND_FIRST_EX_LARGE_FETCH`).
pub fn read_dir_entries(dir: &VerbatimPath) -> Result<Vec<Win32DirEntry>, ScanError> {
    let mut pattern: Vec<u16> = Vec::with_capacity(dir.as_wide().len() + 3);
    pattern.extend_from_slice(dir.as_wide());
    if !dir.is_volume_root() {
        pattern.push(u16::from(b'\\'));
    }
    pattern.push(u16::from(b'*'));
    pattern.push(0);

    let mut data = WIN32_FIND_DATAW::default();
    #[allow(unsafe_code)]
    // SAFETY: `pattern` is null-terminated; `data` is valid writable storage for `WIN32_FIND_DATAW`.
    let raw = unsafe {
        FindFirstFileExW(
            PCWSTR(pattern.as_ptr()),
            FindExInfoBasic,
            std::ptr::from_mut(&mut data).cast(),
            FindExSearchNameMatch,
            None,
            FIND_FIRST_EX_LARGE_FETCH,
        )
    };
    let handle = match raw {
        Ok(h) if !h.is_invalid() && !h.0.is_null() => FindHandle(h),
        Ok(_) => {
            return Err(ScanError::ReadDir {
                path: dir.as_path().to_path_buf(),
                source: io::Error::other("FindFirstFileExW returned an invalid handle"),
            });
        }
        Err(err) => {
            return Err(ScanError::ReadDir {
                path: dir.as_path().to_path_buf(),
                source: windows_err_to_io(&err),
            });
        }
    };

    let mut entries = Vec::new();
    loop {
        if let Some(entry) = parse_find_data(&data) {
            entries.push(entry);
        }
        #[allow(unsafe_code)]
        // SAFETY: `handle.0` is a live search handle from `FindFirstFileExW`.
        let next = unsafe { FindNextFileW(handle.0, &raw mut data) };
        if let Err(err) = next {
            if win32_code_from_windows_err(&err) == Some(ERROR_NO_MORE_FILES.0) {
                break;
            }
            return Err(ScanError::ReadDir {
                path: dir.as_path().to_path_buf(),
                source: windows_err_to_io(&err),
            });
        }
    }
    Ok(entries)
}

/// Query a single path's attributes, reparse tag, and last-write time without following
/// reparse points or opening a file handle (`INV-04`, `INV-05`).
pub(crate) fn read_path_entry(path: &VerbatimPath) -> Option<Win32DirEntry> {
    if path.is_volume_root() {
        return None;
    }
    let mut pattern: Vec<u16> = Vec::with_capacity(path.as_wide().len() + 1);
    pattern.extend_from_slice(path.as_wide());
    pattern.push(0);

    let mut data = WIN32_FIND_DATAW::default();
    #[allow(unsafe_code)]
    // SAFETY: `pattern` is null-terminated; `data` is valid writable storage for `WIN32_FIND_DATAW`.
    let raw = unsafe {
        FindFirstFileExW(
            PCWSTR(pattern.as_ptr()),
            FindExInfoBasic,
            std::ptr::from_mut(&mut data).cast(),
            FindExSearchNameMatch,
            None,
            FIND_FIRST_EX_LARGE_FETCH,
        )
    };
    match raw {
        Ok(h) if !h.is_invalid() && !h.0.is_null() => {
            let _handle = FindHandle(h);
            parse_find_data(&data)
        }
        _ => None,
    }
}

fn parse_find_data(data: &WIN32_FIND_DATAW) -> Option<Win32DirEntry> {
    let end = data
        .cFileName
        .iter()
        .position(|c| *c == 0)
        .unwrap_or(data.cFileName.len());
    let name_units = data.cFileName.get(..end)?;
    if name_units.is_empty()
        || name_units == [u16::from(b'.')]
        || name_units == [u16::from(b'.'), u16::from(b'.')]
    {
        return None;
    }
    let name = OsString::from_wide(name_units);
    let logical_size = (u64::from(data.nFileSizeHigh) << 32) | u64::from(data.nFileSizeLow);
    let reparse_tag = if is_reparse_point(data.dwFileAttributes) {
        data.dwReserved0
    } else {
        0
    };
    Some(Win32DirEntry {
        name,
        attributes: data.dwFileAttributes,
        reparse_tag,
        logical_size,
        last_write: filetime_to_system_time(data.ftLastWriteTime),
    })
}

/// Inspect a file strictly via a pinned `OwnedHandle` (`INV-02`, `INV-03`, `INV-04`, `INV-05`,
/// `INV-06`, `INV-08`).
///
/// Returns `Ok(None)` for benign mid-scan `NotFound` disappearance (`INV-06` step 6).
pub fn inspect_file_pinned(
    path: &VerbatimPath,
    expected_volume: VolumeIdentity,
    approved_root: &VerbatimPath,
    deny_list: &SystemDenyList,
) -> Result<Option<PinnedFileStats>, SkipReason> {
    let wide = to_wide_null(path.as_os_str());
    #[allow(unsafe_code)]
    // SAFETY: `wide` is null-terminated; opens attribute-only handle without following reparse points.
    let raw = match unsafe {
        CreateFileW(
            PCWSTR(wide.as_ptr()),
            FILE_READ_ATTRIBUTES.0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            None,
            OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT,
            None,
        )
    } {
        Ok(h) => h,
        Err(err) => {
            let code = win32_code_from_windows_err(&err);
            if matches!(code, Some(c) if c == ERROR_FILE_NOT_FOUND.0 || c == ERROR_PATH_NOT_FOUND.0)
            {
                return Ok(None);
            }
            return Err(code.map_or(SkipReason::IoError, map_open_error_to_skip));
        }
    };
    let handle = owned_from_raw(raw).ok_or(SkipReason::IoError)?;

    let attr_tag = query_attr_tag(&handle).map_err(|_| SkipReason::IoError)?;
    let attrs = attr_tag.FileAttributes;
    if is_cloud_placeholder(attrs) || (is_reparse_point(attrs) && is_cloud_tag(attr_tag.ReparseTag))
    {
        return Err(SkipReason::CloudPlaceholder);
    }
    if is_reparse_point(attrs) && !is_wof_tag(attr_tag.ReparseTag) {
        return Err(SkipReason::ReparsePoint);
    }

    let final_path =
        final_path_by_handle(&handle, path.as_path()).map_err(|_| SkipReason::IoError)?;
    if deny_list.is_denied(&final_path) {
        return Err(SkipReason::DeniedSystemPath);
    }
    if !final_path.starts_with_component_ci(approved_root) {
        return Err(SkipReason::ReparsePoint);
    }

    let id_info = query_file_id(&handle).map_err(|_| SkipReason::IoError)?;
    if id_info.VolumeSerialNumber != expected_volume.0 {
        return Err(SkipReason::VolumeBoundary);
    }
    let file_id = FileId(u128::from_le_bytes(id_info.FileId.Identifier));

    let std_info = query_standard_info(&handle).map_err(|_| SkipReason::IoError)?;
    let logical_bytes = u64::try_from(std_info.EndOfFile).unwrap_or(0);
    let alloc_fallback = u64::try_from(std_info.AllocationSize).unwrap_or(0);

    // On uncompressed non-sparse files, `FileStandardInfo::AllocationSize` reflects true
    // cluster-aligned disk allocation; `FileCompressionInfo::CompressedFileSize` is queried
    // specifically for WOF, NTFS-compressed, or sparse files.
    let is_compressed_or_sparse = (is_reparse_point(attrs) && is_wof_tag(attr_tag.ReparseTag))
        || (attrs & (FILE_ATTRIBUTE_COMPRESSED.0 | FILE_ATTRIBUTE_SPARSE_FILE.0) != 0);
    let allocated_bytes = if is_compressed_or_sparse {
        query_compression_info(&handle)
            .ok()
            .flatten()
            .unwrap_or(alloc_fallback)
    } else {
        alloc_fallback
    };

    Ok(Some(PinnedFileStats {
        file_id,
        volume: VolumeIdentity(id_info.VolumeSerialNumber),
        logical_bytes,
        allocated_bytes,
        link_count: std_info.NumberOfLinks,
    }))
}

/// Returns `true` if the current process token is elevated (Administrator).
pub fn is_process_elevated() -> bool {
    let mut raw_token = HANDLE::default();
    #[allow(unsafe_code)]
    // SAFETY: `GetCurrentProcess` returns a pseudo-handle; `raw_token` receives the opened token.
    let opened = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw mut raw_token) };
    if opened.is_err() {
        return false;
    }
    let Some(token) = owned_from_raw(raw_token) else {
        return false;
    };
    let mut elevation = TOKEN_ELEVATION::default();
    let mut return_len = 0u32;
    let size = u32::try_from(size_of::<TOKEN_ELEVATION>()).unwrap_or(0);
    #[allow(unsafe_code)]
    // SAFETY: `token` is a live `OwnedHandle`; `elevation` and `return_len` are writable stack locals.
    let ok = unsafe {
        GetTokenInformation(
            HANDLE(token.as_raw_handle()),
            TokenElevation,
            Some(std::ptr::from_mut(&mut elevation).cast()),
            size,
            &raw mut return_len,
        )
    };
    ok.is_ok() && elevation.TokenIsElevated != 0
}

/// Enumerate fixed local NTFS drive roots (e.g., `C:\`, `D:\`).
pub fn list_fixed_ntfs_roots() -> Vec<PathBuf> {
    let mut buf = vec![0u16; 256];
    #[allow(unsafe_code)]
    // SAFETY: `buf` is writable UTF-16 storage passed to `GetLogicalDriveStringsW`.
    let mut len = unsafe { GetLogicalDriveStringsW(Some(&mut buf)) };
    if len == 0 {
        return Vec::new();
    }
    if len as usize > buf.len() {
        buf.resize(len as usize + 1, 0);
        #[allow(unsafe_code)]
        // SAFETY: `buf` is resized to hold the required length plus null terminator.
        let retry_len = unsafe { GetLogicalDriveStringsW(Some(&mut buf)) };
        if retry_len == 0 || retry_len as usize > buf.len() {
            return Vec::new();
        }
        len = retry_len;
    }
    let actual_len = len as usize;
    let mut roots = Vec::new();
    for entry in buf
        .get(..actual_len)
        .unwrap_or(&[])
        .split(|c| *c == 0)
        .filter(|s| !s.is_empty())
    {
        let mut wide = entry.to_vec();
        wide.push(0);
        #[allow(unsafe_code)]
        // SAFETY: `wide` is null-terminated.
        let drive_type = unsafe { GetDriveTypeW(PCWSTR(wide.as_ptr())) };
        if drive_type != DRIVE_FIXED {
            continue;
        }
        let path = PathBuf::from(OsString::from_wide(entry));
        if let Ok(info) = canonicalize_dir_root(&path)
            && info.filesystem.eq_ignore_ascii_case("NTFS")
        {
            roots.push(path);
        }
    }
    roots
}

/// Convert Win32 `FILETIME` to `SystemTime`, returning `None` for zero/pre-epoch values.
pub fn filetime_to_system_time(ft: FILETIME) -> Option<SystemTime> {
    let ticks = (u64::from(ft.dwHighDateTime) << 32) | u64::from(ft.dwLowDateTime);
    if ticks < FILETIME_UNIX_DIFF_100NS {
        return None;
    }
    let unix_100ns = ticks - FILETIME_UNIX_DIFF_100NS;
    let secs = unix_100ns / 10_000_000;
    let nanos = u32::try_from((unix_100ns % 10_000_000) * 100).unwrap_or(0);
    UNIX_EPOCH.checked_add(Duration::new(secs, nanos))
}

/// Convert Unix epoch nanoseconds to `SystemTime`, returning `None` for pre-epoch values
/// (matching [`filetime_to_system_time`]).
pub(crate) fn unix_nanos_to_system_time(nanos: i128) -> Option<SystemTime> {
    if nanos < 0 {
        return None;
    }
    let nanos_u128 = nanos.cast_unsigned();
    let secs = u64::try_from(nanos_u128 / 1_000_000_000).ok()?;
    let subsec = u32::try_from(nanos_u128 % 1_000_000_000).ok()?;
    UNIX_EPOCH.checked_add(Duration::new(secs, subsec))
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use siltmark_core::{PathError, ScanError};

    use super::{canonicalize_dir_root, canonicalize_file_path, is_cloud_tag};

    #[test]
    fn cloud_tag_matches_only_cloud_reparse_family() {
        assert!(is_cloud_tag(0x9000_001A));
        assert!(is_cloud_tag(0x9000_101A));
        assert!(is_cloud_tag(0x9000_F01A));
        assert!(!is_cloud_tag(0x9000_1020));
        assert!(!is_cloud_tag(0x8000_0017));
        assert!(!is_cloud_tag(0xA000_0003));
    }

    #[test]
    fn canonicalize_rejects_unc_and_device_paths_before_open() {
        for raw in [
            r"\\server\share",
            "//server/share",
            r"\/server\share",
            r"/\server/share",
            r"\\?\UNC\server\share",
        ] {
            let p = Path::new(raw);
            assert!(
                matches!(
                    canonicalize_dir_root(p),
                    Err(ScanError::InvalidPath {
                        source: PathError::UncNotSupported,
                        ..
                    })
                ),
                "expected UncNotSupported for dir {raw}"
            );
            assert!(
                matches!(
                    canonicalize_file_path(p),
                    Err(ScanError::InvalidPath {
                        source: PathError::UncNotSupported,
                        ..
                    })
                ),
                "expected UncNotSupported for file {raw}"
            );
        }

        let dev = Path::new(r"\\.\CON");
        assert!(matches!(
            canonicalize_dir_root(dev),
            Err(ScanError::InvalidPath {
                source: PathError::DevicePathNotSupported,
                ..
            })
        ));
        assert!(matches!(
            canonicalize_file_path(dev),
            Err(ScanError::InvalidPath {
                source: PathError::DevicePathNotSupported,
                ..
            })
        ));
    }

    #[test]
    fn canonicalize_rejects_embedded_nul_path() {
        use std::ffi::OsString;
        use std::os::windows::ffi::OsStringExt;
        use std::path::PathBuf;
        let bad_units: Vec<u16> = "C:\\dev\\"
            .encode_utf16()
            .chain([0, u16::from(b'x')])
            .collect();
        let bad_path = PathBuf::from(OsString::from_wide(&bad_units));
        assert!(matches!(
            canonicalize_dir_root(&bad_path),
            Err(ScanError::InvalidPath {
                source: PathError::EmbeddedNul,
                ..
            })
        ));
    }
}
