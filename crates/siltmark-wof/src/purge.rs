use std::collections::BTreeMap;

use siltmark_core::{
    CancellationToken, PurgeBackend, PurgeError, PurgeMode, PurgeOutcome, SkipReason,
    SystemDenyList, VerbatimPath, VolumeIdentity,
};
use windows::Win32::Foundation::{E_ABORT, ERROR_DIR_NOT_EMPTY, RPC_E_CHANGED_MODE, S_FALSE, S_OK};
use windows::Win32::Storage::FileSystem::{
    DELETE, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    FILE_WRITE_ATTRIBUTES,
};
use windows::Win32::System::Com::{
    CLSCTX_ALL, COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE, CoCreateInstance, CoInitializeEx,
    CoUninitialize,
};
use windows::Win32::UI::Shell::{
    FOF_NOCONFIRMATION, FOF_NOERRORUI, FOF_SILENT, FOFX_EARLYFAILURE, FOFX_RECYCLEONDELETE,
    FileOperation, IFileOperation, IShellItem, SHCreateItemFromParsingName,
};
use windows::core::PCWSTR;

use crate::win32_fs::{self, ReadOnlyGuard};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DeleteStatus {
    Deleted,
    AlreadyGone,
    NotEmpty,
}

/// RAII guard for apartment-threaded COM initialization (`CoUninitialize` called only if this
/// guard initialized COM on the current thread).
struct ComStaGuard {
    should_uninit: bool,
}

impl ComStaGuard {
    fn init() -> Result<Self, windows::core::HRESULT> {
        #[allow(unsafe_code)]
        // SAFETY: Initializing STA COM for `IFileOperation` on the current thread.
        let hr = unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE) };
        if hr == S_OK || hr == S_FALSE {
            Ok(Self {
                should_uninit: true,
            })
        } else {
            Err(hr)
        }
    }
}

impl Drop for ComStaGuard {
    fn drop(&mut self) {
        if self.should_uninit {
            #[allow(unsafe_code)]
            // SAFETY: Matches a successful `CoInitializeEx` on this same thread.
            unsafe {
                CoUninitialize();
            }
        }
    }
}

/// Safe Windows Recycle Bin (`IFileOperation`) and bottom-up handle-pinned permanent purge backend.
#[derive(Debug, Clone)]
pub struct Win32PurgeBackend {
    deny_list: SystemDenyList,
}

impl Default for Win32PurgeBackend {
    fn default() -> Self {
        Self {
            deny_list: SystemDenyList::default_windows(),
        }
    }
}

impl Win32PurgeBackend {
    pub fn new(deny_list: SystemDenyList) -> Self {
        Self { deny_list }
    }

    /// Purge an artifact directory with full outcome metrics and cooperative cancellation.
    pub fn purge_dir_detailed(
        &self,
        path: &VerbatimPath,
        mode: PurgeMode,
        cancel: &CancellationToken,
    ) -> Result<PurgeOutcome, PurgeError> {
        if self.deny_list.is_forbidden_artifact_root(path) {
            return Err(PurgeError::Skipped(SkipReason::DeniedSystemPath));
        }
        if self.deny_list.is_self_excluded(path) {
            return Err(PurgeError::Skipped(SkipReason::SelfExcluded));
        }

        let handle = win32_fs::open_pinned(
            path,
            FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            true,
        )
        .map_err(code_to_purge_err)?;

        let attr_tag = win32_fs::query_attr_tag(&handle).map_err(code_to_purge_err)?;
        if win32_fs::is_cloud_placeholder(attr_tag.FileAttributes)
            || (win32_fs::is_reparse_point(attr_tag.FileAttributes)
                && win32_fs::is_cloud_tag(attr_tag.ReparseTag))
        {
            return Err(PurgeError::Skipped(SkipReason::CloudPlaceholder));
        }
        if win32_fs::is_reparse_point(attr_tag.FileAttributes) {
            return Err(PurgeError::Skipped(SkipReason::ReparsePoint));
        }
        if !win32_fs::is_dir(attr_tag.FileAttributes) {
            return Err(PurgeError::Skipped(SkipReason::IoError));
        }

        let final_path = win32_fs::final_path_by_handle(&handle).map_err(code_to_purge_err)?;
        if self.deny_list.is_forbidden_artifact_root(&final_path) {
            return Err(PurgeError::Skipped(SkipReason::DeniedSystemPath));
        }
        if self.deny_list.is_self_excluded(&final_path) {
            return Err(PurgeError::Skipped(SkipReason::SelfExcluded));
        }
        let expected_volume = win32_fs::query_file_id(&handle)
            .map_err(code_to_purge_err)?
            .volume;
        drop(handle);

        if cancel.is_cancelled() {
            return Ok(PurgeOutcome {
                path: Some(final_path),
                mode: Some(mode),
                cancelled: true,
                ..PurgeOutcome::default()
            });
        }

        match mode {
            PurgeMode::Trash => {
                if self.deny_list.contains_denied_prefix(&final_path) {
                    return Err(PurgeError::Skipped(SkipReason::DeniedSystemPath));
                }
                purge_via_recycle_bin(&final_path)?;
                Ok(PurgeOutcome {
                    path: Some(final_path),
                    mode: Some(PurgeMode::Trash),
                    deleted: true,
                    files_deleted: 0,
                    dirs_deleted: 1,
                    skipped: BTreeMap::new(),
                    cancelled: false,
                })
            }
            PurgeMode::Permanent => {
                Ok(self.purge_permanent_bottom_up(&final_path, expected_volume, cancel))
            }
        }
    }

    fn purge_permanent_bottom_up(
        &self,
        approved_root: &VerbatimPath,
        expected_volume: VolumeIdentity,
        cancel: &CancellationToken,
    ) -> PurgeOutcome {
        let mut outcome = PurgeOutcome {
            path: Some(approved_root.clone()),
            mode: Some(PurgeMode::Permanent),
            ..PurgeOutcome::default()
        };

        // Iterative post-order traversal: `(dir_path, expanded)`.
        let mut stack: Vec<(VerbatimPath, bool)> = vec![(approved_root.clone(), false)];
        while let Some((cur_dir, expanded)) = stack.pop() {
            if cancel.is_cancelled() {
                outcome.cancelled = true;
                return outcome;
            }
            if expanded {
                match delete_pinned_entry(
                    &cur_dir,
                    true,
                    expected_volume,
                    approved_root,
                    &self.deny_list,
                ) {
                    Ok(DeleteStatus::Deleted) => {
                        outcome.dirs_deleted = outcome.dirs_deleted.saturating_add(1);
                        if cur_dir.eq_ci(approved_root) {
                            outcome.deleted = true;
                        }
                    }
                    Ok(DeleteStatus::AlreadyGone) => {
                        if cur_dir.eq_ci(approved_root) {
                            outcome.deleted = true;
                        }
                    }
                    Ok(DeleteStatus::NotEmpty) => {}
                    Err(reason) => {
                        *outcome.skipped.entry(reason).or_insert(0) += 1;
                    }
                }
            } else {
                let scan_dir = if cur_dir.eq_ci(approved_root) {
                    cur_dir
                } else {
                    match win32_fs::validate_sub_dir(
                        &cur_dir,
                        approved_root,
                        expected_volume,
                        &self.deny_list,
                        true,
                    ) {
                        Ok(verified) => verified,
                        Err(Some(reason)) => {
                            *outcome.skipped.entry(reason).or_insert(0) += 1;
                            continue;
                        }
                        Err(None) => continue,
                    }
                };
                let entries = match win32_fs::read_dir_entries(&scan_dir) {
                    Ok(e) => e,
                    Err(code) => {
                        if let Some(reason) = win32_fs::map_win32_code_to_skip(code) {
                            *outcome.skipped.entry(reason).or_insert(0) += 1;
                        }
                        continue;
                    }
                };
                // Push directory back for post-order removal AFTER its children.
                stack.push((scan_dir.clone(), true));
                for entry in entries {
                    if cancel.is_cancelled() {
                        outcome.cancelled = true;
                        return outcome;
                    }
                    let Ok(child_path) = scan_dir.join_segment(&entry.name) else {
                        continue;
                    };
                    if self.deny_list.is_denied(&child_path) {
                        *outcome
                            .skipped
                            .entry(SkipReason::DeniedSystemPath)
                            .or_insert(0) += 1;
                        continue;
                    }
                    if self.deny_list.is_self_excluded(&child_path) {
                        *outcome.skipped.entry(SkipReason::SelfExcluded).or_insert(0) += 1;
                        continue;
                    }
                    if win32_fs::is_cloud_placeholder(entry.attributes)
                        || (win32_fs::is_reparse_point(entry.attributes)
                            && win32_fs::is_cloud_tag(entry.reparse_tag))
                    {
                        *outcome
                            .skipped
                            .entry(SkipReason::CloudPlaceholder)
                            .or_insert(0) += 1;
                        continue;
                    }
                    if win32_fs::is_dir(entry.attributes) {
                        if win32_fs::is_reparse_point(entry.attributes) {
                            // Remove junction/symlink ITSELF without descending (`INV-04`, `INV-12`).
                            match delete_pinned_entry(
                                &child_path,
                                true,
                                expected_volume,
                                approved_root,
                                &self.deny_list,
                            ) {
                                Ok(DeleteStatus::Deleted) => {
                                    outcome.dirs_deleted = outcome.dirs_deleted.saturating_add(1);
                                }
                                Ok(DeleteStatus::AlreadyGone | DeleteStatus::NotEmpty) => {}
                                Err(reason) => {
                                    *outcome.skipped.entry(reason).or_insert(0) += 1;
                                }
                            }
                        } else {
                            stack.push((child_path, false));
                        }
                    } else {
                        match delete_pinned_entry(
                            &child_path,
                            false,
                            expected_volume,
                            approved_root,
                            &self.deny_list,
                        ) {
                            Ok(DeleteStatus::Deleted) => {
                                outcome.files_deleted = outcome.files_deleted.saturating_add(1);
                            }
                            Ok(DeleteStatus::AlreadyGone | DeleteStatus::NotEmpty) => {}
                            Err(reason) => {
                                *outcome.skipped.entry(reason).or_insert(0) += 1;
                            }
                        }
                    }
                }
            }
        }

        outcome
    }
}

impl PurgeBackend for Win32PurgeBackend {
    fn purge_dir(&self, path: &VerbatimPath, mode: PurgeMode) -> Result<(), PurgeError> {
        let cancel = CancellationToken::new();
        let outcome = self.purge_dir_detailed(path, mode, &cancel)?;
        if outcome.deleted {
            return Ok(());
        }
        if let Some((reason, _)) = outcome
            .skipped
            .iter()
            .find(|(r, c)| **c > 0 && r.is_partial_failure())
        {
            return Err(PurgeError::Skipped(*reason));
        }
        if let Some((reason, _)) = outcome.skipped.iter().find(|(_, c)| **c > 0) {
            return Err(PurgeError::Skipped(*reason));
        }
        Err(PurgeError::Skipped(SkipReason::IoError))
    }
}

fn delete_pinned_entry(
    path: &VerbatimPath,
    is_directory: bool,
    expected_volume: VolumeIdentity,
    approved_root: &VerbatimPath,
    deny_list: &SystemDenyList,
) -> Result<DeleteStatus, SkipReason> {
    let handle = match win32_fs::open_pinned(
        path,
        DELETE | FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        is_directory,
    ) {
        Ok(h) => h,
        Err(code) => {
            return match win32_fs::map_win32_code_to_skip(code) {
                Some(reason) => Err(reason),
                None => Ok(DeleteStatus::AlreadyGone),
            };
        }
    };

    let attr_tag = win32_fs::query_attr_tag(&handle)
        .map_err(|code| win32_fs::map_win32_code_to_skip(code).unwrap_or(SkipReason::IoError))?;
    let attrs = attr_tag.FileAttributes;
    if win32_fs::is_cloud_placeholder(attrs)
        || (win32_fs::is_reparse_point(attrs) && win32_fs::is_cloud_tag(attr_tag.ReparseTag))
    {
        return Err(SkipReason::CloudPlaceholder);
    }
    if win32_fs::is_dir(attrs) != is_directory {
        return Err(SkipReason::ReparsePoint);
    }
    let final_path = win32_fs::final_path_by_handle(&handle)
        .map_err(|code| win32_fs::map_win32_code_to_skip(code).unwrap_or(SkipReason::IoError))?;
    if deny_list.is_denied(&final_path) {
        return Err(SkipReason::DeniedSystemPath);
    }
    if deny_list.is_self_excluded(&final_path) {
        return Err(SkipReason::SelfExcluded);
    }
    if !final_path.starts_with_component_ci(approved_root) {
        return Err(SkipReason::ReparsePoint);
    }
    let id = win32_fs::query_file_id(&handle)
        .map_err(|code| win32_fs::map_win32_code_to_skip(code).unwrap_or(SkipReason::IoError))?;
    if id.volume != expected_volume {
        return Err(SkipReason::VolumeBoundary);
    }

    let mut ro_guard = ReadOnlyGuard::clear_if_readonly(&handle, attrs)
        .map_err(|code| win32_fs::map_win32_code_to_skip(code).unwrap_or(SkipReason::IoError))?;

    match win32_fs::delete_pinned_handle(&handle) {
        Ok(()) => {
            ro_guard.disarm();
            Ok(DeleteStatus::Deleted)
        }
        Err(code) => {
            // If a directory still holds locked files, `ERROR_DIR_NOT_EMPTY` is expected; do not
            // double-report an extra `IoError` on top of the locked child's `SkipReason::Locked`.
            if code == ERROR_DIR_NOT_EMPTY.0 {
                Ok(DeleteStatus::NotEmpty)
            } else {
                match win32_fs::map_win32_code_to_skip(code) {
                    Some(reason) => Err(reason),
                    None => Ok(DeleteStatus::AlreadyGone),
                }
            }
        }
    }
}

const MAX_PATH_UNITS: usize = 260;

/// Move a directory to the Windows Recycle Bin via `IFileOperation` (`INV-09`).
/// Refuses paths `>= MAX_PATH` (260) and never silently falls back to permanent deletion.
fn purge_via_recycle_bin(path: &VerbatimPath) -> Result<(), PurgeError> {
    let dos_units = path.as_wide().get(4..).unwrap_or(&[]);
    if dos_units.len() >= MAX_PATH_UNITS {
        return Err(PurgeError::TrashUnavailable(format!(
            "path length ({}) exceeds MAX_PATH ({MAX_PATH_UNITS}); refusing to fall back to permanent delete",
            dos_units.len()
        )));
    }
    let mut wide_dos = dos_units.to_vec();
    wide_dos.push(0);

    let res = match run_file_operation_trash(&wide_dos) {
        Err(hr) if hr == RPC_E_CHANGED_MODE => {
            // Current thread is already initialized as MTA; execute STA `IFileOperation` on a
            // clean dedicated thread.
            let wide_owned = wide_dos;
            std::thread::spawn(move || run_file_operation_trash(&wide_owned))
                .join()
                .map_err(|_| {
                    PurgeError::TrashUnavailable("STA Recycle Bin worker panicked".to_owned())
                })?
        }
        other => other,
    };

    res.map_err(|hr| PurgeError::TrashUnavailable(format!("IFileOperation failed: {hr:?}")))?;
    if path.as_path().exists() {
        return Err(PurgeError::TrashUnavailable(
            "directory still exists after Recycle Bin operation".to_owned(),
        ));
    }
    Ok(())
}

fn run_file_operation_trash(wide_dos_null: &[u16]) -> Result<(), windows::core::HRESULT> {
    let _com = ComStaGuard::init()?;
    #[allow(unsafe_code)]
    // SAFETY: STA COM is initialized; `FileOperation` is a standard Windows Shell CLSID.
    let op: IFileOperation =
        unsafe { CoCreateInstance(&FileOperation, None, CLSCTX_ALL) }.map_err(|e| e.code())?;

    let flags =
        FOFX_RECYCLEONDELETE | FOFX_EARLYFAILURE | FOF_NOERRORUI | FOF_SILENT | FOF_NOCONFIRMATION;
    #[allow(unsafe_code)]
    // SAFETY: Valid COM interface pointer `op`.
    unsafe { op.SetOperationFlags(flags) }.map_err(|e| e.code())?;

    #[allow(unsafe_code)]
    // SAFETY: `wide_dos_null` is null-terminated DOS path (< MAX_PATH).
    let item: IShellItem =
        unsafe { SHCreateItemFromParsingName(PCWSTR(wide_dos_null.as_ptr()), None) }
            .map_err(|e| e.code())?;

    #[allow(unsafe_code)]
    // SAFETY: Valid `op` and `item` COM objects on this STA thread.
    unsafe { op.DeleteItem(&item, None) }.map_err(|e| e.code())?;

    #[allow(unsafe_code)]
    // SAFETY: Executes the queued Recycle Bin operation synchronously without UI.
    unsafe { op.PerformOperations() }.map_err(|e| e.code())?;

    #[allow(unsafe_code)]
    // SAFETY: Queries whether Shell aborted the operation.
    let aborted = unsafe { op.GetAnyOperationsAborted() }.map_err(|e| e.code())?;
    if aborted.as_bool() {
        return Err(E_ABORT);
    }
    Ok(())
}

fn code_to_purge_err(code: u32) -> PurgeError {
    match win32_fs::map_win32_code_to_skip(code) {
        Some(reason) => PurgeError::Skipped(reason),
        None => PurgeError::Io(std::io::Error::from_raw_os_error(code.cast_signed())),
    }
}
