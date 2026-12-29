use std::collections::{BTreeMap, HashSet};
use std::ffi::c_void;
use std::mem::size_of;
use std::os::windows::io::{AsRawHandle, OwnedHandle};
use std::sync::Mutex;

use rayon::prelude::*;
use siltmark_core::{
    CancellationToken, CompactionBackend, CompactionError, CompactionInspector, CompactionOutcome,
    CompressionAlgorithm, DirInspectReport, FileCompactionStatus, FileIdentity, SkipReason,
    SystemDenyList, VerbatimPath, VolumeIdentity,
};
use windows::Win32::Foundation::{ERROR_INVALID_FUNCTION, ERROR_NOT_SUPPORTED, HANDLE};
use windows::Win32::Storage::FileSystem::{
    FILE_ATTRIBUTE_READONLY, FILE_READ_ATTRIBUTES, FILE_READ_DATA, FILE_SHARE_DELETE,
    FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_WRITE_ATTRIBUTES, FILE_WRITE_DATA,
};
use windows::Win32::System::IO::DeviceIoControl;
use windows::Win32::System::Ioctl::{
    FILE_PROVIDER_CURRENT_VERSION, FILE_PROVIDER_EXTERNAL_INFO_V0, FILE_PROVIDER_EXTERNAL_INFO_V1,
    FSCTL_DELETE_EXTERNAL_BACKING, FSCTL_GET_EXTERNAL_BACKING, FSCTL_SET_EXTERNAL_BACKING,
    WOF_CURRENT_VERSION, WOF_EXTERNAL_INFO,
};

use crate::win32_fs::{
    self, DECOMPRESS_HEADROOM_BYTES, ERROR_COMPRESSION_NOT_BENEFICIAL,
    ERROR_OBJECT_NOT_EXTERNALLY_BACKED, ReadOnlyGuard, WOF_PROVIDER_FILE,
};

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
struct WofFileProviderBacking {
    wof: WOF_EXTERNAL_INFO,
    file: FILE_PROVIDER_EXTERNAL_INFO_V1,
}

/// Handle-pinned Windows Overlay Filter (`WOF`) compaction, decompression, and inspection backend.
#[derive(Debug, Clone)]
pub struct WofCompactionBackend {
    deny_list: SystemDenyList,
}

impl Default for WofCompactionBackend {
    fn default() -> Self {
        Self {
            deny_list: SystemDenyList::default_windows(),
        }
    }
}

impl WofCompactionBackend {
    pub fn new(deny_list: SystemDenyList) -> Self {
        Self { deny_list }
    }

    /// Inspect all eligible files under `dir` (read-only, pinned handles, no reparse traversal).
    pub fn inspect_dir(
        &self,
        dir: &VerbatimPath,
        cancel: &CancellationToken,
    ) -> Result<DirInspectReport, CompactionError> {
        let (approved_root, expected_volume, _cluster_size, effective_deny) =
            self.validate_target_dir(dir, false)?;
        let mut report = DirInspectReport {
            root: Some(approved_root.clone()),
            ..DirInspectReport::default()
        };
        let mut seen_files: HashSet<FileIdentity> = HashSet::new();

        let (files, dir_skips, cancelled) = collect_dir_files(
            &approved_root,
            expected_volume,
            &effective_deny,
            false,
            cancel,
        );
        report.cancelled = cancelled;
        for (reason, count) in dir_skips {
            *report.skipped.entry(reason).or_insert(0) += count;
        }

        for file_path in files {
            if cancel.is_cancelled() {
                report.cancelled = true;
                break;
            }
            match Self::inspect_file_scoped(
                &file_path,
                &approved_root,
                expected_volume,
                &effective_deny,
            ) {
                Ok((id, status)) => {
                    report.total_files = report.total_files.saturating_add(1);
                    if status.is_wof_compressed {
                        report.wof_compressed_files = report.wof_compressed_files.saturating_add(1);
                        if let Some(algo) = status.algorithm {
                            *report.by_algorithm.entry(algo).or_insert(0) += 1;
                        }
                    }
                    if seen_files.insert(id) {
                        report.logical_bytes =
                            report.logical_bytes.saturating_add(status.logical_bytes);
                        report.allocated_bytes = report
                            .allocated_bytes
                            .saturating_add(status.allocated_bytes);
                    }
                }
                Err(CompactionError::Skipped(reason)) => {
                    *report.skipped.entry(reason).or_insert(0) += 1;
                }
                Err(CompactionError::NotNtfs(_)) => {
                    *report
                        .skipped
                        .entry(SkipReason::VolumeBoundary)
                        .or_insert(0) += 1;
                }
                Err(CompactionError::Io(ref e)) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(_) => {
                    *report.skipped.entry(SkipReason::IoError).or_insert(0) += 1;
                }
            }
        }

        Ok(report)
    }

    /// Build an optional reusable Rayon thread pool for batch compaction/decompression calls.
    pub fn build_thread_pool(threads: Option<usize>) -> Result<Option<rayon::ThreadPool>, String> {
        let Some(n) = threads else {
            return Ok(None);
        };
        if n == 0 {
            return Ok(None);
        }
        rayon::ThreadPoolBuilder::new()
            .num_threads(n)
            .build()
            .map(Some)
            .map_err(|e| format!("failed to build thread pool with {n} threads: {e}"))
    }

    /// Compact all eligible files inside `dir` in parallel via pinned handles (`INV-06`, `INV-11`,
    /// `INV-12`).
    pub fn compact_dir(
        &self,
        dir: &VerbatimPath,
        algo: CompressionAlgorithm,
        recompress: bool,
        include_hardlinks: bool,
        threads: Option<usize>,
        cancel: &CancellationToken,
    ) -> Result<CompactionOutcome, CompactionError> {
        let pool = Self::build_thread_pool(threads).ok().flatten();
        self.compact_dir_in_pool(
            dir,
            algo,
            recompress,
            include_hardlinks,
            pool.as_ref(),
            cancel,
        )
    }

    /// Compact all eligible files inside `dir` reusing a caller-supplied Rayon thread pool.
    pub fn compact_dir_in_pool(
        &self,
        dir: &VerbatimPath,
        algo: CompressionAlgorithm,
        recompress: bool,
        include_hardlinks: bool,
        pool: Option<&rayon::ThreadPool>,
        cancel: &CancellationToken,
    ) -> Result<CompactionOutcome, CompactionError> {
        let (approved_root, expected_volume, cluster_size, effective_deny) =
            self.validate_target_dir(dir, true)?;
        let (files, dir_skips, cancelled) = collect_dir_files(
            &approved_root,
            expected_volume,
            &effective_deny,
            true,
            cancel,
        );

        let mut outcome = CompactionOutcome {
            path: Some(approved_root.clone()),
            skipped: dir_skips,
            cancelled,
            ..CompactionOutcome::default()
        };
        if cancelled {
            return Ok(outcome);
        }

        run_dir_file_batch(&files, pool, cancel, &mut outcome, |file_path, claimed| {
            Self::compact_file_scoped(
                file_path,
                &approved_root,
                expected_volume,
                cluster_size,
                algo,
                recompress,
                include_hardlinks,
                Some(claimed),
                &effective_deny,
            )
        });
        Ok(outcome)
    }

    /// Verify free disk space on each volume exceeds total estimated WOF expansion + 512 MiB
    /// (`INV-12`) across all `dirs` before starting decompression.
    pub fn check_decompress_headroom(
        &self,
        dirs: &[VerbatimPath],
        cancel: &CancellationToken,
    ) -> Result<(), CompactionError> {
        let mut seen_wof: HashSet<FileIdentity> = HashSet::new();
        let mut expansion_by_volume: BTreeMap<VolumeIdentity, (VerbatimPath, u64)> =
            BTreeMap::new();
        for dir in dirs {
            if cancel.is_cancelled() {
                return Ok(());
            }
            let (approved_root, expected_volume, cluster_size, effective_deny) =
                match self.validate_target_dir(dir, true) {
                    Ok(v) => v,
                    Err(CompactionError::Skipped(_) | CompactionError::NotNtfs(_)) => continue,
                    Err(CompactionError::Io(ref e)) if e.kind() == std::io::ErrorKind::NotFound => {
                        continue;
                    }
                    Err(err) => return Err(err),
                };
            let (files, _dir_skips, cancelled) = collect_dir_files(
                &approved_root,
                expected_volume,
                &effective_deny,
                true,
                cancel,
            );
            if cancelled || cancel.is_cancelled() {
                return Ok(());
            }

            let mut dir_expansion = 0u64;
            for file_path in files {
                if cancel.is_cancelled() {
                    return Ok(());
                }
                if let Ok((id, status)) = Self::inspect_file_scoped(
                    &file_path,
                    &approved_root,
                    expected_volume,
                    &effective_deny,
                ) && status.is_wof_compressed
                    && seen_wof.insert(id)
                {
                    // Sum expansion strictly over unique WOF-compressed files so uncompressed
                    // cluster slack or unrelated sparse files cannot skew headroom (`INV-12`).
                    let expanded = round_up_cluster(status.logical_bytes, cluster_size)
                        .saturating_sub(status.allocated_bytes);
                    dir_expansion = dir_expansion.saturating_add(expanded);
                }
            }

            // Group by `VolumeIdentity` so `subst` aliases, folder mount points, and
            // multi-mounted volumes share accurate headroom (`INV-12`).
            expansion_by_volume
                .entry(expected_volume)
                .and_modify(|(_, sum)| *sum = sum.saturating_add(dir_expansion))
                .or_insert_with(|| (approved_root.clone(), dir_expansion));
        }

        if cancel.is_cancelled() {
            return Ok(());
        }
        for (_vol, (sample_path, expansion)) in expansion_by_volume {
            let required = expansion.saturating_add(DECOMPRESS_HEADROOM_BYTES);
            let available = win32_fs::query_free_disk_bytes(&sample_path).map_err(|code| {
                CompactionError::Io(std::io::Error::from_raw_os_error(code.cast_signed()))
            })?;
            if available <= required {
                return Err(CompactionError::InsufficientDiskSpace {
                    required,
                    available,
                });
            }
        }
        Ok(())
    }

    /// Decompress all WOF-compressed files inside `dir` after verifying free disk headroom
    /// (`INV-12`).
    pub fn decompress_dir(
        &self,
        dir: &VerbatimPath,
        threads: Option<usize>,
        cancel: &CancellationToken,
    ) -> Result<CompactionOutcome, CompactionError> {
        self.check_decompress_headroom(std::slice::from_ref(dir), cancel)?;
        self.decompress_dir_after_headroom_check(dir, threads, cancel)
    }

    /// Decompress all WOF-compressed files inside `dir` assuming the caller has already run
    /// [`Self::check_decompress_headroom`] across the target batch (`INV-12`).
    pub fn decompress_dir_after_headroom_check(
        &self,
        dir: &VerbatimPath,
        threads: Option<usize>,
        cancel: &CancellationToken,
    ) -> Result<CompactionOutcome, CompactionError> {
        let pool = Self::build_thread_pool(threads).ok().flatten();
        self.decompress_dir_after_headroom_check_in_pool(dir, pool.as_ref(), cancel)
    }

    /// Decompress all WOF-compressed files inside `dir` reusing a caller-supplied Rayon pool,
    /// assuming the caller has already run [`Self::check_decompress_headroom`] (`INV-12`).
    pub fn decompress_dir_after_headroom_check_in_pool(
        &self,
        dir: &VerbatimPath,
        pool: Option<&rayon::ThreadPool>,
        cancel: &CancellationToken,
    ) -> Result<CompactionOutcome, CompactionError> {
        let (approved_root, expected_volume, _cluster_size, effective_deny) =
            self.validate_target_dir(dir, true)?;
        let (files, dir_skips, cancelled) = collect_dir_files(
            &approved_root,
            expected_volume,
            &effective_deny,
            true,
            cancel,
        );

        let mut outcome = CompactionOutcome {
            path: Some(approved_root.clone()),
            skipped: dir_skips,
            cancelled,
            ..CompactionOutcome::default()
        };
        if cancelled {
            return Ok(outcome);
        }

        run_dir_file_batch(&files, pool, cancel, &mut outcome, |file_path, claimed| {
            Self::decompress_file_scoped(
                file_path,
                &approved_root,
                expected_volume,
                Some(claimed),
                &effective_deny,
            )
        });
        Ok(outcome)
    }

    fn validate_target_dir(
        &self,
        dir: &VerbatimPath,
        for_mutation: bool,
    ) -> Result<
        (
            VerbatimPath,
            VolumeIdentity,
            u64,
            std::borrow::Cow<'_, SystemDenyList>,
        ),
        CompactionError,
    > {
        let pre_deny = win32_fs::effective_deny_list(&self.deny_list, &[dir]);
        if for_mutation {
            if pre_deny.is_forbidden_artifact_root(dir) {
                return Err(CompactionError::Skipped(SkipReason::DeniedSystemPath));
            }
            if pre_deny.is_self_excluded(dir) {
                return Err(CompactionError::Skipped(SkipReason::SelfExcluded));
            }
        } else if pre_deny.is_denied(dir) {
            return Err(CompactionError::Skipped(SkipReason::DeniedSystemPath));
        }
        let handle = win32_fs::open_pinned(
            dir,
            FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            true,
        )
        .map_err(code_to_compaction_err)?;
        let attr_tag = win32_fs::query_attr_tag(&handle).map_err(code_to_compaction_err)?;
        if win32_fs::is_cloud_placeholder(attr_tag.FileAttributes)
            || (win32_fs::is_reparse_point(attr_tag.FileAttributes)
                && win32_fs::is_cloud_tag(attr_tag.ReparseTag))
        {
            return Err(CompactionError::Skipped(SkipReason::CloudPlaceholder));
        }
        if win32_fs::is_reparse_point(attr_tag.FileAttributes) {
            return Err(CompactionError::Skipped(SkipReason::ReparsePoint));
        }
        if !win32_fs::is_dir(attr_tag.FileAttributes) {
            return Err(CompactionError::Skipped(SkipReason::IoError));
        }
        let final_path = win32_fs::final_path_by_handle(&handle).map_err(code_to_compaction_err)?;
        if !win32_fs::verify_no_ancestor_reparse(dir, &final_path)
            .map_err(code_to_compaction_err)?
        {
            return Err(CompactionError::Skipped(SkipReason::ReparsePoint));
        }
        let effective_deny = win32_fs::effective_deny_list(&self.deny_list, &[dir, &final_path]);
        if for_mutation {
            if effective_deny.is_forbidden_artifact_root(&final_path) {
                return Err(CompactionError::Skipped(SkipReason::DeniedSystemPath));
            }
            if effective_deny.is_self_excluded(&final_path) {
                return Err(CompactionError::Skipped(SkipReason::SelfExcluded));
            }
        } else if effective_deny.is_denied(&final_path) {
            return Err(CompactionError::Skipped(SkipReason::DeniedSystemPath));
        }
        let fs_name = win32_fs::query_volume_fs_name(&handle).map_err(code_to_compaction_err)?;
        if !fs_name.eq_ignore_ascii_case("NTFS") {
            return Err(CompactionError::NotNtfs(fs_name));
        }
        let id = win32_fs::query_file_id(&handle).map_err(code_to_compaction_err)?;
        let cluster_size = win32_fs::query_cluster_size(&final_path);
        Ok((final_path, id.volume, cluster_size, effective_deny))
    }

    fn inspect_file_scoped(
        path: &VerbatimPath,
        approved_root: &VerbatimPath,
        expected_volume: VolumeIdentity,
        deny_list: &SystemDenyList,
    ) -> Result<(FileIdentity, FileCompactionStatus), CompactionError> {
        let ValidatedFileAttr {
            handle, attrs, id, ..
        } = open_validated_file_attr_handle(
            path,
            approved_root,
            expected_volume,
            deny_list,
            false,
        )?;

        let (logical_bytes, allocated_bytes) =
            win32_fs::physical_size_on_handle(&handle, attrs).map_err(code_to_compaction_err)?;
        let backing = fsctl_get_external_backing(&handle).map_err(code_to_compaction_err)?;
        let (is_wof_compressed, algorithm) = match backing {
            Some((WOF_PROVIDER_FILE, algo)) => (true, algo),
            _ => (false, None),
        };

        Ok((
            id,
            FileCompactionStatus {
                is_wof_compressed,
                algorithm,
                logical_bytes,
                allocated_bytes,
            },
        ))
    }

    #[allow(clippy::too_many_arguments)]
    fn compact_file_scoped(
        path: &VerbatimPath,
        approved_root: &VerbatimPath,
        expected_volume: VolumeIdentity,
        cluster_size: u64,
        algo: CompressionAlgorithm,
        recompress: bool,
        include_hardlinks: bool,
        claimed: Option<&Mutex<HashSet<FileIdentity>>>,
        deny_list: &SystemDenyList,
    ) -> Result<Option<(FileIdentity, u64, u64)>, CompactionError> {
        // Step 1: open attribute handle read-only to validate invariants without triggering
        // write/sharing errors on files we are going to skip anyway.
        let ValidatedFileAttr {
            handle: attr_handle,
            attrs,
            final_path,
            id,
        } = open_validated_file_attr_handle(path, approved_root, expected_volume, deny_list, true)?;

        // Short-circuit hardlinks already claimed/compacted in this batch before reading backing
        // so parallel workers never emit a spurious `AlreadyCompacted` skip (`INV-08`).
        if is_claimed(claimed, id) {
            return Ok(None);
        }

        // Check existing WOF backing BEFORE `FILE_ATTRIBUTE_SPARSE_FILE` because WOF files set
        // the sparse attribute internally.
        let backing = fsctl_get_external_backing(&attr_handle).map_err(code_to_compaction_err)?;
        let (already_wof, prev_algo) = match backing {
            Some((WOF_PROVIDER_FILE, cur_algo)) => {
                if cur_algo == Some(algo) || !recompress {
                    // Re-check `claimed` in case a sibling hardlink finished compacting between
                    // the pre-check above and `fsctl_get_external_backing` (`INV-08`).
                    if is_claimed(claimed, id) {
                        return Ok(None);
                    }
                    return Err(CompactionError::Skipped(SkipReason::AlreadyCompacted));
                }
                (true, cur_algo)
            }
            Some(_) => return Err(CompactionError::Skipped(SkipReason::ReparsePoint)),
            None => (false, None),
        };

        if win32_fs::is_encrypted(attrs) {
            return Err(CompactionError::Skipped(SkipReason::Encrypted));
        }
        if !already_wof && win32_fs::is_sparse(attrs) {
            // Re-check `claimed` in case a sibling hardlink cleared WOF backing mid-recompress
            // while this worker still holds stale `FILE_ATTRIBUTE_SPARSE_FILE` (`INV-08`).
            if is_claimed(claimed, id) {
                return Ok(None);
            }
            return Err(CompactionError::Skipped(SkipReason::Sparse));
        }
        if win32_fs::is_ntfs_compressed(attrs) {
            return Err(CompactionError::Skipped(SkipReason::NtfsCompressed));
        }
        if win32_fs::is_system_attr(attrs) {
            return Err(CompactionError::Skipped(SkipReason::SystemAttribute));
        }

        let std_info =
            win32_fs::query_standard_info(&attr_handle).map_err(code_to_compaction_err)?;
        let logical_bytes = u64::try_from(std_info.EndOfFile).unwrap_or(0);
        if logical_bytes < cluster_size {
            return Err(CompactionError::Skipped(SkipReason::TooSmall));
        }
        if std_info.NumberOfLinks > 1 && !include_hardlinks {
            return Err(CompactionError::Skipped(SkipReason::HardlinkSkipped));
        }
        if win32_fs::has_non_wof_ads(&attr_handle).map_err(code_to_compaction_err)? {
            return Err(CompactionError::Skipped(SkipReason::AlternateDataStream));
        }

        if let Some(claimed_set) = claimed {
            let mut guard = claimed_set
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if !guard.insert(id) {
                return Ok(None);
            }
        }

        let (_before_log, before_alloc) = win32_fs::physical_size_on_handle(&attr_handle, attrs)
            .map_err(code_to_compaction_err)?;
        drop(attr_handle);

        // Step 2: lazily open a write-attributes handle only if READONLY is set, re-verifying
        // `INV-06`. Declare `ro_handle`, then `_ro_guard`, then `mut_handle` so `mut_handle`
        // drops before `_ro_guard` restores READONLY with `-1` timestamps.
        let ro_handle = open_ro_handle_if_needed(&final_path, id, approved_root, deny_list, attrs)?;
        let _ro_guard = ro_handle
            .as_ref()
            .map(|(rh, live_attrs)| ReadOnlyGuard::clear_if_readonly(rh, *live_attrs))
            .transpose()
            .map_err(code_to_compaction_err)?;

        // Step 3: open mutation handle with `FILE_SHARE_READ` (`INV-11`) and re-verify INV-06.
        let mut_handle =
            Self::open_validated_mut_handle(&final_path, id, approved_root, deny_list)?;

        if already_wof {
            fsctl_delete_external_backing(&mut_handle).map_err(code_to_compaction_err)?;
        }
        if let Err(code) = fsctl_set_external_backing(&mut_handle, algo) {
            if code == ERROR_COMPRESSION_NOT_BENEFICIAL {
                if already_wof {
                    let restored = prev_algo
                        .is_some_and(|prev| fsctl_set_external_backing(&mut_handle, prev).is_ok());
                    if !restored {
                        let post_attrs = win32_fs::query_attr_tag(&mut_handle)
                            .map_or(attrs, |t| t.FileAttributes);
                        let (_after_log, after_alloc) =
                            win32_fs::physical_size_on_handle(&mut_handle, post_attrs)
                                .unwrap_or((logical_bytes, before_alloc));
                        drop(mut_handle);
                        return Ok(Some((id, before_alloc, after_alloc)));
                    }
                }
                return Err(CompactionError::Skipped(SkipReason::NotBeneficial));
            }
            if already_wof && let Some(prev) = prev_algo {
                let _ = fsctl_set_external_backing(&mut_handle, prev);
            }
            return Err(code_to_compaction_err(code));
        }

        let post_attrs = win32_fs::query_attr_tag(&mut_handle).map_or(attrs, |t| t.FileAttributes);
        let (_after_log, after_alloc) = win32_fs::physical_size_on_handle(&mut_handle, post_attrs)
            .unwrap_or((logical_bytes, before_alloc));

        // Drop `mut_handle` BEFORE `_ro_guard` drops so READONLY is restored cleanly.
        drop(mut_handle);
        Ok(Some((id, before_alloc, after_alloc)))
    }

    fn decompress_file_scoped(
        path: &VerbatimPath,
        approved_root: &VerbatimPath,
        expected_volume: VolumeIdentity,
        claimed: Option<&Mutex<HashSet<FileIdentity>>>,
        deny_list: &SystemDenyList,
    ) -> Result<Option<(FileIdentity, u64, u64)>, CompactionError> {
        let ValidatedFileAttr {
            handle: attr_handle,
            attrs,
            final_path,
            id,
        } = open_validated_file_attr_handle(path, approved_root, expected_volume, deny_list, true)?;

        let backing = fsctl_get_external_backing(&attr_handle).map_err(code_to_compaction_err)?;
        if !matches!(backing, Some((WOF_PROVIDER_FILE, _))) {
            return Ok(None);
        }
        if win32_fs::is_system_attr(attrs) {
            return Err(CompactionError::Skipped(SkipReason::SystemAttribute));
        }

        if let Some(claimed_set) = claimed {
            let mut guard = claimed_set
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if !guard.insert(id) {
                return Ok(None);
            }
        }

        let (_before_log, before_alloc) = win32_fs::physical_size_on_handle(&attr_handle, attrs)
            .map_err(code_to_compaction_err)?;
        drop(attr_handle);

        let ro_handle = open_ro_handle_if_needed(&final_path, id, approved_root, deny_list, attrs)?;
        let _ro_guard = ro_handle
            .as_ref()
            .map(|(rh, live_attrs)| ReadOnlyGuard::clear_if_readonly(rh, *live_attrs))
            .transpose()
            .map_err(code_to_compaction_err)?;

        let mut_handle =
            Self::open_validated_mut_handle(&final_path, id, approved_root, deny_list)?;

        fsctl_delete_external_backing(&mut_handle).map_err(code_to_compaction_err)?;

        let post_attrs = win32_fs::query_attr_tag(&mut_handle).map_or(attrs, |t| t.FileAttributes);
        let (_after_log, after_alloc) = win32_fs::physical_size_on_handle(&mut_handle, post_attrs)
            .unwrap_or((before_alloc, before_alloc));

        drop(mut_handle);
        Ok(Some((id, before_alloc, after_alloc)))
    }

    fn open_validated_mut_handle(
        final_path: &VerbatimPath,
        expected_id: FileIdentity,
        approved_root: &VerbatimPath,
        deny_list: &SystemDenyList,
    ) -> Result<OwnedHandle, CompactionError> {
        let mut_handle = win32_fs::open_pinned(
            final_path,
            FILE_READ_DATA | FILE_WRITE_DATA | FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES,
            FILE_SHARE_READ,
            false,
        )
        .map_err(code_to_compaction_err)?;
        let _ = validate_reopened_handle(&mut_handle, expected_id, approved_root, deny_list)?;
        Ok(mut_handle)
    }
}

struct ValidatedFileAttr {
    handle: OwnedHandle,
    attrs: u32,
    final_path: VerbatimPath,
    id: FileIdentity,
}

fn open_validated_file_attr_handle(
    path: &VerbatimPath,
    approved_root: &VerbatimPath,
    expected_volume: VolumeIdentity,
    deny_list: &SystemDenyList,
    enforce_self_exclusion: bool,
) -> Result<ValidatedFileAttr, CompactionError> {
    let handle = win32_fs::open_pinned(
        path,
        FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        false,
    )
    .map_err(code_to_compaction_err)?;

    let attr_tag = win32_fs::query_attr_tag(&handle).map_err(code_to_compaction_err)?;
    let attrs = attr_tag.FileAttributes;
    validate_file_attrs(attrs, attr_tag.ReparseTag)?;

    let final_path = win32_fs::final_path_by_handle(&handle).map_err(code_to_compaction_err)?;
    if deny_list.is_denied(&final_path) {
        return Err(CompactionError::Skipped(SkipReason::DeniedSystemPath));
    }
    if enforce_self_exclusion && deny_list.is_self_excluded(&final_path) {
        return Err(CompactionError::Skipped(SkipReason::SelfExcluded));
    }
    if !final_path.starts_with_component_ci(approved_root) {
        return Err(CompactionError::Skipped(SkipReason::ReparsePoint));
    }

    let id = win32_fs::query_file_id(&handle).map_err(code_to_compaction_err)?;
    if id.volume != expected_volume {
        return Err(CompactionError::Skipped(SkipReason::VolumeBoundary));
    }

    let fs_name = win32_fs::query_volume_fs_name(&handle).map_err(code_to_compaction_err)?;
    if !fs_name.eq_ignore_ascii_case("NTFS") {
        return Err(CompactionError::NotNtfs(fs_name));
    }

    Ok(ValidatedFileAttr {
        handle,
        attrs,
        final_path,
        id,
    })
}

fn validate_reopened_handle(
    handle: &OwnedHandle,
    expected_id: FileIdentity,
    approved_root: &VerbatimPath,
    deny_list: &SystemDenyList,
) -> Result<u32, CompactionError> {
    let actual_id = win32_fs::query_file_id(handle).map_err(code_to_compaction_err)?;
    if actual_id != expected_id {
        return Err(CompactionError::Skipped(SkipReason::ReparsePoint));
    }
    let attr_tag = win32_fs::query_attr_tag(handle).map_err(code_to_compaction_err)?;
    validate_file_attrs(attr_tag.FileAttributes, attr_tag.ReparseTag)?;
    if win32_fs::is_system_attr(attr_tag.FileAttributes) {
        return Err(CompactionError::Skipped(SkipReason::SystemAttribute));
    }
    let final_path = win32_fs::final_path_by_handle(handle).map_err(code_to_compaction_err)?;
    if deny_list.is_denied(&final_path) {
        return Err(CompactionError::Skipped(SkipReason::DeniedSystemPath));
    }
    if deny_list.is_self_excluded(&final_path) {
        return Err(CompactionError::Skipped(SkipReason::SelfExcluded));
    }
    if !final_path.starts_with_component_ci(approved_root) {
        return Err(CompactionError::Skipped(SkipReason::ReparsePoint));
    }
    Ok(attr_tag.FileAttributes)
}

fn run_dir_file_batch(
    files: &[VerbatimPath],
    pool: Option<&rayon::ThreadPool>,
    cancel: &CancellationToken,
    outcome: &mut CompactionOutcome,
    op: impl Fn(
        &VerbatimPath,
        &Mutex<HashSet<FileIdentity>>,
    ) -> Result<Option<(FileIdentity, u64, u64)>, CompactionError>
    + Sync,
) {
    let claimed: Mutex<HashSet<FileIdentity>> = Mutex::new(HashSet::new());
    let shared = Mutex::new(DirBatchAcc::default());
    run_in_pool(pool, || {
        files.par_iter().for_each(|file_path| {
            if cancel.is_cancelled() {
                return;
            }
            let res = op(file_path, &claimed);
            let mut acc = shared
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            acc.files_processed = acc.files_processed.saturating_add(1);
            match res {
                Ok(Some((id, before, after))) => {
                    acc.files_modified = acc.files_modified.saturating_add(1);
                    if acc.seen.insert(id) {
                        acc.bytes_before = acc.bytes_before.saturating_add(before);
                        acc.bytes_after = acc.bytes_after.saturating_add(after);
                    }
                }
                Ok(None) => {}
                Err(CompactionError::Skipped(reason)) => {
                    *acc.skipped.entry(reason).or_insert(0) += 1;
                }
                Err(CompactionError::NotNtfs(_)) => {
                    *acc.skipped.entry(SkipReason::VolumeBoundary).or_insert(0) += 1;
                }
                Err(CompactionError::Io(ref e)) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(_) => {
                    *acc.skipped.entry(SkipReason::IoError).or_insert(0) += 1;
                }
            }
        });
    });

    let final_acc = shared
        .into_inner()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    outcome.files_processed = final_acc.files_processed;
    outcome.files_modified = final_acc.files_modified;
    outcome.bytes_before = final_acc.bytes_before;
    outcome.bytes_after = final_acc.bytes_after;
    for (reason, count) in final_acc.skipped {
        *outcome.skipped.entry(reason).or_insert(0) += count;
    }
    outcome.cancelled = cancel.is_cancelled();
}

impl CompactionInspector for WofCompactionBackend {
    fn inspect(&self, path: &VerbatimPath) -> Result<FileCompactionStatus, CompactionError> {
        let Some(parent) = path.parent() else {
            return Err(CompactionError::Skipped(SkipReason::DeniedSystemPath));
        };
        let (approved_parent, expected_volume, _, effective_deny) =
            self.validate_target_dir(&parent, false)?;
        let (_id, status) =
            Self::inspect_file_scoped(path, &approved_parent, expected_volume, &effective_deny)?;
        Ok(status)
    }
}

impl CompactionBackend for WofCompactionBackend {
    fn compact(
        &self,
        path: &VerbatimPath,
        algo: CompressionAlgorithm,
        recompress: bool,
        include_hardlinks: bool,
    ) -> Result<FileCompactionStatus, CompactionError> {
        let Some(parent) = path.parent() else {
            return Err(CompactionError::Skipped(SkipReason::DeniedSystemPath));
        };
        let (approved_parent, expected_volume, cluster_size, effective_deny) =
            self.validate_target_dir(&parent, true)?;
        Self::compact_file_scoped(
            path,
            &approved_parent,
            expected_volume,
            cluster_size,
            algo,
            recompress,
            include_hardlinks,
            None,
            &effective_deny,
        )?;
        self.inspect(path)
    }

    fn decompress(&self, path: &VerbatimPath) -> Result<FileCompactionStatus, CompactionError> {
        let Some(parent) = path.parent() else {
            return Err(CompactionError::Skipped(SkipReason::DeniedSystemPath));
        };
        let (approved_parent, expected_volume, cluster_size, effective_deny) =
            self.validate_target_dir(&parent, true)?;
        let (_id, status) =
            Self::inspect_file_scoped(path, &approved_parent, expected_volume, &effective_deny)?;
        if status.is_wof_compressed {
            let expanded = round_up_cluster(status.logical_bytes, cluster_size)
                .saturating_sub(status.allocated_bytes);
            let required = expanded.saturating_add(DECOMPRESS_HEADROOM_BYTES);
            let available = win32_fs::query_free_disk_bytes(&approved_parent).map_err(|code| {
                CompactionError::Io(std::io::Error::from_raw_os_error(code.cast_signed()))
            })?;
            if available <= required {
                return Err(CompactionError::InsufficientDiskSpace {
                    required,
                    available,
                });
            }
        }
        Self::decompress_file_scoped(
            path,
            &approved_parent,
            expected_volume,
            None,
            &effective_deny,
        )?;
        self.inspect(path)
    }
}

#[derive(Default)]
struct DirBatchAcc {
    files_processed: u64,
    files_modified: u64,
    bytes_before: u64,
    bytes_after: u64,
    skipped: BTreeMap<SkipReason, u64>,
    seen: HashSet<FileIdentity>,
}

fn validate_file_attrs(attrs: u32, reparse_tag: u32) -> Result<(), CompactionError> {
    if win32_fs::is_cloud_placeholder(attrs)
        || (win32_fs::is_reparse_point(attrs) && win32_fs::is_cloud_tag(reparse_tag))
    {
        return Err(CompactionError::Skipped(SkipReason::CloudPlaceholder));
    }
    if win32_fs::is_dir(attrs)
        || (win32_fs::is_reparse_point(attrs) && !win32_fs::is_wof_tag(reparse_tag))
    {
        return Err(CompactionError::Skipped(SkipReason::ReparsePoint));
    }
    Ok(())
}

fn collect_dir_files(
    root: &VerbatimPath,
    expected_volume: VolumeIdentity,
    deny_list: &SystemDenyList,
    enforce_self_exclusion: bool,
    cancel: &CancellationToken,
) -> (Vec<VerbatimPath>, BTreeMap<SkipReason, u64>, bool) {
    let mut files = Vec::new();
    let mut skipped: BTreeMap<SkipReason, u64> = BTreeMap::new();
    let mut stack = vec![root.clone()];

    while let Some(cur) = stack.pop() {
        if cancel.is_cancelled() {
            return (files, skipped, true);
        }
        let scan_dir = if cur.eq_ci(root) {
            cur
        } else {
            match win32_fs::validate_sub_dir(
                &cur,
                root,
                expected_volume,
                deny_list,
                enforce_self_exclusion,
            ) {
                Ok(verified) => verified,
                Err(Some(reason)) => {
                    *skipped.entry(reason).or_insert(0) += 1;
                    continue;
                }
                Err(None) => continue,
            }
        };
        let entries = match win32_fs::read_dir_entries(&scan_dir) {
            Ok(e) => e,
            Err(code) => {
                if let Some(reason) = win32_fs::map_win32_code_to_skip(code) {
                    *skipped.entry(reason).or_insert(0) += 1;
                }
                continue;
            }
        };
        for entry in entries {
            if cancel.is_cancelled() {
                return (files, skipped, true);
            }
            if win32_fs::is_dir(entry.attributes) {
                if win32_fs::is_cloud_placeholder(entry.attributes)
                    || (win32_fs::is_reparse_point(entry.attributes)
                        && win32_fs::is_cloud_tag(entry.reparse_tag))
                {
                    *skipped.entry(SkipReason::CloudPlaceholder).or_insert(0) += 1;
                    continue;
                }
                if win32_fs::is_reparse_point(entry.attributes) {
                    *skipped.entry(SkipReason::ReparsePoint).or_insert(0) += 1;
                    continue;
                }
                if let Ok(sub) = scan_dir.join_segment(&entry.name) {
                    if deny_list.is_denied(&sub) {
                        *skipped.entry(SkipReason::DeniedSystemPath).or_insert(0) += 1;
                    } else {
                        stack.push(sub);
                    }
                }
                continue;
            }
            if win32_fs::is_cloud_placeholder(entry.attributes)
                || (win32_fs::is_reparse_point(entry.attributes)
                    && win32_fs::is_cloud_tag(entry.reparse_tag))
            {
                *skipped.entry(SkipReason::CloudPlaceholder).or_insert(0) += 1;
                continue;
            }
            if win32_fs::is_reparse_point(entry.attributes)
                && !win32_fs::is_wof_tag(entry.reparse_tag)
            {
                *skipped.entry(SkipReason::ReparsePoint).or_insert(0) += 1;
                continue;
            }
            if let Ok(fp) = scan_dir.join_segment(&entry.name) {
                files.push(fp);
            }
        }
    }

    (files, skipped, cancel.is_cancelled())
}

fn round_up_cluster(bytes: u64, cluster_size: u64) -> u64 {
    if bytes == 0 || cluster_size == 0 {
        return bytes;
    }
    let rem = bytes % cluster_size;
    if rem == 0 {
        bytes
    } else {
        bytes.saturating_add(cluster_size - rem)
    }
}

fn run_in_pool(pool: Option<&rayon::ThreadPool>, f: impl FnOnce() + Send) {
    if let Some(p) = pool {
        p.install(f);
        return;
    }
    f();
}

fn fsctl_get_external_backing(
    handle: &OwnedHandle,
) -> Result<Option<(u32, Option<CompressionAlgorithm>)>, u32> {
    let mut out_buf = [0u8; 64];
    let mut bytes_returned = 0u32;
    let out_len = u32::try_from(out_buf.len()).unwrap_or(0);
    #[allow(unsafe_code)]
    // SAFETY: `handle` is live; `out_buf` is writable stack storage for `out_len` bytes.
    let res = unsafe {
        DeviceIoControl(
            HANDLE(handle.as_raw_handle()),
            FSCTL_GET_EXTERNAL_BACKING,
            None,
            0,
            Some(out_buf.as_mut_ptr().cast::<c_void>()),
            out_len,
            Some(&raw mut bytes_returned),
            None,
        )
    };
    match res {
        Ok(()) => {
            let returned = bytes_returned as usize;
            let wof_size = size_of::<WOF_EXTERNAL_INFO>();
            if returned < wof_size {
                return Ok(None);
            }
            let Some(wof_bytes) = out_buf.get(..wof_size) else {
                return Ok(None);
            };
            #[allow(unsafe_code)]
            // SAFETY: `wof_bytes` holds `size_of::<WOF_EXTERNAL_INFO>()` initialized bytes.
            let wof: WOF_EXTERNAL_INFO =
                unsafe { std::ptr::read_unaligned(wof_bytes.as_ptr().cast()) };
            if wof.Provider != WOF_PROVIDER_FILE {
                return Ok(Some((wof.Provider, None)));
            }
            let v0_size = size_of::<FILE_PROVIDER_EXTERNAL_INFO_V0>();
            let algo = if returned >= wof_size + v0_size {
                out_buf.get(wof_size..wof_size + v0_size).and_then(|s| {
                    #[allow(unsafe_code)]
                    // SAFETY: `s` holds `size_of::<FILE_PROVIDER_EXTERNAL_INFO_V0>()` bytes.
                    let info: FILE_PROVIDER_EXTERNAL_INFO_V0 =
                        unsafe { std::ptr::read_unaligned(s.as_ptr().cast()) };
                    win32_fs::wof_code_to_algo(info.Algorithm)
                })
            } else {
                None
            };
            Ok(Some((WOF_PROVIDER_FILE, algo)))
        }
        Err(err) => {
            let code = win32_fs::win32_code_from_err(&err);
            if code == ERROR_OBJECT_NOT_EXTERNALLY_BACKED
                || code == ERROR_INVALID_FUNCTION.0
                || code == ERROR_NOT_SUPPORTED.0
            {
                Ok(None)
            } else {
                Err(code)
            }
        }
    }
}

fn fsctl_set_external_backing(handle: &OwnedHandle, algo: CompressionAlgorithm) -> Result<(), u32> {
    let mut backing = WofFileProviderBacking {
        wof: WOF_EXTERNAL_INFO {
            Version: WOF_CURRENT_VERSION,
            Provider: WOF_PROVIDER_FILE,
        },
        file: FILE_PROVIDER_EXTERNAL_INFO_V1 {
            Version: FILE_PROVIDER_CURRENT_VERSION,
            Algorithm: win32_fs::algo_to_wof_code(algo),
            Flags: 0,
        },
    };
    let in_size = u32::try_from(size_of::<WofFileProviderBacking>()).unwrap_or(0);
    let mut bytes_returned = 0u32;
    #[allow(unsafe_code)]
    // SAFETY: `handle` is live; `backing` is a fully initialized `#[repr(C)]` struct.
    unsafe {
        DeviceIoControl(
            HANDLE(handle.as_raw_handle()),
            FSCTL_SET_EXTERNAL_BACKING,
            Some(std::ptr::from_mut(&mut backing).cast::<c_void>()),
            in_size,
            None,
            0,
            Some(&raw mut bytes_returned),
            None,
        )
    }
    .map_err(|e| win32_fs::win32_code_from_err(&e))
}

fn fsctl_delete_external_backing(handle: &OwnedHandle) -> Result<(), u32> {
    let mut bytes_returned = 0u32;
    #[allow(unsafe_code)]
    // SAFETY: `handle` is live; `FSCTL_DELETE_EXTERNAL_BACKING` takes no input/output buffers.
    let res = unsafe {
        DeviceIoControl(
            HANDLE(handle.as_raw_handle()),
            FSCTL_DELETE_EXTERNAL_BACKING,
            None,
            0,
            None,
            0,
            Some(&raw mut bytes_returned),
            None,
        )
    };
    match res {
        Ok(()) => Ok(()),
        Err(err) => {
            let code = win32_fs::win32_code_from_err(&err);
            if code == ERROR_OBJECT_NOT_EXTERNALLY_BACKED {
                Ok(())
            } else {
                Err(code)
            }
        }
    }
}

fn open_ro_handle_if_needed(
    final_path: &VerbatimPath,
    expected_id: FileIdentity,
    approved_root: &VerbatimPath,
    deny_list: &SystemDenyList,
    attrs: u32,
) -> Result<Option<(OwnedHandle, u32)>, CompactionError> {
    if attrs & FILE_ATTRIBUTE_READONLY.0 == 0 {
        return Ok(None);
    }
    let h = win32_fs::open_pinned(
        final_path,
        FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        false,
    )
    .map_err(code_to_compaction_err)?;
    let live_attrs = validate_reopened_handle(&h, expected_id, approved_root, deny_list)?;
    Ok(Some((h, live_attrs)))
}

fn is_claimed(claimed: Option<&Mutex<HashSet<FileIdentity>>>, id: FileIdentity) -> bool {
    claimed.is_some_and(|c| {
        c.lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains(&id)
    })
}

fn code_to_compaction_err(code: u32) -> CompactionError {
    match win32_fs::map_win32_code_to_skip(code) {
        Some(reason) => CompactionError::Skipped(reason),
        None => CompactionError::Io(std::io::Error::from_raw_os_error(code.cast_signed())),
    }
}
