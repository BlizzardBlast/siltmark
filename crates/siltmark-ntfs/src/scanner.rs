use std::collections::{BTreeMap, HashSet};
use std::sync::Mutex;
use std::time::SystemTime;

use rayon::scope;
use siltmark_core::{
    ActivityReader, ActivityRecord, ActivitySource, ArtifactGroup, ArtifactMatch,
    CancellationToken, CanonicalRootInfo, DetectorRegistry, DirContext, DormancyScorer,
    FileIdentity, HardlinkLedger, ProgressEvent, ProgressSink, ScanError, ScanRequest,
    ScanSnapshot, SizeMetrics, SkipReason, SystemDenyList, VerbatimPath, VolumeIdentity,
    VolumeScanner, rollup_outer_wins,
};

use crate::win32;

type SharedFileEntry = (FileIdentity, u64, u64);

/// Unprivileged parallel directory scanner built on `rayon::scope` + Win32 `FindFirstFileExW`
/// (`FindExInfoBasic`, `FIND_FIRST_EX_LARGE_FETCH`).
#[derive(Debug, Default, Clone, Copy)]
pub struct WalkDirScanner;

#[derive(Default)]
struct SharedScanState {
    matches: Vec<ArtifactMatch>,
    artifact_mtimes: BTreeMap<VerbatimPath, SystemTime>,
    shared_files_by_artifact: BTreeMap<VerbatimPath, Vec<SharedFileEntry>>,
    skipped: BTreeMap<SkipReason, u64>,
    warnings: Vec<String>,
}

impl SharedScanState {
    fn record_skip(&mut self, reason: SkipReason) {
        *self.skipped.entry(reason).or_insert(0) += 1;
    }

    fn record_warning(&mut self, msg: String) {
        self.warnings.push(msg);
    }

    fn record_read_dir_error(&mut self, err: &ScanError) {
        let skip = match err {
            ScanError::ReadDir { source, .. } => win32::map_io_error_to_skip(source),
            _ => Some(SkipReason::IoError),
        };
        if let Some(reason) = skip {
            self.record_skip(reason);
            self.record_warning(err.to_string());
        }
    }
}

impl VolumeScanner for WalkDirScanner {
    fn scan(
        &self,
        request: &ScanRequest,
        detectors: &DetectorRegistry,
        deny_list: &SystemDenyList,
        activity_reader: &dyn ActivityReader,
        cancel: &CancellationToken,
        progress: &dyn ProgressSink,
    ) -> Result<ScanSnapshot, ScanError> {
        let mut raw_roots = Vec::with_capacity(request.roots.len());
        for raw_root in &request.roots {
            let info = win32::canonicalize_dir_root(raw_root)?;
            if deny_list.is_denied(&info.path) {
                return Err(ScanError::DeniedRoot {
                    path: raw_root.clone(),
                });
            }
            raw_roots.push(info);
        }

        // Deduplicate and collapse overlapping CLI roots (shallowest wins).
        raw_roots.sort_by(|a, b| {
            a.path
                .depth()
                .cmp(&b.path.depth())
                .then_with(|| a.path.cmp(&b.path))
        });
        let mut canonical_roots: Vec<CanonicalRootInfo> = Vec::with_capacity(raw_roots.len());
        for root in raw_roots {
            let covered = canonical_roots
                .iter()
                .any(|existing| root.path.starts_with_component_ci(&existing.path));
            if !covered {
                canonical_roots.push(root);
            }
        }

        let state = Mutex::new(SharedScanState::default());

        scope(|s| {
            for root_info in &canonical_roots {
                if cancel.is_cancelled() {
                    break;
                }
                progress.emit(ProgressEvent::ScanningRoot {
                    root: root_info.path.clone(),
                });

                // Support passing an artifact directory directly (e.g. `siltmark scan ./target`).
                if try_handle_direct_artifact_root(
                    root_info, detectors, deny_list, cancel, progress, &state,
                ) {
                    continue;
                }

                let root_path = root_info.path.clone();
                let volume = root_info.volume;
                let state_ref = &state;
                s.spawn(move |sc| {
                    walk_dir(
                        sc, &root_path, None, volume, detectors, deny_list, cancel, progress,
                        state_ref,
                    );
                });
            }
        });

        let final_state = state
            .into_inner()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let rolled = rollup_outer_wins(final_state.matches);

        let mut unique_projects: Vec<VerbatimPath> =
            rolled.iter().map(|m| m.project_root.clone()).collect();
        unique_projects.sort();
        unique_projects.dedup();

        let activity_map = activity_reader.read_activity(&unique_projects, deny_list, cancel);
        let scorer = DormancyScorer::default();
        let now = SystemTime::now();

        let mut artifacts = Vec::new();
        let mut total_sizes = SizeMetrics::default();
        let mut global_shared_seen: HashSet<FileIdentity> = HashSet::new();
        let mut skipped = final_state.skipped;

        for mut artifact in rolled {
            if !request.matches_ecosystem(artifact.ecosystem) {
                continue;
            }
            if artifact.sizes.allocated_bytes < request.min_size_bytes {
                continue;
            }

            let record = activity_map
                .get(&artifact.project_root)
                .copied()
                .filter(|r| r.last_active.is_some())
                .or_else(|| {
                    final_state
                        .artifact_mtimes
                        .get(&artifact.path)
                        .copied()
                        .map(|ts| ActivityRecord {
                            last_active: Some(ts),
                            source: ActivitySource::ArtifactMtime,
                        })
                });
            let (band, age_days, source) = scorer.score(now, record.as_ref());
            artifact.dormancy_band = band;
            artifact.age_days = age_days;
            artifact.activity_source = source;

            if let Some(min_age) = request.min_age_days {
                match age_days {
                    Some(age) if age >= min_age => {}
                    _ => continue,
                }
            }

            // Cross-artifact hardlink deduplication (`INV-08`).
            let shared_list = final_state
                .shared_files_by_artifact
                .get(&artifact.path)
                .map_or(&[][..], Vec::as_slice);
            let mut artifact_shared_logical = 0u64;
            for (identity, logical, allocated) in shared_list {
                artifact_shared_logical = artifact_shared_logical.saturating_add(*logical);
                if global_shared_seen.insert(*identity) {
                    total_sizes.logical_bytes = total_sizes.logical_bytes.saturating_add(*logical);
                    total_sizes.allocated_bytes =
                        total_sizes.allocated_bytes.saturating_add(*allocated);
                    total_sizes.shared_hardlink_bytes =
                        total_sizes.shared_hardlink_bytes.saturating_add(*allocated);
                }
            }
            let unique_logical = artifact
                .sizes
                .logical_bytes
                .saturating_sub(artifact_shared_logical);
            total_sizes.logical_bytes = total_sizes.logical_bytes.saturating_add(unique_logical);
            total_sizes.allocated_bytes = total_sizes
                .allocated_bytes
                .saturating_add(artifact.sizes.unique_allocated_bytes);
            total_sizes.unique_allocated_bytes = total_sizes
                .unique_allocated_bytes
                .saturating_add(artifact.sizes.unique_allocated_bytes);
            total_sizes.file_count = total_sizes
                .file_count
                .saturating_add(artifact.sizes.file_count);
            total_sizes.hardlinked_file_count = total_sizes
                .hardlinked_file_count
                .saturating_add(artifact.sizes.hardlinked_file_count);

            for (reason, count) in &artifact.skipped {
                *skipped.entry(*reason).or_insert(0) += *count;
            }
            artifacts.push(artifact);
        }

        artifacts.sort_by(|a, b| {
            b.sizes
                .allocated_bytes
                .cmp(&a.sizes.allocated_bytes)
                .then_with(|| a.path.cmp(&b.path))
        });

        let groups = ArtifactGroup::from_matches(&artifacts);

        Ok(ScanSnapshot {
            roots: canonical_roots.into_iter().map(|r| r.path).collect(),
            artifacts,
            groups,
            total_sizes,
            skipped,
            warnings: final_state.warnings,
            cancelled: cancel.is_cancelled(),
        })
    }
}

fn try_handle_direct_artifact_root(
    root_info: &CanonicalRootInfo,
    detectors: &DetectorRegistry,
    deny_list: &SystemDenyList,
    cancel: &CancellationToken,
    progress: &dyn ProgressSink,
    state: &Mutex<SharedScanState>,
) -> bool {
    let Some(parent) = root_info.path.parent() else {
        return false;
    };
    let Some(root_name_os) = root_info.path.file_name() else {
        return false;
    };
    let root_name = root_name_os.to_string_lossy();
    if deny_list.is_forbidden_artifact_root(&root_info.path)
        || !detectors.could_match_dir_name(&root_name)
    {
        return false;
    }
    let Ok(parent_entries) = win32::read_dir_entries(&parent) else {
        return false;
    };
    let Ok(child_entries) = win32::read_dir_entries(&root_info.path) else {
        return false;
    };
    let sibling_names: Vec<String> = parent_entries
        .iter()
        .map(|e| e.name.to_string_lossy().into_owned())
        .collect();
    let child_names: Vec<String> = child_entries
        .iter()
        .map(|e| e.name.to_string_lossy().into_owned())
        .collect();
    let ctx = DirContext {
        dir_name: &root_name,
        sibling_names: &sibling_names,
        child_names: &child_names,
    };
    let Some(hit) = detectors.detect(&ctx) else {
        return false;
    };

    let self_excluded = deny_list.is_self_excluded(&root_info.path);
    let (sizes, shared_files, art_skipped, max_mtime) = measure_artifact_subtree(
        &root_info.path,
        child_entries,
        root_info.volume,
        deny_list,
        cancel,
    );
    let artifact = ArtifactMatch {
        detector_id: hit.detector_id,
        ecosystem: hit.ecosystem,
        path: root_info.path.clone(),
        project_root: parent,
        sizes,
        dormancy_band: siltmark_core::DormancyBand::Unknown,
        age_days: None,
        activity_source: ActivitySource::Unknown,
        self_excluded,
        skipped: art_skipped,
    };
    progress.emit(ProgressEvent::ArtifactFound {
        path: root_info.path.clone(),
        ecosystem: hit.ecosystem,
    });
    let mut st = state
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(ts) = max_mtime {
        st.artifact_mtimes.insert(root_info.path.clone(), ts);
    }
    if !shared_files.is_empty() {
        st.shared_files_by_artifact
            .insert(root_info.path.clone(), shared_files);
    }
    st.matches.push(artifact);
    true
}

#[allow(clippy::too_many_arguments)]
fn walk_dir<'scope>(
    s: &rayon::Scope<'scope>,
    dir: &VerbatimPath,
    cached_entries: Option<Vec<win32::Win32DirEntry>>,
    expected_volume: VolumeIdentity,
    detectors: &'scope DetectorRegistry,
    deny_list: &'scope SystemDenyList,
    cancel: &'scope CancellationToken,
    progress: &'scope dyn ProgressSink,
    state: &'scope Mutex<SharedScanState>,
) {
    if cancel.is_cancelled() {
        return;
    }

    let entries = if let Some(e) = cached_entries {
        e
    } else {
        match win32::read_dir_entries(dir) {
            Ok(e) => e,
            Err(err) => {
                let mut st = state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                st.record_read_dir_error(&err);
                return;
            }
        }
    };

    let sibling_names: Vec<String> = entries
        .iter()
        .map(|e| e.name.to_string_lossy().into_owned())
        .collect();

    for entry in entries {
        if cancel.is_cancelled() {
            return;
        }
        if !win32::is_dir(entry.attributes) {
            continue;
        }
        if win32::is_reparse_point(entry.attributes) {
            let reason = if win32::is_cloud_tag(entry.reparse_tag)
                || win32::is_cloud_placeholder(entry.attributes)
            {
                SkipReason::CloudPlaceholder
            } else {
                SkipReason::ReparsePoint
            };
            let mut st = state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            st.record_skip(reason);
            continue;
        }
        if win32::is_cloud_placeholder(entry.attributes) {
            let mut st = state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            st.record_skip(SkipReason::CloudPlaceholder);
            continue;
        }

        let Ok(child_path) = dir.join_segment(&entry.name) else {
            continue;
        };
        if deny_list.is_denied(&child_path) {
            let mut st = state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            st.record_skip(SkipReason::DeniedSystemPath);
            continue;
        }

        let dir_name = entry.name.to_string_lossy();
        let passed_entries = if detectors.could_match_dir_name(&dir_name) {
            let child_entries = match win32::read_dir_entries(&child_path) {
                Ok(e) => e,
                Err(err) => {
                    let mut st = state
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    st.record_read_dir_error(&err);
                    continue;
                }
            };

            let child_names: Vec<String> = child_entries
                .iter()
                .map(|e| e.name.to_string_lossy().into_owned())
                .collect();
            let ctx = DirContext {
                dir_name: &dir_name,
                sibling_names: &sibling_names,
                child_names: &child_names,
            };

            if let Some(hit) = detectors.detect(&ctx)
                && !deny_list.is_forbidden_artifact_root(&child_path)
            {
                let self_excluded = deny_list.is_self_excluded(&child_path);
                let (sizes, shared_files, art_skipped, max_mtime) = measure_artifact_subtree(
                    &child_path,
                    child_entries,
                    expected_volume,
                    deny_list,
                    cancel,
                );
                let artifact = ArtifactMatch {
                    detector_id: hit.detector_id,
                    ecosystem: hit.ecosystem,
                    path: child_path.clone(),
                    project_root: dir.clone(),
                    sizes,
                    dormancy_band: siltmark_core::DormancyBand::Unknown,
                    age_days: None,
                    activity_source: ActivitySource::Unknown,
                    self_excluded,
                    skipped: art_skipped,
                };
                progress.emit(ProgressEvent::ArtifactFound {
                    path: child_path.clone(),
                    ecosystem: hit.ecosystem,
                });
                let mut st = state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if let Some(ts) = max_mtime {
                    st.artifact_mtimes.insert(child_path.clone(), ts);
                }
                if !shared_files.is_empty() {
                    st.shared_files_by_artifact.insert(child_path, shared_files);
                }
                st.matches.push(artifact);
                continue; // Outer-wins: do not recurse detectors inside matched artifact
            }

            // Pass already-read entries so the child directory is never enumerated twice.
            Some(child_entries)
        } else {
            None
        };

        s.spawn(move |sc| {
            walk_dir(
                sc,
                &child_path,
                passed_entries,
                expected_volume,
                detectors,
                deny_list,
                cancel,
                progress,
                state,
            );
        });
    }
}

/// Measure all files under a matched artifact root iteratively using pinned handles (`INV-02`,
/// `INV-03`, `INV-04`, `INV-05`, `INV-06`, `INV-08`).
fn measure_artifact_subtree(
    artifact_root: &VerbatimPath,
    initial_entries: Vec<win32::Win32DirEntry>,
    expected_volume: VolumeIdentity,
    deny_list: &SystemDenyList,
    cancel: &CancellationToken,
) -> (
    SizeMetrics,
    Vec<SharedFileEntry>,
    BTreeMap<SkipReason, u64>,
    Option<SystemTime>,
) {
    let mut metrics = SizeMetrics::default();
    let mut shared_files = Vec::new();
    let mut skipped: BTreeMap<SkipReason, u64> = BTreeMap::new();
    let mut ledger = HardlinkLedger::new();
    let mut max_mtime: Option<SystemTime> = None;

    let mut stack: Vec<(VerbatimPath, Option<Vec<win32::Win32DirEntry>>)> =
        vec![(artifact_root.clone(), Some(initial_entries))];

    while let Some((cur_dir, cached)) = stack.pop() {
        if cancel.is_cancelled() {
            break;
        }
        let entries = if let Some(e) = cached {
            e
        } else {
            match win32::read_dir_entries(&cur_dir) {
                Ok(e) => e,
                Err(ScanError::ReadDir { source, .. }) => {
                    if let Some(reason) = win32::map_io_error_to_skip(&source) {
                        *skipped.entry(reason).or_insert(0) += 1;
                    }
                    continue;
                }
                Err(_) => {
                    *skipped.entry(SkipReason::IoError).or_insert(0) += 1;
                    continue;
                }
            }
        };

        for entry in entries {
            if cancel.is_cancelled() {
                break;
            }
            if win32::is_dir(entry.attributes) {
                if win32::is_reparse_point(entry.attributes) {
                    let reason = if win32::is_cloud_tag(entry.reparse_tag)
                        || win32::is_cloud_placeholder(entry.attributes)
                    {
                        SkipReason::CloudPlaceholder
                    } else {
                        SkipReason::ReparsePoint
                    };
                    *skipped.entry(reason).or_insert(0) += 1;
                    continue;
                }
                if win32::is_cloud_placeholder(entry.attributes) {
                    *skipped.entry(SkipReason::CloudPlaceholder).or_insert(0) += 1;
                    continue;
                }
                if let Ok(sub) = cur_dir.join_segment(&entry.name) {
                    stack.push((sub, None));
                }
                continue;
            }

            if win32::is_cloud_placeholder(entry.attributes) {
                *skipped.entry(SkipReason::CloudPlaceholder).or_insert(0) += 1;
                continue;
            }
            if win32::is_reparse_point(entry.attributes) && !win32::is_wof_tag(entry.reparse_tag) {
                *skipped.entry(SkipReason::ReparsePoint).or_insert(0) += 1;
                continue;
            }

            let Ok(file_path) = cur_dir.join_segment(&entry.name) else {
                continue;
            };
            match win32::inspect_file_pinned(&file_path, expected_volume, artifact_root, deny_list)
            {
                Ok(stats) => {
                    let identity = FileIdentity {
                        volume: stats.volume,
                        file_id: stats.file_id,
                    };
                    let first_seen = ledger.record_file(
                        &mut metrics,
                        identity,
                        stats.logical_bytes,
                        stats.allocated_bytes,
                        stats.link_count,
                    );
                    if first_seen && stats.link_count > 1 {
                        shared_files.push((identity, stats.logical_bytes, stats.allocated_bytes));
                    }
                    if let Some(ts) = entry.last_write {
                        match max_mtime {
                            Some(cur) if ts > cur => max_mtime = Some(ts),
                            None => max_mtime = Some(ts),
                            _ => {}
                        }
                    }
                }
                Err(reason) => {
                    *skipped.entry(reason).or_insert(0) += 1;
                }
            }
        }
    }

    (metrics, shared_files, skipped, max_mtime)
}
