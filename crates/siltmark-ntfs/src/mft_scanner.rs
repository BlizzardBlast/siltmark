use std::collections::{BTreeMap, HashMap, HashSet};
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use ntfs_reader::{
    ExtentLocation, MftScan, NtfsAttributeType, NtfsFile, NtfsReaderError, ROOT_RECORD, Volume,
};
use siltmark_core::{
    ActivityReader, ActivitySource, ArtifactGroup, ArtifactMatch, CancellationToken,
    DetectorRegistry, DirContext, DormancyBand, FileId, FileIdentity, GlobalSizeAggregator,
    HardlinkLedger, ProgressEvent, ProgressSink, ScanError, ScanRequest, ScanSnapshot,
    SharedFileEntry, SizeMetrics, SkipReason, SystemDenyList, VerbatimPath, VolumeIdentity,
    VolumeScanner, rollup_outer_wins,
};

use crate::scanner::{canonicalize_and_validate_roots, finalize_artifacts};
use crate::usn_activity::{DirParentIndex, UsnActivityReader, merge_activity_map};
use crate::win32;

const WOF_STREAM_NAME: &str = "WofCompressedData";

#[derive(Debug, Clone)]
struct DirNode {
    parent_reference: u64,
    name: OsString,
    is_reparse: bool,
    is_cloud: bool,
}

#[derive(Debug, Default, Clone, Copy)]
struct MftFileAttrs {
    attrs: u32,
    has_reparse_attr: bool,
    reparse_tag: u32,
    logical_bytes: u64,
    default_resident: bool,
    wof_compressed: Option<(u64, bool)>,
    mtime: Option<SystemTime>,
}

#[derive(Debug)]
struct MatchedArtifact {
    dir_ref: u64,
    detector_id: &'static str,
    ecosystem: siltmark_core::Ecosystem,
    path: VerbatimPath,
    project_root: VerbatimPath,
    self_excluded: bool,
}

struct MftTopology {
    root_reference: Option<u64>,
    dir_table: HashMap<u64, DirNode>,
    markers_by_parent: HashMap<u64, Vec<String>>,
}

struct DetectionOutput {
    candidates: Vec<MatchedArtifact>,
    blocked_dirs: HashSet<u64>,
    deferred_blocked_skips: Vec<(u64, SkipReason)>,
    resolved_paths: HashMap<u64, Option<VerbatimPath>>,
}

struct PassBOutput {
    shared_files_by_idx: Vec<Vec<SharedFileEntry>>,
    max_mtimes: Vec<Option<SystemTime>>,
}

/// Elevated raw `$MFT` streaming scanner backed by `ntfs-reader::MftScan`.
///
/// Runs two logical phases via separate `MftScan::new` instances (`ntfs-reader` 0.6.0 does not
/// expose a rewind API, so each `MftScan::new` builds its internal side store over `$MFT` before
/// streaming chunks):
/// - **Pass A:** collects compact directory topology + marker-only filenames keyed by full
///   64-bit MFT file references, resolves scoped paths from `ROOT_RECORD` (5), enforces
///   `INV-02`/`INV-04`/`INV-05`, and detects artifacts.
/// - **Pass B:** streams all live non-directory records to aggregate deduplicated byte totals
///   (`INV-08`), WOF compressed stream sizes, and fallback artifact mtimes.
#[derive(Debug, Default, Clone, Copy)]
pub struct MftVolumeScanner;

impl MftVolumeScanner {
    /// Scan a flat NTFS volume image file directly without Administrator privileges (L2 tests).
    #[allow(clippy::too_many_arguments)]
    pub fn scan_flat_image(
        image_path: &Path,
        drive_letter: char,
        volume_id: VolumeIdentity,
        scope_roots: &[VerbatimPath],
        request: &ScanRequest,
        detectors: &DetectorRegistry,
        deny_list: &SystemDenyList,
        activity_reader: &dyn ActivityReader,
        cancel: &CancellationToken,
        progress: &dyn ProgressSink,
    ) -> Result<ScanSnapshot, ScanError> {
        let volume = Volume::new(image_path).map_err(|e| map_ntfs_err(image_path, e))?;
        let drive_upper = drive_letter.to_ascii_uppercase();
        let root_path = VerbatimPath::from_verbatim_str(&format!(r"\\?\{drive_upper}:\")).map_err(
            |source| ScanError::InvalidPath {
                path: PathBuf::from(format!(r"{drive_upper}:\")),
                source,
            },
        )?;
        let mut local_aggregator = GlobalSizeAggregator::new();
        let mut snap = scan_volume_mft(
            &volume,
            &root_path,
            volume_id,
            scope_roots,
            request,
            detectors,
            deny_list,
            activity_reader,
            false,
            &mut local_aggregator,
            cancel,
            progress,
        )?;
        snap.total_sizes = local_aggregator.into_total();
        Ok(snap)
    }
}

impl VolumeScanner for MftVolumeScanner {
    fn scan(
        &self,
        request: &ScanRequest,
        detectors: &DetectorRegistry,
        deny_list: &SystemDenyList,
        activity_reader: &dyn ActivityReader,
        cancel: &CancellationToken,
        progress: &dyn ProgressSink,
    ) -> Result<ScanSnapshot, ScanError> {
        let requested_roots = if request.roots.is_empty() {
            win32::list_fixed_ntfs_roots()
        } else {
            request.roots.clone()
        };

        let (canonical_roots, effective_deny) =
            canonicalize_and_validate_roots(&requested_roots, deny_list, true)?;

        let mut by_volume: BTreeMap<(VerbatimPath, VolumeIdentity), Vec<VerbatimPath>> =
            BTreeMap::new();
        for info in &canonical_roots {
            let mount_root = win32::resolve_volume_mount_root(&info.path)
                .or_else(|| {
                    let drive = info.path.drive_letter();
                    let drive_root = PathBuf::from(format!(r"{drive}:\"));
                    win32::canonicalize_dir_root(&drive_root)
                        .ok()
                        .filter(|d| d.volume == info.volume)
                        .map(|d| d.path)
                })
                .ok_or(ScanError::Unsupported(
                    "NTFS volume mount point could not be resolved to a mount root",
                ))?;
            by_volume
                .entry((mount_root, info.volume))
                .or_default()
                .push(info.path.clone());
        }

        let mut combined = ScanSnapshot {
            roots: canonical_roots.into_iter().map(|r| r.path).collect(),
            ..ScanSnapshot::default()
        };
        let mut global_aggregator = GlobalSizeAggregator::new();

        for ((mount_root, vol_id), scope_roots) in by_volume {
            if cancel.is_cancelled() {
                combined.cancelled = true;
                break;
            }
            let dev_path = scope_roots
                .first()
                .and_then(win32::resolve_volume_device_path)
                .or_else(|| {
                    let drive = mount_root.drive_letter();
                    let drive_root = PathBuf::from(format!(r"{drive}:\"));
                    win32::canonicalize_dir_root(&drive_root)
                        .ok()
                        .filter(|info| info.volume == vol_id)
                        .map(|_| format!(r"\\.\{drive}:"))
                })
                .ok_or(ScanError::Unsupported(
                    "NTFS volume mount point could not be resolved to a volume device",
                ))?;
            let volume =
                Volume::new(&dev_path).map_err(|e| map_ntfs_err(Path::new(&dev_path), e))?;
            let snap = scan_volume_mft(
                &volume,
                &mount_root,
                vol_id,
                &scope_roots,
                request,
                detectors,
                &effective_deny,
                activity_reader,
                true,
                &mut global_aggregator,
                cancel,
                progress,
            )?;
            combined.artifacts.extend(snap.artifacts);
            for (reason, count) in snap.skipped {
                *combined.skipped.entry(reason).or_insert(0) += count;
            }
            combined.warnings.extend(snap.warnings);
            if snap.cancelled {
                combined.cancelled = true;
            }
        }
        combined.total_sizes = global_aggregator.into_total();

        combined.artifacts.sort_by(|a, b| {
            b.sizes
                .allocated_bytes
                .cmp(&a.sizes.allocated_bytes)
                .then_with(|| a.path.cmp(&b.path))
        });
        combined.groups = ArtifactGroup::from_matches(&combined.artifacts);
        Ok(combined)
    }
}

#[allow(clippy::too_many_arguments)]
fn scan_volume_mft(
    volume: &Volume,
    root_path: &VerbatimPath,
    volume_id: VolumeIdentity,
    scope_roots: &[VerbatimPath],
    request: &ScanRequest,
    detectors: &DetectorRegistry,
    deny_list: &SystemDenyList,
    activity_reader: &dyn ActivityReader,
    use_live_usn: bool,
    aggregator: &mut GlobalSizeAggregator,
    cancel: &CancellationToken,
    progress: &dyn ProgressSink,
) -> Result<ScanSnapshot, ScanError> {
    let cluster_size = volume.cluster_size().max(512);

    for scope in scope_roots {
        progress.emit(ProgressEvent::ScanningRoot {
            root: scope.clone(),
        });
    }

    let Some(topology) = collect_mft_topology(volume, detectors, cancel)? else {
        return Ok(ScanSnapshot {
            roots: scope_roots.to_vec(),
            cancelled: true,
            ..ScanSnapshot::default()
        });
    };

    let Some(root_ref) = topology.root_reference else {
        return Ok(ScanSnapshot {
            roots: scope_roots.to_vec(),
            cancelled: cancel.is_cancelled(),
            ..ScanSnapshot::default()
        });
    };

    let mut detection = detect_scoped_artifacts(
        root_ref,
        root_path,
        &topology,
        scope_roots,
        detectors,
        deny_list,
        cancel,
    );
    let mut skipped: BTreeMap<SkipReason, u64> = BTreeMap::new();
    if cancel.is_cancelled() {
        for (_, reason) in detection.deferred_blocked_skips {
            *skipped.entry(reason).or_insert(0) += 1;
        }
        return Ok(ScanSnapshot {
            roots: scope_roots.to_vec(),
            skipped,
            cancelled: true,
            ..ScanSnapshot::default()
        });
    }
    let rolled_matches = rollup_outer_wins(
        detection
            .candidates
            .iter()
            .map(|c| ArtifactMatch {
                detector_id: c.detector_id,
                ecosystem: c.ecosystem,
                path: c.path.clone(),
                project_root: c.project_root.clone(),
                sizes: SizeMetrics::default(),
                dormancy_band: DormancyBand::Unknown,
                age_days: None,
                activity_source: ActivitySource::Unknown,
                self_excluded: c.self_excluded,
                skipped: BTreeMap::new(),
            })
            .collect(),
    );

    if rolled_matches.is_empty() {
        for (_, reason) in detection.deferred_blocked_skips {
            *skipped.entry(reason).or_insert(0) += 1;
        }
        return Ok(ScanSnapshot {
            roots: scope_roots.to_vec(),
            skipped,
            cancelled: cancel.is_cancelled(),
            ..ScanSnapshot::default()
        });
    }

    let kept_paths: HashSet<VerbatimPath> = rolled_matches.iter().map(|m| m.path.clone()).collect();
    let mut ref_by_path: HashMap<VerbatimPath, u64> = detection
        .candidates
        .into_iter()
        .filter(|c| kept_paths.contains(&c.path))
        .map(|c| (c.path, c.dir_ref))
        .collect();

    let mut artifact_ref_to_idx: HashMap<u64, usize> = HashMap::new();
    let mut ordered_matches: Vec<ArtifactMatch> = Vec::with_capacity(rolled_matches.len());
    for m in rolled_matches {
        if let Some(dir_ref) = ref_by_path.remove(&m.path) {
            let idx = ordered_matches.len();
            artifact_ref_to_idx.insert(dir_ref, idx);
            progress.emit(ProgressEvent::ArtifactFound {
                path: m.path.clone(),
                ecosystem: m.ecosystem,
            });
            ordered_matches.push(m);
        }
    }

    let mut dir_to_artifact: HashMap<u64, Option<usize>> = HashMap::new();
    attribute_blocked_dir_skips(
        root_ref,
        &detection.deferred_blocked_skips,
        &topology.dir_table,
        &detection.blocked_dirs,
        &artifact_ref_to_idx,
        &mut dir_to_artifact,
        &mut ordered_matches,
        &mut skipped,
    );

    let Some(pass_b) = aggregate_artifact_files(
        volume,
        volume_id,
        cluster_size,
        root_ref,
        &topology.dir_table,
        &detection.blocked_dirs,
        &mut detection.resolved_paths,
        &artifact_ref_to_idx,
        &mut dir_to_artifact,
        &mut ordered_matches,
        deny_list,
        use_live_usn,
        cancel,
    )?
    else {
        return Ok(ScanSnapshot {
            roots: scope_roots.to_vec(),
            skipped,
            cancelled: true,
            ..ScanSnapshot::default()
        });
    };

    let mut unique_projects: Vec<VerbatimPath> = ordered_matches
        .iter()
        .map(|m| m.project_root.clone())
        .collect();
    unique_projects.sort();
    unique_projects.dedup();

    let mut activity_map = activity_reader.read_activity(&unique_projects, deny_list, cancel);
    if use_live_usn && !activity_reader.includes_usn_for_root(root_path) && !cancel.is_cancelled() {
        let dir_index = build_dir_parent_index(
            &topology.dir_table,
            detection.resolved_paths,
            &detection.blocked_dirs,
        );
        let usn_map = UsnActivityReader::read_usn_for_volume(
            volume.clone(),
            &dir_index,
            &unique_projects,
            cancel,
        );
        merge_activity_map(&mut activity_map, usn_map);
    }

    Ok(finalize_snapshot(
        scope_roots,
        request,
        ordered_matches,
        &pass_b,
        &activity_map,
        skipped,
        aggregator,
        cancel,
    ))
}

fn collect_mft_topology(
    volume: &Volume,
    detectors: &DetectorRegistry,
    cancel: &CancellationToken,
) -> Result<Option<MftTopology>, ScanError> {
    let mut root_reference: Option<u64> = None;
    let mut dir_table: HashMap<u64, DirNode> = HashMap::new();
    let mut markers_by_parent: HashMap<u64, Vec<String>> = HashMap::new();

    if cancel.is_cancelled() {
        return Ok(None);
    }
    let mut scan = MftScan::new(volume.clone()).map_err(|e| map_ntfs_err(volume.path(), e))?;
    while let Some(chunk) = scan
        .next_chunk()
        .map_err(|e| map_ntfs_err(volume.path(), e))?
    {
        if cancel.is_cancelled() {
            return Ok(None);
        }
        if root_reference.is_none() {
            root_reference = chunk.record(ROOT_RECORD).map(|f| f.reference());
        }
        for file in chunk.files() {
            if file.is_directory() {
                let rec_num = file.number();
                let dir_ref = file.reference();

                let mut attrs = 0u32;
                let mut has_reparse_attr = false;
                let mut reparse_tag = 0u32;
                let mut has_std_info = false;
                for attr in file.attributes() {
                    match attr.attribute_type() {
                        Some(NtfsAttributeType::StandardInformation) if !has_std_info => {
                            if let Some(std_info) = attr.standard_information() {
                                attrs = std_info.file_attributes();
                                has_std_info = true;
                            }
                        }
                        Some(NtfsAttributeType::ReparsePoint) => {
                            has_reparse_attr = true;
                            if let Some(tag) = extract_reparse_tag(&attr) {
                                reparse_tag = tag;
                            }
                        }
                        _ => {}
                    }
                }

                let is_reparse = win32::is_reparse_point(attrs) || has_reparse_attr;
                let is_cloud = win32::is_cloud_placeholder(attrs)
                    || (is_reparse && win32::is_cloud_tag(reparse_tag));

                if let Some(best) = file.best_name() {
                    let parent_ref = best.parent_reference();
                    let name_os = best.to_os_string();
                    if rec_num != ROOT_RECORD {
                        dir_table.insert(
                            dir_ref,
                            DirNode {
                                parent_reference: parent_ref,
                                name: name_os.clone(),
                                is_reparse,
                                is_cloud,
                            },
                        );
                    }
                    let name_lossy = name_os.to_string_lossy();
                    if detectors.is_relevant_marker(&name_lossy) {
                        push_unique_marker(&mut markers_by_parent, parent_ref, &name_lossy);
                    }
                }
            } else {
                for link in file.hard_links() {
                    let name_lossy = link.to_os_string().to_string_lossy().into_owned();
                    if detectors.is_relevant_marker(&name_lossy) {
                        push_unique_marker(
                            &mut markers_by_parent,
                            link.parent_reference(),
                            &name_lossy,
                        );
                    }
                }
            }
        }
    }

    Ok(Some(MftTopology {
        root_reference,
        dir_table,
        markers_by_parent,
    }))
}

fn push_unique_marker(markers: &mut HashMap<u64, Vec<String>>, parent_ref: u64, name: &str) {
    let list = markers.entry(parent_ref).or_default();
    if !list
        .iter()
        .any(|existing| existing.eq_ignore_ascii_case(name))
    {
        list.push(name.to_owned());
    }
}

fn detect_scoped_artifacts(
    root_ref: u64,
    root_path: &VerbatimPath,
    topology: &MftTopology,
    scope_roots: &[VerbatimPath],
    detectors: &DetectorRegistry,
    deny_list: &SystemDenyList,
    cancel: &CancellationToken,
) -> DetectionOutput {
    let mut resolved_paths: HashMap<u64, Option<VerbatimPath>> = HashMap::new();
    resolved_paths.insert(root_ref, Some(root_path.clone()));
    let mut blocked_ancestor_cache: HashMap<u64, bool> = HashMap::new();
    blocked_ancestor_cache.insert(root_ref, false);

    let mut dir_refs: Vec<u64> = topology.dir_table.keys().copied().collect();
    dir_refs.sort_unstable();

    let mut candidates: Vec<MatchedArtifact> = Vec::new();
    let mut blocked_dirs: HashSet<u64> = HashSet::new();
    let mut deferred_blocked_skips: Vec<(u64, SkipReason)> = Vec::new();

    for dir_ref in dir_refs {
        if cancel.is_cancelled() {
            break;
        }
        let Some(node) = topology.dir_table.get(&dir_ref) else {
            continue;
        };
        if node.is_reparse || node.is_cloud {
            blocked_dirs.insert(dir_ref);
            blocked_ancestor_cache.insert(dir_ref, true);
            if let Some(parent_path) = resolve_dir_path(
                node.parent_reference,
                &topology.dir_table,
                &mut resolved_paths,
            ) && in_scope(&parent_path, scope_roots)
                && !has_blocked_ancestor(
                    node.parent_reference,
                    root_ref,
                    &topology.dir_table,
                    &mut blocked_ancestor_cache,
                )
                && !deny_list.is_denied(&parent_path)
            {
                let reason = if node.is_cloud {
                    SkipReason::CloudPlaceholder
                } else {
                    SkipReason::ReparsePoint
                };
                deferred_blocked_skips.push((node.parent_reference, reason));
            }
            continue;
        }
        if has_blocked_ancestor(
            node.parent_reference,
            root_ref,
            &topology.dir_table,
            &mut blocked_ancestor_cache,
        ) {
            blocked_dirs.insert(dir_ref);
            blocked_ancestor_cache.insert(dir_ref, true);
            continue;
        }
        let Some(dir_path) = resolve_dir_path(dir_ref, &topology.dir_table, &mut resolved_paths)
        else {
            continue;
        };
        if deny_list.is_denied(&dir_path) {
            blocked_dirs.insert(dir_ref);
            blocked_ancestor_cache.insert(dir_ref, true);
            if let Some(parent_path) = dir_path.parent()
                && in_scope(&parent_path, scope_roots)
                && !has_blocked_ancestor(
                    node.parent_reference,
                    root_ref,
                    &topology.dir_table,
                    &mut blocked_ancestor_cache,
                )
                && !deny_list.is_denied(&parent_path)
            {
                deferred_blocked_skips.push((node.parent_reference, SkipReason::DeniedSystemPath));
            }
            continue;
        }
        if !in_scope(&dir_path, scope_roots) {
            continue;
        }

        let dir_name = node.name.to_string_lossy();
        if !detectors.could_match_dir_name(&dir_name) {
            continue;
        }
        if deny_list.is_forbidden_artifact_root(&dir_path) {
            continue;
        }

        let sibling_names = topology
            .markers_by_parent
            .get(&node.parent_reference)
            .map_or(&[][..], Vec::as_slice);
        let child_names = topology
            .markers_by_parent
            .get(&dir_ref)
            .map_or(&[][..], Vec::as_slice);
        let ctx = DirContext {
            dir_name: &dir_name,
            sibling_names,
            child_names,
        };
        if let Some(hit) = detectors.detect(&ctx) {
            let Some(project_root) = dir_path.parent() else {
                continue;
            };
            let self_excluded = deny_list.is_self_excluded(&dir_path);
            candidates.push(MatchedArtifact {
                dir_ref,
                detector_id: hit.detector_id,
                ecosystem: hit.ecosystem,
                path: dir_path,
                project_root,
                self_excluded,
            });
        }
    }

    DetectionOutput {
        candidates,
        blocked_dirs,
        deferred_blocked_skips,
        resolved_paths,
    }
}

#[allow(clippy::too_many_arguments)]
fn attribute_blocked_dir_skips(
    root_ref: u64,
    deferred_blocked_skips: &[(u64, SkipReason)],
    dir_table: &HashMap<u64, DirNode>,
    blocked_dirs: &HashSet<u64>,
    artifact_ref_to_idx: &HashMap<u64, usize>,
    dir_to_artifact: &mut HashMap<u64, Option<usize>>,
    ordered_matches: &mut [ArtifactMatch],
    volume_skipped: &mut BTreeMap<SkipReason, u64>,
) {
    for &(parent_ref, reason) in deferred_blocked_skips {
        if let Some(idx) = resolve_dir_artifact(
            parent_ref,
            root_ref,
            dir_table,
            blocked_dirs,
            artifact_ref_to_idx,
            dir_to_artifact,
        ) && let Some(art) = ordered_matches.get_mut(idx)
        {
            *art.skipped.entry(reason).or_insert(0) += 1;
        } else {
            *volume_skipped.entry(reason).or_insert(0) += 1;
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn aggregate_artifact_files(
    volume: &Volume,
    volume_id: VolumeIdentity,
    cluster_size: u64,
    root_ref: u64,
    dir_table: &HashMap<u64, DirNode>,
    blocked_dirs: &HashSet<u64>,
    resolved_paths: &mut HashMap<u64, Option<VerbatimPath>>,
    artifact_ref_to_idx: &HashMap<u64, usize>,
    dir_to_artifact: &mut HashMap<u64, Option<usize>>,
    ordered_matches: &mut [ArtifactMatch],
    deny_list: &SystemDenyList,
    is_live_volume: bool,
    cancel: &CancellationToken,
) -> Result<Option<PassBOutput>, ScanError> {
    let mut ledgers: Vec<HardlinkLedger> = (0..ordered_matches.len())
        .map(|_| HardlinkLedger::new())
        .collect();
    let mut shared_files_by_idx: Vec<Vec<SharedFileEntry>> =
        (0..ordered_matches.len()).map(|_| Vec::new()).collect();
    let mut max_mtimes: Vec<Option<SystemTime>> = vec![None; ordered_matches.len()];

    if cancel.is_cancelled() {
        return Ok(None);
    }
    let mut scan = MftScan::new(volume.clone()).map_err(|e| map_ntfs_err(volume.path(), e))?;
    while let Some(chunk) = scan
        .next_chunk()
        .map_err(|e| map_ntfs_err(volume.path(), e))?
    {
        if cancel.is_cancelled() {
            return Ok(None);
        }
        for file in chunk.files() {
            if file.is_directory() {
                continue;
            }
            let links: Vec<_> = file.hard_links().collect();
            if links.is_empty() {
                continue;
            }

            // Do NOT deduplicate `idx` here: each hardlink inside the same artifact is a
            // separate directory entry and must increment `file_count` / `hardlinked_file_count`
            // to stay in parity with `WalkDirScanner`. `HardlinkLedger` deduplicates bytes.
            let mut reached_artifacts: Vec<usize> = Vec::new();
            let mut first_link: Option<(usize, u64, OsString)> = None;
            for link in &links {
                if let Some(idx) = resolve_dir_artifact(
                    link.parent_reference(),
                    root_ref,
                    dir_table,
                    blocked_dirs,
                    artifact_ref_to_idx,
                    dir_to_artifact,
                ) {
                    let link_name = link.to_os_string();
                    let is_denied_file = link_name.eq_ignore_ascii_case(".git")
                        || resolved_paths
                            .get(&link.parent_reference())
                            .and_then(Option::as_ref)
                            .filter(|p| deny_list.contains_denied_prefix(p))
                            .and_then(|p| p.join_segment(&link_name).ok())
                            .is_some_and(|fp| deny_list.is_denied(&fp));
                    if is_denied_file {
                        if let Some(art) = ordered_matches.get_mut(idx) {
                            *art.skipped.entry(SkipReason::DeniedSystemPath).or_insert(0) += 1;
                        }
                        continue;
                    }
                    if first_link.is_none() {
                        first_link = Some((idx, link.parent_reference(), link_name));
                    }
                    reached_artifacts.push(idx);
                }
            }
            if reached_artifacts.is_empty() {
                continue;
            }

            let fa = inspect_mft_file_attrs(&file);
            let is_reparse = win32::is_reparse_point(fa.attrs) || fa.has_reparse_attr;

            if win32::is_cloud_placeholder(fa.attrs)
                || (is_reparse && win32::is_cloud_tag(fa.reparse_tag))
            {
                for &idx in &reached_artifacts {
                    if let Some(art) = ordered_matches.get_mut(idx) {
                        *art.skipped.entry(SkipReason::CloudPlaceholder).or_insert(0) += 1;
                    }
                }
                continue;
            }
            if is_reparse && !win32::is_wof_tag(fa.reparse_tag) {
                for &idx in &reached_artifacts {
                    if let Some(art) = ordered_matches.get_mut(idx) {
                        *art.skipped.entry(SkipReason::ReparsePoint).or_insert(0) += 1;
                    }
                }
                continue;
            }

            let identity = FileIdentity {
                volume: volume_id,
                file_id: FileId(file.file_id().as_u128()),
            };

            let allocated_bytes = if is_reparse && win32::is_wof_tag(fa.reparse_tag) {
                if let Some((wof_size, wof_resident)) = fa.wof_compressed {
                    if wof_resident {
                        0
                    } else {
                        round_up_cluster(wof_size, cluster_size)
                    }
                } else if fa.default_resident {
                    0
                } else {
                    round_up_cluster(fa.logical_bytes, cluster_size)
                }
            } else if fa.default_resident {
                0
            } else if win32::is_sparse(fa.attrs) {
                match file.open_stream(None) {
                    Ok(stream) => stream
                        .extents()
                        .iter()
                        .filter(|e| matches!(e.location, ExtentLocation::Volume { .. }))
                        .fold(0u64, |acc, e| {
                            acc.saturating_add(round_up_cluster(e.length, cluster_size))
                        }),
                    Err(_) => round_up_cluster(fa.logical_bytes, cluster_size),
                }
            } else if is_live_volume
                && win32::is_ntfs_compressed(fa.attrs)
                && let Some((art_idx, parent_ref, link_name)) = first_link
                && let Some(parent_path) = resolve_dir_path(parent_ref, dir_table, resolved_paths)
                && let Ok(file_path) = parent_path.join_segment(&link_name)
                && let Some(approved_root) = ordered_matches.get(art_idx).map(|m| &m.path)
                && let Ok(Some(stats)) =
                    win32::inspect_file_pinned(&file_path, volume_id, approved_root, deny_list)
                && stats.file_id == identity.file_id
            {
                stats.allocated_bytes
            } else {
                round_up_cluster(fa.logical_bytes, cluster_size)
            };

            let link_count = u32::try_from(links.len()).unwrap_or(u32::MAX);

            for &idx in &reached_artifacts {
                if let (Some(art), Some(ledger), Some(shared_list), Some(mtime_slot)) = (
                    ordered_matches.get_mut(idx),
                    ledgers.get_mut(idx),
                    shared_files_by_idx.get_mut(idx),
                    max_mtimes.get_mut(idx),
                ) {
                    let first_seen = ledger.record_file(
                        &mut art.sizes,
                        identity,
                        fa.logical_bytes,
                        allocated_bytes,
                        link_count,
                    );
                    if first_seen && link_count > 1 {
                        shared_list.push((identity, fa.logical_bytes, allocated_bytes));
                    }
                    if let Some(ts) = fa.mtime {
                        match *mtime_slot {
                            Some(cur) if ts > cur => *mtime_slot = Some(ts),
                            None => *mtime_slot = Some(ts),
                            _ => {}
                        }
                    }
                }
            }
        }
    }

    Ok(Some(PassBOutput {
        shared_files_by_idx,
        max_mtimes,
    }))
}

fn build_dir_parent_index(
    dir_table: &HashMap<u64, DirNode>,
    resolved_paths: HashMap<u64, Option<VerbatimPath>>,
    blocked_dirs: &HashSet<u64>,
) -> DirParentIndex {
    let mut parents_map = HashMap::with_capacity(dir_table.len());
    let mut paths_map = HashMap::with_capacity(resolved_paths.len());
    for (&dir_ref, node) in dir_table {
        if !blocked_dirs.contains(&dir_ref) {
            parents_map.insert(dir_ref, node.parent_reference);
        }
    }
    for (dir_ref, path_opt) in resolved_paths {
        if let Some(p) = path_opt
            && !blocked_dirs.contains(&dir_ref)
        {
            paths_map.insert(dir_ref, p);
        }
    }
    DirParentIndex::new(parents_map, paths_map)
}

#[allow(clippy::too_many_arguments)]
fn finalize_snapshot(
    scope_roots: &[VerbatimPath],
    request: &ScanRequest,
    ordered_matches: Vec<ArtifactMatch>,
    pass_b: &PassBOutput,
    activity_map: &siltmark_core::ActivityMap,
    mut skipped: BTreeMap<SkipReason, u64>,
    aggregator: &mut GlobalSizeAggregator,
    cancel: &CancellationToken,
) -> ScanSnapshot {
    let (artifacts, groups) = finalize_artifacts(
        request,
        ordered_matches,
        activity_map,
        |idx, _| pass_b.max_mtimes.get(idx).copied().flatten(),
        |idx, _| {
            pass_b
                .shared_files_by_idx
                .get(idx)
                .map_or(&[][..], Vec::as_slice)
        },
        &mut skipped,
        aggregator,
        cancel,
    );

    ScanSnapshot {
        roots: scope_roots.to_vec(),
        artifacts,
        groups,
        total_sizes: SizeMetrics::default(),
        skipped,
        warnings: Vec::new(),
        cancelled: cancel.is_cancelled(),
    }
}

fn inspect_mft_file_attrs(file: &NtfsFile<'_>) -> MftFileAttrs {
    let mut out = MftFileAttrs::default();
    let mut has_std_info = false;
    let mut has_default_data = false;

    for attr in file.attributes() {
        match attr.attribute_type() {
            Some(NtfsAttributeType::StandardInformation) if !has_std_info => {
                if let Some(std_info) = attr.standard_information() {
                    out.attrs = std_info.file_attributes();
                    out.mtime = win32::unix_nanos_to_system_time(
                        std_info.modified().unix_timestamp_nanos(),
                    );
                    has_std_info = true;
                }
            }
            Some(NtfsAttributeType::ReparsePoint) => {
                out.has_reparse_attr = true;
                if let Some(tag) = extract_reparse_tag(&attr) {
                    out.reparse_tag = tag;
                }
            }
            Some(NtfsAttributeType::Data) => match attr.name() {
                None if !has_default_data => {
                    if let Some(size) = attr.value_size() {
                        out.logical_bytes = size;
                        out.default_resident = attr.is_resident();
                        has_default_data = true;
                    }
                }
                Some(name) if name.to_string_lossy().eq_ignore_ascii_case(WOF_STREAM_NAME) => {
                    if let Some(size) = attr.value_size() {
                        out.wof_compressed = Some((size, attr.is_resident()));
                    }
                }
                _ => {}
            },
            _ => {}
        }
    }

    out
}

fn extract_reparse_tag(attr: &ntfs_reader::NtfsAttribute<'_>) -> Option<u32> {
    let bytes = attr.resident()?;
    let head = bytes.first_chunk::<4>()?;
    Some(u32::from_le_bytes(*head))
}

fn resolve_dir_path(
    dir_ref: u64,
    dir_table: &HashMap<u64, DirNode>,
    cache: &mut HashMap<u64, Option<VerbatimPath>>,
) -> Option<VerbatimPath> {
    if let Some(cached) = cache.get(&dir_ref) {
        return cached.clone();
    }
    let mut stack = Vec::new();
    let mut visiting = HashSet::new();
    let mut cur = dir_ref;
    while !cache.contains_key(&cur) {
        if !visiting.insert(cur) {
            cache.insert(cur, None);
            break;
        }
        let Some(node) = dir_table.get(&cur) else {
            cache.insert(cur, None);
            break;
        };
        stack.push(cur);
        cur = node.parent_reference;
    }
    while let Some(id) = stack.pop() {
        let Some(node) = dir_table.get(&id) else {
            cache.insert(id, None);
            continue;
        };
        let parent_path = cache.get(&node.parent_reference).cloned().flatten();
        let path = parent_path.and_then(|p| p.join_segment(&node.name).ok());
        cache.insert(id, path);
    }
    cache.get(&dir_ref).cloned().flatten()
}

fn has_blocked_ancestor(
    start_parent_ref: u64,
    root_ref: u64,
    dir_table: &HashMap<u64, DirNode>,
    cache: &mut HashMap<u64, bool>,
) -> bool {
    if let Some(&cached) = cache.get(&start_parent_ref) {
        return cached;
    }
    let mut chain = Vec::new();
    let mut visiting = HashSet::new();
    let mut cur = start_parent_ref;
    let blocked = loop {
        if let Some(&cached) = cache.get(&cur) {
            break cached;
        }
        if cur == root_ref {
            break false;
        }
        if !visiting.insert(cur) {
            break true;
        }
        let Some(node) = dir_table.get(&cur) else {
            break false;
        };
        chain.push(cur);
        if node.is_reparse || node.is_cloud {
            break true;
        }
        cur = node.parent_reference;
    };
    for id in chain {
        cache.insert(id, blocked);
    }
    blocked
}

fn resolve_dir_artifact(
    dir_ref: u64,
    root_ref: u64,
    dir_table: &HashMap<u64, DirNode>,
    blocked_dirs: &HashSet<u64>,
    artifact_ref_to_idx: &HashMap<u64, usize>,
    cache: &mut HashMap<u64, Option<usize>>,
) -> Option<usize> {
    if let Some(&cached) = cache.get(&dir_ref) {
        return cached;
    }
    let mut chain = Vec::new();
    let mut visiting = HashSet::new();
    let mut cur = dir_ref;
    let found = loop {
        if let Some(&cached) = cache.get(&cur) {
            break cached;
        }
        if blocked_dirs.contains(&cur) {
            break None;
        }
        if let Some(&idx) = artifact_ref_to_idx.get(&cur) {
            break Some(idx);
        }
        if cur == root_ref || !visiting.insert(cur) {
            break None;
        }
        let Some(node) = dir_table.get(&cur) else {
            break None;
        };
        chain.push(cur);
        cur = node.parent_reference;
    };
    for id in chain {
        cache.insert(id, found);
    }
    found
}

fn in_scope(path: &VerbatimPath, scope_roots: &[VerbatimPath]) -> bool {
    scope_roots
        .iter()
        .any(|root| path.starts_with_component_ci(root))
}

const fn round_up_cluster(bytes: u64, cluster_size: u64) -> u64 {
    if bytes == 0 || cluster_size <= 1 {
        return bytes;
    }
    bytes.div_ceil(cluster_size).saturating_mul(cluster_size)
}

fn map_ntfs_err(path: &Path, err: NtfsReaderError) -> ScanError {
    match err {
        NtfsReaderError::AccessDenied => ScanError::ElevationRequired,
        other => ScanError::VolumeRead {
            path: path.to_path_buf(),
            message: other.to_string(),
        },
    }
}
