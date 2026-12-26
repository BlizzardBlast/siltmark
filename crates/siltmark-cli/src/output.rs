use std::collections::BTreeMap;
use std::io::Write;

use serde::Serialize;
use siltmark_core::{
    ActionKind, ActionPlan, ArtifactGroup, ArtifactMatch, CompactionOutcome, DirInspectReport,
    PurgeMode, PurgeOutcome, ScanSnapshot, SizeMetrics, SkipReason,
};

const SCHEMA_VERSION: u32 = 1;

#[derive(Serialize)]
struct JsonReport {
    schema_version: u32,
    roots: Vec<JsonPath>,
    artifacts: Vec<JsonArtifact>,
    groups: Vec<JsonGroup>,
    total_sizes: JsonSizes,
    skipped: BTreeMap<&'static str, u64>,
    warnings: Vec<String>,
    cancelled: bool,
}

#[derive(Serialize)]
struct JsonPath {
    path: String,
    path_lossy: bool,
}

#[derive(Serialize)]
struct JsonSizes {
    logical_bytes: u64,
    allocated_bytes: u64,
    unique_allocated_bytes: u64,
    shared_hardlink_bytes: u64,
    file_count: u64,
    hardlinked_file_count: u64,
}

#[derive(Serialize)]
struct JsonArtifact {
    detector_id: &'static str,
    ecosystem: &'static str,
    path: String,
    path_lossy: bool,
    project_root: String,
    sizes: JsonSizes,
    dormancy_band: &'static str,
    age_days: Option<u64>,
    activity_source: &'static str,
    self_excluded: bool,
    skipped: BTreeMap<&'static str, u64>,
}

#[derive(Serialize)]
struct JsonGroup {
    project_root: String,
    project_root_lossy: bool,
    total_sizes: JsonSizes,
    artifact_count: usize,
}

#[derive(Serialize)]
struct JsonInspectReport {
    schema_version: u32,
    root: String,
    root_lossy: bool,
    total_files: u64,
    wof_compressed_files: u64,
    logical_bytes: u64,
    allocated_bytes: u64,
    by_algorithm: BTreeMap<&'static str, u64>,
    skipped: BTreeMap<&'static str, u64>,
    cancelled: bool,
}

#[derive(Serialize)]
struct JsonPlannedAction {
    path: String,
    path_lossy: bool,
    action: &'static str,
    estimated_bytes: u64,
}

#[derive(Serialize)]
struct JsonSkippedPlanItem {
    path: String,
    path_lossy: bool,
    reason: &'static str,
}

#[derive(Serialize)]
struct JsonPlanReport {
    schema_version: u32,
    dry_run: bool,
    action: &'static str,
    actions: Vec<JsonPlannedAction>,
    skipped: Vec<JsonSkippedPlanItem>,
    estimated_bytes: u64,
    warnings: Vec<String>,
    cancelled: bool,
}

#[derive(Serialize)]
struct JsonCompactionOutcome {
    path: String,
    path_lossy: bool,
    files_processed: u64,
    files_modified: u64,
    bytes_before: u64,
    bytes_after: u64,
    bytes_saved: u64,
    skipped: BTreeMap<&'static str, u64>,
    cancelled: bool,
}

#[derive(Serialize)]
struct JsonCompactionReport {
    schema_version: u32,
    dry_run: bool,
    action: &'static str,
    outcomes: Vec<JsonCompactionOutcome>,
    files_processed: u64,
    files_modified: u64,
    bytes_before: u64,
    bytes_after: u64,
    bytes_saved: u64,
    skipped: BTreeMap<&'static str, u64>,
    warnings: Vec<String>,
    cancelled: bool,
}

#[derive(Serialize)]
struct JsonPurgeOutcome {
    path: String,
    path_lossy: bool,
    mode: &'static str,
    deleted: bool,
    files_deleted: u64,
    dirs_deleted: u64,
    skipped: BTreeMap<&'static str, u64>,
    cancelled: bool,
}

#[derive(Serialize)]
struct JsonPurgeReport {
    schema_version: u32,
    dry_run: bool,
    mode: &'static str,
    outcomes: Vec<JsonPurgeOutcome>,
    artifacts_deleted: u64,
    files_deleted: u64,
    dirs_deleted: u64,
    skipped: BTreeMap<&'static str, u64>,
    warnings: Vec<String>,
    cancelled: bool,
}

impl From<SizeMetrics> for JsonSizes {
    fn from(s: SizeMetrics) -> Self {
        Self {
            logical_bytes: s.logical_bytes,
            allocated_bytes: s.allocated_bytes,
            unique_allocated_bytes: s.unique_allocated_bytes,
            shared_hardlink_bytes: s.shared_hardlink_bytes,
            file_count: s.file_count,
            hardlinked_file_count: s.hardlinked_file_count,
        }
    }
}

impl From<&ArtifactMatch> for JsonArtifact {
    fn from(a: &ArtifactMatch) -> Self {
        let (path, path_lossy) = a.path.display_dos_lossy();
        let (project_root, _) = a.project_root.display_dos_lossy();
        Self {
            detector_id: a.detector_id,
            ecosystem: a.ecosystem.as_str(),
            path,
            path_lossy,
            project_root,
            sizes: a.sizes.into(),
            dormancy_band: a.dormancy_band.as_str(),
            age_days: a.age_days,
            activity_source: a.activity_source.as_str(),
            self_excluded: a.self_excluded,
            skipped: map_skip_keys(&a.skipped),
        }
    }
}

impl From<&ArtifactGroup> for JsonGroup {
    fn from(g: &ArtifactGroup) -> Self {
        let (project_root, project_root_lossy) = g.project_root.display_dos_lossy();
        Self {
            project_root,
            project_root_lossy,
            total_sizes: g.total_sizes.into(),
            artifact_count: g.artifacts.len(),
        }
    }
}

fn map_skip_keys(map: &BTreeMap<SkipReason, u64>) -> BTreeMap<&'static str, u64> {
    map.iter().map(|(k, v)| (k.as_str(), *v)).collect()
}

fn action_label(kind: ActionKind) -> &'static str {
    match kind {
        ActionKind::Compact { .. } => "compact",
        ActionKind::Decompress => "decompress",
        ActionKind::Purge {
            mode: PurgeMode::Trash,
        } => "purge_trash",
        ActionKind::Purge {
            mode: PurgeMode::Permanent,
        } => "purge_permanent",
    }
}

fn purge_mode_label(mode: PurgeMode) -> &'static str {
    match mode {
        PurgeMode::Trash => "trash",
        PurgeMode::Permanent => "permanent",
    }
}

pub fn render_json(snapshot: &ScanSnapshot, out: &mut impl Write) -> std::io::Result<()> {
    let report = JsonReport {
        schema_version: SCHEMA_VERSION,
        roots: snapshot
            .roots
            .iter()
            .map(|r| {
                let (path, path_lossy) = r.display_dos_lossy();
                JsonPath { path, path_lossy }
            })
            .collect(),
        artifacts: snapshot.artifacts.iter().map(JsonArtifact::from).collect(),
        groups: snapshot.groups.iter().map(JsonGroup::from).collect(),
        total_sizes: snapshot.total_sizes.into(),
        skipped: map_skip_keys(&snapshot.skipped),
        warnings: snapshot.warnings.clone(),
        cancelled: snapshot.cancelled,
    };
    serde_json::to_writer_pretty(&mut *out, &report).map_err(std::io::Error::other)?;
    writeln!(out)
}

pub fn render_table(snapshot: &ScanSnapshot, out: &mut impl Write) -> std::io::Result<()> {
    if snapshot.artifacts.is_empty() {
        writeln!(out, "No build artifacts found.")?;
    } else {
        writeln!(
            out,
            "{:<13} {:>10} {:>10} {:<9} {:>5}  PATH",
            "ECOSYSTEM", "ALLOC", "UNIQUE", "BAND", "AGE"
        )?;
        writeln!(out, "{}", "-".repeat(88))?;
        for a in &snapshot.artifacts {
            let age = a
                .age_days
                .map_or_else(|| "-".to_owned(), |d| format!("{d}d"));
            let suffix = if a.self_excluded {
                " [self-excluded]"
            } else {
                ""
            };
            writeln!(
                out,
                "{:<13} {:>10} {:>10} {:<9} {:>5}  {}{}",
                a.ecosystem.as_str(),
                format_bytes(a.sizes.allocated_bytes),
                format_bytes(a.sizes.unique_allocated_bytes),
                a.dormancy_band.as_str(),
                age,
                a.path,
                suffix
            )?;
        }
        writeln!(out, "{}", "-".repeat(88))?;
        writeln!(
            out,
            "Total: {} artifacts | Allocated: {} | Unique (reclaimable): {} | Shared hardlinks: {}",
            snapshot.artifacts.len(),
            format_bytes(snapshot.total_sizes.allocated_bytes),
            format_bytes(snapshot.total_sizes.unique_allocated_bytes),
            format_bytes(snapshot.total_sizes.shared_hardlink_bytes),
        )?;
    }

    write_skipped_line(&snapshot.skipped, out)?;
    if snapshot.cancelled {
        writeln!(out, "Scan interrupted by user.")?;
    }
    Ok(())
}

pub fn render_inspect_json(report: &DirInspectReport, out: &mut impl Write) -> std::io::Result<()> {
    let (root, root_lossy) = report.root.as_ref().map_or_else(
        || (String::new(), false),
        siltmark_core::VerbatimPath::display_dos_lossy,
    );
    let dto = JsonInspectReport {
        schema_version: SCHEMA_VERSION,
        root,
        root_lossy,
        total_files: report.total_files,
        wof_compressed_files: report.wof_compressed_files,
        logical_bytes: report.logical_bytes,
        allocated_bytes: report.allocated_bytes,
        by_algorithm: report
            .by_algorithm
            .iter()
            .map(|(k, v)| (k.as_str(), *v))
            .collect(),
        skipped: map_skip_keys(&report.skipped),
        cancelled: report.cancelled,
    };
    serde_json::to_writer_pretty(&mut *out, &dto).map_err(std::io::Error::other)?;
    writeln!(out)
}

pub fn render_inspect_table(
    report: &DirInspectReport,
    out: &mut impl Write,
) -> std::io::Result<()> {
    let root = report
        .root
        .as_ref()
        .map_or_else(|| "(unknown)".to_owned(), ToString::to_string);
    writeln!(out, "Inspect: {root}")?;
    writeln!(
        out,
        "Files: {} ({} WOF-compressed) | Logical: {} | Allocated: {}",
        report.total_files,
        report.wof_compressed_files,
        format_bytes(report.logical_bytes),
        format_bytes(report.allocated_bytes),
    )?;
    if !report.by_algorithm.is_empty() {
        let algos: Vec<String> = report
            .by_algorithm
            .iter()
            .map(|(k, v)| format!("{}={v}", k.as_str()))
            .collect();
        writeln!(out, "Algorithms: {}", algos.join(", "))?;
    }
    write_skipped_line(&report.skipped, out)?;
    if report.cancelled {
        writeln!(out, "Inspect interrupted by user.")?;
    }
    Ok(())
}

pub fn render_plan_json(
    action: ActionKind,
    plan: &ActionPlan,
    warnings: &[String],
    cancelled: bool,
    out: &mut impl Write,
) -> std::io::Result<()> {
    let estimated_bytes = plan
        .actions
        .iter()
        .fold(0u64, |acc, a| acc.saturating_add(a.estimated_bytes));
    let dto = JsonPlanReport {
        schema_version: SCHEMA_VERSION,
        dry_run: true,
        action: action_label(action),
        actions: plan
            .actions
            .iter()
            .map(|a| {
                let (path, path_lossy) = a.path.display_dos_lossy();
                JsonPlannedAction {
                    path,
                    path_lossy,
                    action: action_label(a.kind),
                    estimated_bytes: a.estimated_bytes,
                }
            })
            .collect(),
        skipped: plan
            .skipped
            .iter()
            .map(|s| {
                let (path, path_lossy) = s.path.display_dos_lossy();
                JsonSkippedPlanItem {
                    path,
                    path_lossy,
                    reason: s.reason.as_str(),
                }
            })
            .collect(),
        estimated_bytes,
        warnings: warnings.to_vec(),
        cancelled,
    };
    serde_json::to_writer_pretty(&mut *out, &dto).map_err(std::io::Error::other)?;
    writeln!(out)
}

pub fn render_plan_table(
    action: ActionKind,
    plan: &ActionPlan,
    cancelled: bool,
    out: &mut impl Write,
) -> std::io::Result<()> {
    writeln!(
        out,
        "[DRY-RUN] Action: {} ({} targets; pass --apply to execute)",
        action_label(action),
        plan.actions.len()
    )?;
    for a in &plan.actions {
        writeln!(out, "  {:>10}  {}", format_bytes(a.estimated_bytes), a.path)?;
    }
    for s in &plan.skipped {
        writeln!(out, "  [skip: {}]  {}", s.reason.as_str(), s.path)?;
    }
    if cancelled {
        writeln!(out, "Operation interrupted by user.")?;
    }
    Ok(())
}

pub fn render_compaction_json(
    action: &'static str,
    outcomes: &[CompactionOutcome],
    skipped: &BTreeMap<SkipReason, u64>,
    warnings: &[String],
    cancelled: bool,
    out: &mut impl Write,
) -> std::io::Result<()> {
    let mut files_processed = 0u64;
    let mut files_modified = 0u64;
    let mut bytes_before = 0u64;
    let mut bytes_after = 0u64;
    let mut dto_outcomes = Vec::with_capacity(outcomes.len());
    for o in outcomes {
        files_processed = files_processed.saturating_add(o.files_processed);
        files_modified = files_modified.saturating_add(o.files_modified);
        bytes_before = bytes_before.saturating_add(o.bytes_before);
        bytes_after = bytes_after.saturating_add(o.bytes_after);
        let (path, path_lossy) = o.path.as_ref().map_or_else(
            || (String::new(), false),
            siltmark_core::VerbatimPath::display_dos_lossy,
        );
        dto_outcomes.push(JsonCompactionOutcome {
            path,
            path_lossy,
            files_processed: o.files_processed,
            files_modified: o.files_modified,
            bytes_before: o.bytes_before,
            bytes_after: o.bytes_after,
            bytes_saved: o.bytes_saved(),
            skipped: map_skip_keys(&o.skipped),
            cancelled: o.cancelled,
        });
    }
    let dto = JsonCompactionReport {
        schema_version: SCHEMA_VERSION,
        dry_run: false,
        action,
        outcomes: dto_outcomes,
        files_processed,
        files_modified,
        bytes_before,
        bytes_after,
        bytes_saved: bytes_before.saturating_sub(bytes_after),
        skipped: map_skip_keys(skipped),
        warnings: warnings.to_vec(),
        cancelled,
    };
    serde_json::to_writer_pretty(&mut *out, &dto).map_err(std::io::Error::other)?;
    writeln!(out)
}

pub fn render_compaction_table(
    action: &'static str,
    outcomes: &[CompactionOutcome],
    skipped: &BTreeMap<SkipReason, u64>,
    cancelled: bool,
    out: &mut impl Write,
) -> std::io::Result<()> {
    let mut total_mod = 0u64;
    let mut total_before = 0u64;
    let mut total_after = 0u64;
    for o in outcomes {
        total_mod = total_mod.saturating_add(o.files_modified);
        total_before = total_before.saturating_add(o.bytes_before);
        total_after = total_after.saturating_add(o.bytes_after);
        let p = o
            .path
            .as_ref()
            .map_or_else(|| "(unknown)".to_owned(), ToString::to_string);
        writeln!(
            out,
            "{action}: {} modified | {} -> {}  {p}",
            o.files_modified,
            format_bytes(o.bytes_before),
            format_bytes(o.bytes_after)
        )?;
    }
    writeln!(
        out,
        "Total {action}: {} artifacts | {} files modified | {} -> {}",
        outcomes.len(),
        total_mod,
        format_bytes(total_before),
        format_bytes(total_after)
    )?;
    write_skipped_line(skipped, out)?;
    if cancelled {
        writeln!(out, "Operation interrupted by user.")?;
    }
    Ok(())
}

pub fn render_purge_json(
    mode: PurgeMode,
    outcomes: &[PurgeOutcome],
    skipped: &BTreeMap<SkipReason, u64>,
    warnings: &[String],
    cancelled: bool,
    out: &mut impl Write,
) -> std::io::Result<()> {
    let mut artifacts_deleted = 0u64;
    let mut files_deleted = 0u64;
    let mut dirs_deleted = 0u64;
    let mut dto_outcomes = Vec::with_capacity(outcomes.len());
    for o in outcomes {
        if o.deleted {
            artifacts_deleted = artifacts_deleted.saturating_add(1);
        }
        files_deleted = files_deleted.saturating_add(o.files_deleted);
        dirs_deleted = dirs_deleted.saturating_add(o.dirs_deleted);
        let (path, path_lossy) = o.path.as_ref().map_or_else(
            || (String::new(), false),
            siltmark_core::VerbatimPath::display_dos_lossy,
        );
        dto_outcomes.push(JsonPurgeOutcome {
            path,
            path_lossy,
            mode: purge_mode_label(o.mode.unwrap_or(mode)),
            deleted: o.deleted,
            files_deleted: o.files_deleted,
            dirs_deleted: o.dirs_deleted,
            skipped: map_skip_keys(&o.skipped),
            cancelled: o.cancelled,
        });
    }
    let dto = JsonPurgeReport {
        schema_version: SCHEMA_VERSION,
        dry_run: false,
        mode: purge_mode_label(mode),
        outcomes: dto_outcomes,
        artifacts_deleted,
        files_deleted,
        dirs_deleted,
        skipped: map_skip_keys(skipped),
        warnings: warnings.to_vec(),
        cancelled,
    };
    serde_json::to_writer_pretty(&mut *out, &dto).map_err(std::io::Error::other)?;
    writeln!(out)
}

pub fn render_purge_table(
    mode: PurgeMode,
    outcomes: &[PurgeOutcome],
    skipped: &BTreeMap<SkipReason, u64>,
    cancelled: bool,
    out: &mut impl Write,
) -> std::io::Result<()> {
    let mut deleted_count = 0u64;
    for o in outcomes {
        if o.deleted {
            deleted_count = deleted_count.saturating_add(1);
        }
        let status = if o.deleted { "deleted" } else { "incomplete" };
        let p = o
            .path
            .as_ref()
            .map_or_else(|| "(unknown)".to_owned(), ToString::to_string);
        writeln!(out, "purge ({}): [{status}]  {p}", purge_mode_label(mode))?;
    }
    writeln!(
        out,
        "Total purge ({}): {deleted_count}/{} artifacts deleted",
        purge_mode_label(mode),
        outcomes.len()
    )?;
    write_skipped_line(skipped, out)?;
    if cancelled {
        writeln!(out, "Operation interrupted by user.")?;
    }
    Ok(())
}

/// Format a skip-reason counter map as `"reason=count, ..."` (empty string when empty).
pub fn format_skipped_summary(skipped: &BTreeMap<SkipReason, u64>) -> String {
    skipped
        .iter()
        .map(|(k, v)| format!("{}={v}", k.as_str()))
        .collect::<Vec<_>>()
        .join(", ")
}

fn write_skipped_line(
    skipped: &BTreeMap<SkipReason, u64>,
    out: &mut impl Write,
) -> std::io::Result<()> {
    if !skipped.is_empty() {
        writeln!(out, "Skipped: {}", format_skipped_summary(skipped))?;
    }
    Ok(())
}

#[allow(clippy::cast_precision_loss)]
pub fn format_bytes(bytes: u64) -> String {
    const UNITS: [&str; 6] = ["KiB", "MiB", "GiB", "TiB", "PiB", "EiB"];
    if bytes < 1_024 {
        return format!("{bytes} B");
    }
    let mut val = bytes as f64 / 1_024.0;
    let mut unit_idx = 0usize;
    while unit_idx + 1 < UNITS.len() && (val * 10.0).round() >= 10_240.0 {
        val /= 1_024.0;
        unit_idx += 1;
    }
    let unit = UNITS.get(unit_idx).copied().unwrap_or("EiB");
    format!("{val:.1} {unit}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn format_bytes_supports_tib_within_ten_chars() {
        assert_eq!(format_bytes(0), "0 B");
        assert_eq!(format_bytes(1_023), "1023 B");
        assert_eq!(format_bytes(1_048_575), "1.0 MiB");
        assert_eq!(format_bytes(1_073_741_823), "1.0 GiB");
        assert_eq!(format_bytes(1_099_511_627_775), "1.0 TiB");
        assert_eq!(format_bytes(10 * 1_024_u64.pow(4)), "10.0 TiB");
        assert_eq!(format_bytes(1_024_u64.pow(5)), "1.0 PiB");
        assert_eq!(format_bytes(u64::MAX), "16.0 EiB");
        assert!(format_bytes(u64::MAX).len() <= 10);
        assert!(format_bytes(99 * 1_024_u64.pow(4)).len() <= 10);
    }
}
