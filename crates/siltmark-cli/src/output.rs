use std::collections::BTreeMap;
use std::io::Write;

use serde::Serialize;
use siltmark_core::{ArtifactGroup, ArtifactMatch, ScanSnapshot, SizeMetrics};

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
            skipped: a.skipped.iter().map(|(k, v)| (k.as_str(), *v)).collect(),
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
        skipped: snapshot
            .skipped
            .iter()
            .map(|(k, v)| (k.as_str(), *v))
            .collect(),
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

    if !snapshot.skipped.is_empty() {
        let summary: Vec<String> = snapshot
            .skipped
            .iter()
            .map(|(k, v)| format!("{}={v}", k.as_str()))
            .collect();
        writeln!(out, "Skipped: {}", summary.join(", "))?;
    }
    if snapshot.cancelled {
        writeln!(out, "Scan interrupted by user.")?;
    }
    Ok(())
}

#[allow(clippy::cast_precision_loss)]
fn format_bytes(bytes: u64) -> String {
    const KIB: f64 = 1_024.0;
    const MIB: f64 = KIB * 1_024.0;
    const GIB: f64 = MIB * 1_024.0;
    let b = bytes as f64;
    if b >= GIB {
        format!("{:.1} GiB", b / GIB)
    } else if b >= MIB {
        format!("{:.1} MiB", b / MIB)
    } else if b >= KIB {
        format!("{:.1} KiB", b / KIB)
    } else {
        format!("{bytes} B")
    }
}
