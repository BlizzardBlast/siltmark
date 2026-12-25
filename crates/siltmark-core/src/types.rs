use std::collections::BTreeMap;
use std::fmt;
use std::path::PathBuf;
use std::str::FromStr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use crate::path::VerbatimPath;

/// 64-bit NTFS volume serial number (`FileIdInfo::VolumeSerialNumber` / `$Boot`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct VolumeIdentity(pub u64);

/// 128-bit NTFS file identifier (`FILE_ID_128`).
/// On NTFS, the lower 64 bits align with the native MFT File Reference Number.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FileId(pub u128);

/// Globally unique file identity across volumes (`INV-08`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FileIdentity {
    pub volume: VolumeIdentity,
    pub file_id: FileId,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Ecosystem {
    Rust,
    JsTs,
    Python,
    DotNet,
    Java,
    Cpp,
    DartFlutter,
    Zig,
}

impl Ecosystem {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Rust => "rust",
            Self::JsTs => "js-ts",
            Self::Python => "python",
            Self::DotNet => "dotnet",
            Self::Java => "java",
            Self::Cpp => "cpp",
            Self::DartFlutter => "dart-flutter",
            Self::Zig => "zig",
        }
    }

    pub const ALL: [Self; 8] = [
        Self::Rust,
        Self::JsTs,
        Self::Python,
        Self::DotNet,
        Self::Java,
        Self::Cpp,
        Self::DartFlutter,
        Self::Zig,
    ];
}

impl fmt::Display for Ecosystem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Ecosystem {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "rust" | "cargo" => Ok(Self::Rust),
            "js" | "ts" | "jsts" | "js-ts" | "node" | "javascript" | "typescript" => Ok(Self::JsTs),
            "python" | "py" => Ok(Self::Python),
            "dotnet" | "net" | "csharp" | "cs" | "fsharp" => Ok(Self::DotNet),
            "java" | "maven" | "gradle" => Ok(Self::Java),
            "cpp" | "c++" | "c" | "cmake" => Ok(Self::Cpp),
            "dart" | "flutter" | "dart-flutter" | "dartflutter" => Ok(Self::DartFlutter),
            "zig" => Ok(Self::Zig),
            other => Err(format!(
                "unknown ecosystem '{other}' (expected: rust, node, python, dotnet, java, cpp, flutter, zig)"
            )),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum CompressionAlgorithm {
    #[default]
    Lzx,
    Xpress16k,
    Xpress8k,
    Xpress4k,
}

impl CompressionAlgorithm {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Lzx => "lzx",
            Self::Xpress16k => "xpress16k",
            Self::Xpress8k => "xpress8k",
            Self::Xpress4k => "xpress4k",
        }
    }
}

impl fmt::Display for CompressionAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for CompressionAlgorithm {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "lzx" => Ok(Self::Lzx),
            "xpress16k" => Ok(Self::Xpress16k),
            "xpress8k" => Ok(Self::Xpress8k),
            "xpress4k" => Ok(Self::Xpress4k),
            other => Err(format!(
                "unknown compression algorithm '{other}' (expected: lzx, xpress16k, xpress8k, xpress4k)"
            )),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DormancyBand {
    Active,
    Cooling,
    Dormant,
    Stale,
    Unknown,
}

impl DormancyBand {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Cooling => "cooling",
            Self::Dormant => "dormant",
            Self::Stale => "stale",
            Self::Unknown => "unknown",
        }
    }
}

impl fmt::Display for DormancyBand {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ActivitySource {
    UsnJournal,
    GitMetadata,
    SourceMtime,
    ArtifactMtime,
    Unknown,
}

impl ActivitySource {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UsnJournal => "usn_journal",
            Self::GitMetadata => "git_metadata",
            Self::SourceMtime => "source_mtime",
            Self::ArtifactMtime => "artifact_mtime",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SkipReason {
    // Actionable partial failures -> Exit Code 3
    Locked,
    AccessDenied,
    TrashUnavailable,
    IoError,
    // Benign / safety skips -> Exit Code 0
    ReparsePoint,
    CloudPlaceholder,
    DeniedSystemPath,
    VolumeBoundary,
    SelfExcluded,
    HardlinkSkipped,
    SystemAttribute,
    Encrypted,
    Sparse,
    NtfsCompressed,
    AlternateDataStream,
    TooSmall,
    AlreadyCompacted,
    NotBeneficial,
    UnknownDormancy,
}

impl SkipReason {
    /// Returns `true` only for actionable partial failures that trigger Exit Code `3`.
    /// Normal safety/optimization skips return `false` and keep Exit Code `0`.
    pub const fn is_partial_failure(self) -> bool {
        matches!(
            self,
            Self::Locked | Self::AccessDenied | Self::TrashUnavailable | Self::IoError
        )
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Locked => "locked",
            Self::AccessDenied => "access_denied",
            Self::TrashUnavailable => "trash_unavailable",
            Self::IoError => "io_error",
            Self::ReparsePoint => "reparse_point",
            Self::CloudPlaceholder => "cloud_placeholder",
            Self::DeniedSystemPath => "denied_system_path",
            Self::VolumeBoundary => "volume_boundary",
            Self::SelfExcluded => "self_excluded",
            Self::HardlinkSkipped => "hardlink_skipped",
            Self::SystemAttribute => "system_attribute",
            Self::Encrypted => "encrypted",
            Self::Sparse => "sparse",
            Self::NtfsCompressed => "ntfs_compressed",
            Self::AlternateDataStream => "alternate_data_stream",
            Self::TooSmall => "too_small",
            Self::AlreadyCompacted => "already_compacted",
            Self::NotBeneficial => "not_beneficial",
            Self::UnknownDormancy => "unknown_dormancy",
        }
    }
}

/// Saturating byte and file counters separating unique reclaimable space from shared hardlinks.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SizeMetrics {
    pub logical_bytes: u64,
    pub allocated_bytes: u64,
    pub unique_allocated_bytes: u64,
    pub shared_hardlink_bytes: u64,
    pub file_count: u64,
    pub hardlinked_file_count: u64,
}

impl SizeMetrics {
    pub fn merge(&mut self, other: &Self) {
        self.logical_bytes = self.logical_bytes.saturating_add(other.logical_bytes);
        self.allocated_bytes = self.allocated_bytes.saturating_add(other.allocated_bytes);
        self.unique_allocated_bytes = self
            .unique_allocated_bytes
            .saturating_add(other.unique_allocated_bytes);
        self.shared_hardlink_bytes = self
            .shared_hardlink_bytes
            .saturating_add(other.shared_hardlink_bytes);
        self.file_count = self.file_count.saturating_add(other.file_count);
        self.hardlinked_file_count = self
            .hardlinked_file_count
            .saturating_add(other.hardlinked_file_count);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArtifactMatch {
    pub detector_id: &'static str,
    pub ecosystem: Ecosystem,
    pub path: VerbatimPath,
    pub project_root: VerbatimPath,
    pub sizes: SizeMetrics,
    pub dormancy_band: DormancyBand,
    pub age_days: Option<u64>,
    pub activity_source: ActivitySource,
    pub self_excluded: bool,
    pub skipped: BTreeMap<SkipReason, u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArtifactGroup {
    pub project_root: VerbatimPath,
    pub total_sizes: SizeMetrics,
    pub artifacts: Vec<ArtifactMatch>,
}

impl ArtifactGroup {
    /// Group flat artifact matches by `project_root`, sorted deterministically.
    pub fn from_matches(matches: &[ArtifactMatch]) -> Vec<Self> {
        let mut by_root: BTreeMap<VerbatimPath, Vec<ArtifactMatch>> = BTreeMap::new();
        for m in matches {
            by_root
                .entry(m.project_root.clone())
                .or_default()
                .push(m.clone());
        }
        let mut groups: Vec<Self> = by_root
            .into_iter()
            .map(|(project_root, mut artifacts)| {
                artifacts.sort_by(|a, b| {
                    b.sizes
                        .allocated_bytes
                        .cmp(&a.sizes.allocated_bytes)
                        .then_with(|| a.path.cmp(&b.path))
                });
                let mut total_sizes = SizeMetrics::default();
                for a in &artifacts {
                    total_sizes.merge(&a.sizes);
                }
                Self {
                    project_root,
                    total_sizes,
                    artifacts,
                }
            })
            .collect();
        groups.sort_by(|a, b| {
            b.total_sizes
                .allocated_bytes
                .cmp(&a.total_sizes.allocated_bytes)
                .then_with(|| a.project_root.cmp(&b.project_root))
        });
        groups
    }
}

#[derive(Debug, Clone)]
pub struct ScanRequest {
    pub roots: Vec<PathBuf>,
    pub ecosystems: Option<Vec<Ecosystem>>,
    pub min_size_bytes: u64,
    pub min_age_days: Option<u64>,
    pub use_mft: bool,
}

impl ScanRequest {
    pub fn matches_ecosystem(&self, ecosystem: Ecosystem) -> bool {
        match &self.ecosystems {
            None => true,
            Some(list) => list.contains(&ecosystem),
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct ScanSnapshot {
    pub roots: Vec<VerbatimPath>,
    pub artifacts: Vec<ArtifactMatch>,
    pub groups: Vec<ArtifactGroup>,
    pub total_sizes: SizeMetrics,
    pub skipped: BTreeMap<SkipReason, u64>,
    pub warnings: Vec<String>,
    pub cancelled: bool,
}

impl ScanSnapshot {
    pub fn has_partial_failure(&self) -> bool {
        self.skipped
            .iter()
            .any(|(reason, count)| *count > 0 && reason.is_partial_failure())
    }
}

/// Cooperative cancellation flag shared across scanner threads and Ctrl-C handler.
#[derive(Debug, Clone, Default)]
pub struct CancellationToken {
    flag: Arc<AtomicBool>,
}

impl CancellationToken {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn cancel(&self) {
        self.flag.store(true, Ordering::Release);
    }

    pub fn is_cancelled(&self) -> bool {
        self.flag.load(Ordering::Acquire)
    }
}

#[derive(Debug, Clone)]
pub enum ProgressEvent {
    ScanningRoot {
        root: VerbatimPath,
    },
    ArtifactFound {
        path: VerbatimPath,
        ecosystem: Ecosystem,
    },
    Warning {
        message: String,
    },
}

/// Summary of a read-only directory WOF inspection.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DirInspectReport {
    pub root: Option<VerbatimPath>,
    pub total_files: u64,
    pub wof_compressed_files: u64,
    pub logical_bytes: u64,
    pub allocated_bytes: u64,
    pub by_algorithm: BTreeMap<CompressionAlgorithm, u64>,
    pub skipped: BTreeMap<SkipReason, u64>,
    pub cancelled: bool,
}

impl DirInspectReport {
    pub fn has_partial_failure(&self) -> bool {
        self.skipped
            .iter()
            .any(|(reason, count)| *count > 0 && reason.is_partial_failure())
    }
}

/// Result summary for compacting or decompressing a single artifact directory.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CompactionOutcome {
    pub path: Option<VerbatimPath>,
    pub files_processed: u64,
    pub files_modified: u64,
    pub bytes_before: u64,
    pub bytes_after: u64,
    pub skipped: BTreeMap<SkipReason, u64>,
    pub cancelled: bool,
}

impl CompactionOutcome {
    pub fn bytes_saved(&self) -> u64 {
        self.bytes_before.saturating_sub(self.bytes_after)
    }

    pub fn has_partial_failure(&self) -> bool {
        self.skipped
            .iter()
            .any(|(reason, count)| *count > 0 && reason.is_partial_failure())
    }
}

/// Result summary for purging a single artifact directory.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PurgeOutcome {
    pub path: Option<VerbatimPath>,
    pub mode: Option<crate::planner::PurgeMode>,
    pub deleted: bool,
    pub files_deleted: u64,
    pub dirs_deleted: u64,
    pub skipped: BTreeMap<SkipReason, u64>,
    pub cancelled: bool,
}

impl PurgeOutcome {
    pub fn has_partial_failure(&self) -> bool {
        self.skipped
            .iter()
            .any(|(reason, count)| *count > 0 && reason.is_partial_failure())
    }
}
