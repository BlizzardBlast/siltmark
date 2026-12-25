use std::path::Path;

use crate::deny_list::SystemDenyList;
use crate::detector::DetectorRegistry;
use crate::dormancy::ActivityMap;
use crate::error::{CompactionError, PurgeError, ScanError};
use crate::path::VerbatimPath;
use crate::planner::PurgeMode;
use crate::types::{
    CancellationToken, CompressionAlgorithm, ProgressEvent, ScanRequest, ScanSnapshot,
    VolumeIdentity,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanonicalRootInfo {
    pub path: VerbatimPath,
    pub volume: VolumeIdentity,
    pub filesystem: String,
    pub cluster_size_bytes: u64,
}

/// Resolves user-supplied root paths into canonical `VerbatimPath` + volume metadata.
pub trait PathCanonicalizer: Send + Sync {
    fn canonicalize_dir(&self, path: &Path) -> Result<CanonicalRootInfo, ScanError>;
    fn canonicalize_file(&self, path: &Path) -> Result<VerbatimPath, ScanError>;
}

/// Streaming/pruning directory or `$MFT` scanner (`WalkDirScanner` in Phase 1,
/// `MftVolumeScanner` in Phase 2).
pub trait VolumeScanner {
    fn scan(
        &self,
        request: &ScanRequest,
        detectors: &DetectorRegistry,
        deny_list: &SystemDenyList,
        activity_reader: &dyn ActivityReader,
        cancel: &CancellationToken,
        progress: &dyn ProgressSink,
    ) -> Result<ScanSnapshot, ScanError>;
}

/// Reads project-level dormancy timestamps (`FsActivityReader` in Phase 1,
/// `UsnActivityReader` in Phase 2).
pub trait ActivityReader: Send + Sync {
    fn read_activity(
        &self,
        project_roots: &[VerbatimPath],
        deny_list: &SystemDenyList,
        cancel: &CancellationToken,
    ) -> ActivityMap;

    /// Returns `true` if this reader already incorporates NTFS USN journal activity for
    /// `root`, so `MftVolumeScanner` should skip running an additional live USN journal scan.
    fn includes_usn_for_root(&self, _root: &VerbatimPath) -> bool {
        false
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileCompactionStatus {
    pub is_wof_compressed: bool,
    pub algorithm: Option<CompressionAlgorithm>,
    pub logical_bytes: u64,
    pub allocated_bytes: u64,
}

/// Read-only inspection side of compaction (ISP split).
pub trait CompactionInspector: Send + Sync {
    fn inspect(&self, path: &VerbatimPath) -> Result<FileCompactionStatus, CompactionError>;
}

/// Mutating compaction backend (Phase 3 WOF FSCTL implementation).
pub trait CompactionBackend: CompactionInspector {
    fn compact(
        &self,
        path: &VerbatimPath,
        algo: CompressionAlgorithm,
        recompress: bool,
        include_hardlinks: bool,
    ) -> Result<FileCompactionStatus, CompactionError>;

    fn decompress(&self, path: &VerbatimPath) -> Result<FileCompactionStatus, CompactionError>;
}

/// Artifact directory purge backend (Phase 3 Recycle Bin / bottom-up Win32 deleter).
pub trait PurgeBackend: Send + Sync {
    fn purge_dir(&self, path: &VerbatimPath, mode: PurgeMode) -> Result<(), PurgeError>;
}

/// Thread-safe progress sink for batched updates.
pub trait ProgressSink: Send + Sync {
    fn emit(&self, event: ProgressEvent);
}

#[derive(Debug, Default, Clone, Copy)]
pub struct NoopProgressSink;

impl ProgressSink for NoopProgressSink {
    fn emit(&self, _event: ProgressEvent) {}
}
