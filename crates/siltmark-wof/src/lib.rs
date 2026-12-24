#![deny(unsafe_code)]

use siltmark_core::{
    CompactionBackend, CompactionError, CompactionInspector, CompressionAlgorithm,
    FileCompactionStatus, PurgeBackend, PurgeError, PurgeMode, VerbatimPath,
};

/// Handle-pinned Windows Overlay Filter (WOF) compaction backend (implemented in Phase 3).
#[derive(Debug, Default, Clone, Copy)]
pub struct WofCompactionBackend;

impl CompactionInspector for WofCompactionBackend {
    fn inspect(&self, _path: &VerbatimPath) -> Result<FileCompactionStatus, CompactionError> {
        Err(CompactionError::Unsupported("implemented in Phase 3"))
    }
}

impl CompactionBackend for WofCompactionBackend {
    fn compact(
        &self,
        _path: &VerbatimPath,
        _algo: CompressionAlgorithm,
        _recompress: bool,
        _include_hardlinks: bool,
    ) -> Result<FileCompactionStatus, CompactionError> {
        Err(CompactionError::Unsupported("implemented in Phase 3"))
    }

    fn decompress(&self, _path: &VerbatimPath) -> Result<FileCompactionStatus, CompactionError> {
        Err(CompactionError::Unsupported("implemented in Phase 3"))
    }
}

/// Safe Windows Recycle Bin / bottom-up permanent purge backend (implemented in Phase 3).
#[derive(Debug, Default, Clone, Copy)]
pub struct Win32PurgeBackend;

impl PurgeBackend for Win32PurgeBackend {
    fn purge_dir(&self, _path: &VerbatimPath, _mode: PurgeMode) -> Result<(), PurgeError> {
        Err(PurgeError::Unsupported("implemented in Phase 3"))
    }
}
