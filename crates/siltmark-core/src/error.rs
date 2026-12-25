use std::path::PathBuf;

use thiserror::Error;

use crate::types::SkipReason;

#[derive(Debug, Error)]
pub enum CoreError {
    #[error(transparent)]
    Path(#[from] PathError),
    #[error(transparent)]
    Scan(#[from] ScanError),
    #[error(transparent)]
    Compaction(#[from] CompactionError),
    #[error(transparent)]
    Purge(#[from] PurgeError),
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum PathError {
    #[error("path is empty")]
    Empty,
    #[error("path is missing the extended-length drive prefix (\\\\?\\X:\\)")]
    MissingVerbatimPrefix,
    #[error("UNC paths are not supported")]
    UncNotSupported,
    #[error("device namespace paths are not supported")]
    DevicePathNotSupported,
    #[error("drive letter must be ASCII A-Z")]
    InvalidDriveLetter,
    #[error("path contains relative segment '.' or '..'")]
    RelativeSegment,
    #[error("path segment is invalid: empty or contains separator")]
    InvalidSegment,
    #[error("path contains embedded NUL character")]
    EmbeddedNul,
}

#[derive(Debug, Error)]
pub enum ScanError {
    #[error("root path does not exist or cannot be accessed: {path} ({source})")]
    RootAccess {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error(
        "root path is a reparse point (junction/symlink/cloud folder); refusing to traverse: {path}"
    )]
    ReparsePointRoot { path: PathBuf },
    #[error("root path is forbidden by safety deny list (INV-02): {path}")]
    DeniedRoot { path: PathBuf },
    #[error("invalid path '{path}': {source}")]
    InvalidPath {
        path: PathBuf,
        #[source]
        source: PathError,
    },
    #[error("path canonicalization failed for '{path}': {message}")]
    Canonicalize { path: PathBuf, message: String },
    #[error("NTFS volume read failed for '{path}': {message}")]
    VolumeRead { path: PathBuf, message: String },
    #[error("directory enumeration failed for '{path}': {source}")]
    ReadDir {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("elevation required for requested operation")]
    ElevationRequired,
    #[error("signal handler installation failed: {0}")]
    SignalHandler(String),
    #[error("unsupported scan mode: {0}")]
    Unsupported(&'static str),
}

#[derive(Debug, Error)]
pub enum CompactionError {
    #[error("filesystem is not NTFS: {0}")]
    NotNtfs(String),
    #[error(
        "insufficient free disk space for decompression: need {required} bytes, available {available} bytes"
    )]
    InsufficientDiskSpace { required: u64, available: u64 },
    #[error("skipped: {}", .0.as_str())]
    Skipped(SkipReason),
    #[error("compaction operation failed: {0}")]
    Io(#[from] std::io::Error),
    #[error("unsupported compaction operation: {0}")]
    Unsupported(&'static str),
}

#[derive(Debug, Error)]
pub enum PurgeError {
    #[error("recycle bin unavailable: {0}")]
    TrashUnavailable(String),
    #[error("skipped: {}", .0.as_str())]
    Skipped(SkipReason),
    #[error("purge operation failed: {0}")]
    Io(#[from] std::io::Error),
    #[error("unsupported purge operation: {0}")]
    Unsupported(&'static str),
}
