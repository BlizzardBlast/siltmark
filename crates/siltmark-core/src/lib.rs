#![forbid(unsafe_code)]

pub mod accounting;
pub mod deny_list;
pub mod detector;
pub mod dormancy;
pub mod error;
pub mod path;
pub mod planner;
pub mod traits;
pub mod types;

pub use accounting::{
    GlobalSizeAggregator, HardlinkLedger, SharedFileEntry, collapse_overlapping_roots,
    rollup_outer_wins,
};
pub use deny_list::SystemDenyList;
pub use detector::{ArtifactDetector, DetectorHit, DetectorRegistry, DirContext};
pub use dormancy::{ActivityMap, ActivityRecord, DormancyScorer, DormancyThresholds};
pub use error::{CompactionError, CoreError, PathError, PurgeError, ScanError};
pub use path::VerbatimPath;
pub use planner::{ActionKind, ActionPlan, ActionPlanner, PlanPolicy, PlannedAction, PurgeMode};
pub use traits::{
    ActivityReader, CanonicalRootInfo, CompactionBackend, CompactionInspector,
    FileCompactionStatus, NoopProgressSink, PathCanonicalizer, ProgressSink, PurgeBackend,
    VolumeScanner,
};
pub use types::{
    ActivitySource, ArtifactGroup, ArtifactMatch, CancellationToken, CompactionOutcome,
    CompressionAlgorithm, DirInspectReport, DormancyBand, Ecosystem, FileId, FileIdentity,
    ProgressEvent, PurgeOutcome, ScanRequest, ScanSnapshot, SizeMetrics, SkipReason,
    VolumeIdentity,
};
