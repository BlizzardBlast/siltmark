use std::collections::HashSet;

use crate::types::{ArtifactMatch, FileIdentity, SizeMetrics};

/// Tracks seen `(VolumeIdentity, FileId)` entries to deduplicate hardlinked byte totals (`INV-08`).
#[derive(Debug, Default)]
pub struct HardlinkLedger {
    seen: HashSet<FileIdentity>,
}

impl HardlinkLedger {
    pub fn new() -> Self {
        Self::default()
    }

    /// Record a file into `metrics`.
    ///
    /// - `logical_bytes` is incremented once per unique `FileIdentity`.
    /// - `allocated_bytes` is incremented once per unique `FileIdentity`.
    /// - `unique_allocated_bytes` counts only files with `link_count <= 1` (reclaimable on delete).
    /// - `shared_hardlink_bytes` counts files with `link_count > 1` (for example `pnpm` store links).
    /// - Returns `true` if this was the first time `identity` was observed.
    pub fn record_file(
        &mut self,
        metrics: &mut SizeMetrics,
        identity: FileIdentity,
        logical_bytes: u64,
        allocated_bytes: u64,
        link_count: u32,
    ) -> bool {
        metrics.file_count = metrics.file_count.saturating_add(1);
        let is_hardlinked = link_count > 1;
        if is_hardlinked {
            metrics.hardlinked_file_count = metrics.hardlinked_file_count.saturating_add(1);
        }
        if !self.seen.insert(identity) {
            return false;
        }
        metrics.logical_bytes = metrics.logical_bytes.saturating_add(logical_bytes);
        metrics.allocated_bytes = metrics.allocated_bytes.saturating_add(allocated_bytes);
        if is_hardlinked {
            metrics.shared_hardlink_bytes = metrics
                .shared_hardlink_bytes
                .saturating_add(allocated_bytes);
        } else {
            metrics.unique_allocated_bytes = metrics
                .unique_allocated_bytes
                .saturating_add(allocated_bytes);
        }
        true
    }
}

/// Apply the outer-wins rule: discard any artifact strictly nested inside an already-accepted
/// outer artifact, while keeping sibling monorepo packages distinct.
pub fn rollup_outer_wins(mut matches: Vec<ArtifactMatch>) -> Vec<ArtifactMatch> {
    matches.sort_by(|a, b| {
        a.path
            .depth()
            .cmp(&b.path.depth())
            .then_with(|| a.path.cmp(&b.path))
    });

    let mut accepted: Vec<ArtifactMatch> = Vec::with_capacity(matches.len());
    for candidate in matches {
        let nested_or_dup = accepted
            .iter()
            .any(|outer| candidate.path.starts_with_component_ci(&outer.path));
        if !nested_or_dup {
            accepted.push(candidate);
        }
    }
    accepted
}
