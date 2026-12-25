use std::collections::HashSet;

use crate::traits::CanonicalRootInfo;
use crate::types::{ArtifactMatch, FileIdentity, SizeMetrics};

/// `(identity, logical_bytes, allocated_bytes)` for a file whose `link_count > 1`.
pub type SharedFileEntry = (FileIdentity, u64, u64);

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

/// Aggregates per-artifact [`SizeMetrics`] into a deduplicated volume/scan total (`INV-08`).
#[derive(Debug, Default)]
pub struct GlobalSizeAggregator {
    seen_shared: HashSet<FileIdentity>,
    total: SizeMetrics,
}

impl GlobalSizeAggregator {
    pub fn new() -> Self {
        Self::default()
    }

    /// Fold one accepted artifact and its `link_count > 1` entries into the running total.
    ///
    /// Shared hardlinks observed in multiple artifacts contribute their logical, allocated, and
    /// `shared_hardlink_bytes` exactly once to the global total. Each `FileIdentity` must appear
    /// at most once in `shared_files` (as produced when pushing only on
    /// `HardlinkLedger::record_file(...) == true`).
    pub fn fold_artifact(
        &mut self,
        artifact_sizes: &SizeMetrics,
        shared_files: &[SharedFileEntry],
    ) {
        let mut seen_in_artifact: Option<HashSet<FileIdentity>> =
            (shared_files.len() > 1).then(|| HashSet::with_capacity(shared_files.len()));
        let mut artifact_shared_logical = 0u64;
        for (identity, logical, allocated) in shared_files {
            if let Some(seen) = seen_in_artifact.as_mut()
                && !seen.insert(*identity)
            {
                continue;
            }
            artifact_shared_logical = artifact_shared_logical.saturating_add(*logical);
            if self.seen_shared.insert(*identity) {
                self.total.logical_bytes = self.total.logical_bytes.saturating_add(*logical);
                self.total.allocated_bytes = self.total.allocated_bytes.saturating_add(*allocated);
                self.total.shared_hardlink_bytes =
                    self.total.shared_hardlink_bytes.saturating_add(*allocated);
            }
        }
        let unique_logical = artifact_sizes
            .logical_bytes
            .saturating_sub(artifact_shared_logical);
        self.total.logical_bytes = self.total.logical_bytes.saturating_add(unique_logical);
        self.total.allocated_bytes = self
            .total
            .allocated_bytes
            .saturating_add(artifact_sizes.unique_allocated_bytes);
        self.total.unique_allocated_bytes = self
            .total
            .unique_allocated_bytes
            .saturating_add(artifact_sizes.unique_allocated_bytes);
        self.total.file_count = self
            .total
            .file_count
            .saturating_add(artifact_sizes.file_count);
        self.total.hardlinked_file_count = self
            .total
            .hardlinked_file_count
            .saturating_add(artifact_sizes.hardlinked_file_count);
    }

    pub fn into_total(self) -> SizeMetrics {
        self.total
    }
}

/// Deduplicate and collapse overlapping scan roots (shallowest root wins).
pub fn collapse_overlapping_roots(mut roots: Vec<CanonicalRootInfo>) -> Vec<CanonicalRootInfo> {
    roots.sort_by(|a, b| {
        a.path
            .depth()
            .cmp(&b.path.depth())
            .then_with(|| a.path.cmp(&b.path))
    });
    let mut accepted: Vec<CanonicalRootInfo> = Vec::with_capacity(roots.len());
    for root in roots {
        let covered = accepted.iter().any(|existing| {
            root.volume == existing.volume && root.path.starts_with_component_ci(&existing.path)
        });
        if !covered {
            accepted.push(root);
        }
    }
    accepted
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
