use crate::path::VerbatimPath;
use crate::types::{CompressionAlgorithm, DormancyBand, ScanSnapshot, SizeMetrics, SkipReason};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PurgeMode {
    Trash,
    Permanent,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActionKind {
    Compact {
        algo: CompressionAlgorithm,
        recompress: bool,
        include_hardlinks: bool,
    },
    Decompress,
    Purge {
        mode: PurgeMode,
    },
}

impl ActionKind {
    /// Estimate bytes affected by executing this action on an artifact (`INV-08`).
    pub const fn estimate_bytes(self, sizes: &SizeMetrics) -> u64 {
        match self {
            Self::Purge { .. } => sizes.unique_allocated_bytes,
            Self::Compact {
                include_hardlinks, ..
            } => {
                if include_hardlinks {
                    sizes.allocated_bytes
                } else {
                    sizes.unique_allocated_bytes
                }
            }
            Self::Decompress => sizes.allocated_bytes,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PlanPolicy {
    pub action: ActionKind,
    pub min_age_days: Option<u64>,
    pub include_unknown_dormancy: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedAction {
    pub path: VerbatimPath,
    pub kind: ActionKind,
    pub estimated_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkippedPlanItem {
    pub path: VerbatimPath,
    pub reason: SkipReason,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ActionPlan {
    pub actions: Vec<PlannedAction>,
    pub skipped: Vec<SkippedPlanItem>,
}

/// Pure planner translating a `ScanSnapshot` into an `ActionPlan` without side effects (`INV-01`).
pub struct ActionPlanner;

impl ActionPlanner {
    pub fn plan(snapshot: &ScanSnapshot, policy: &PlanPolicy) -> ActionPlan {
        let mut plan = ActionPlan::default();
        for artifact in &snapshot.artifacts {
            if artifact.self_excluded {
                plan.skipped.push(SkippedPlanItem {
                    path: artifact.path.clone(),
                    reason: SkipReason::SelfExcluded,
                });
                continue;
            }
            if let Some(min_age) = policy.min_age_days {
                match (artifact.dormancy_band, artifact.age_days) {
                    (DormancyBand::Unknown, _) | (_, None) if !policy.include_unknown_dormancy => {
                        plan.skipped.push(SkippedPlanItem {
                            path: artifact.path.clone(),
                            reason: SkipReason::UnknownDormancy,
                        });
                        continue;
                    }
                    (_, Some(age)) if age < min_age => continue,
                    _ => {}
                }
            }
            let estimated_bytes = policy.action.estimate_bytes(&artifact.sizes);
            plan.actions.push(PlannedAction {
                path: artifact.path.clone(),
                kind: policy.action,
                estimated_bytes,
            });
        }
        plan
    }
}
