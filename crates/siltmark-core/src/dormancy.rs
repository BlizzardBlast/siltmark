use std::collections::BTreeMap;
use std::time::SystemTime;

use crate::path::VerbatimPath;
use crate::types::{ActivitySource, DormancyBand};

const SECS_PER_DAY: u64 = 86_400;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ActivityRecord {
    pub last_active: Option<SystemTime>,
    pub source: ActivitySource,
}

impl ActivityRecord {
    pub const fn unknown() -> Self {
        Self {
            last_active: None,
            source: ActivitySource::Unknown,
        }
    }
}

pub type ActivityMap = BTreeMap<VerbatimPath, ActivityRecord>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DormancyThresholds {
    pub cooling_min_days: u64,
    pub dormant_min_days: u64,
    pub stale_min_days: u64,
}

impl Default for DormancyThresholds {
    fn default() -> Self {
        Self {
            cooling_min_days: 7,
            dormant_min_days: 30,
            stale_min_days: 90,
        }
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct DormancyScorer {
    thresholds: DormancyThresholds,
}

impl DormancyScorer {
    pub const fn new(thresholds: DormancyThresholds) -> Self {
        Self { thresholds }
    }

    /// Score a project's activity into `(DormancyBand, age_days, ActivitySource)`.
    /// Future timestamps (`last_active > now`) are clamped to `0` days (`Active`).
    pub fn score(
        self,
        now: SystemTime,
        record: Option<&ActivityRecord>,
    ) -> (DormancyBand, Option<u64>, ActivitySource) {
        let Some(rec) = record else {
            return (DormancyBand::Unknown, None, ActivitySource::Unknown);
        };
        let Some(last_active) = rec.last_active else {
            return (DormancyBand::Unknown, None, ActivitySource::Unknown);
        };
        let age_days = match now.duration_since(last_active) {
            Ok(elapsed) => elapsed.as_secs() / SECS_PER_DAY,
            Err(_) => 0, // Future timestamp clamp -> Active
        };
        let band = if age_days >= self.thresholds.stale_min_days {
            DormancyBand::Stale
        } else if age_days >= self.thresholds.dormant_min_days {
            DormancyBand::Dormant
        } else if age_days >= self.thresholds.cooling_min_days {
            DormancyBand::Cooling
        } else {
            DormancyBand::Active
        };
        (band, Some(age_days), rec.source)
    }
}
