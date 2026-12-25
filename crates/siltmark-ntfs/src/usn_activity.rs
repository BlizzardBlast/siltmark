use std::collections::{BTreeMap, HashMap, HashSet};
use std::time::SystemTime;

use ntfs_reader::{HistorySize, Journal, JournalOptions, NextUsn, Reason, Volume};
use siltmark_core::{
    ActivityMap, ActivityReader, ActivityRecord, ActivitySource, CancellationToken, SystemDenyList,
    VerbatimPath,
};

use crate::activity::FsActivityReader;
use crate::win32;

/// Only developer content/lifecycle mutations reset project dormancy.
///
/// Explicitly excludes `COMPRESSION_CHANGE`, `REPARSE_POINT_CHANGE`, `BASIC_INFO_CHANGE`,
/// `SECURITY_CHANGE`, `EA_CHANGE`, `INDEXABLE_CHANGE`, and `OBJECT_ID_CHANGE` so running
/// `siltmark compact` never resets dormancy back to `0d`.
pub const DEVELOPER_WRITE_REASONS: Reason = Reason::from_bits(
    Reason::DATA_OVERWRITE.bits()
        | Reason::DATA_EXTEND.bits()
        | Reason::DATA_TRUNCATION.bits()
        | Reason::FILE_CREATE.bits()
        | Reason::RENAME_NEW_NAME.bits(),
);

const USN_PAGE_BYTES: usize = 64 * 1024;

/// Lightweight directory parent-link table built during Pass A of `MftVolumeScanner`,
/// keyed by full **64-bit MFT file reference** (`(sequence << 48) | record_num`).
/// Lets `UsnActivityReader` map USN `parent_id` values to project roots with zero
/// `OpenFileById` syscalls while rejecting stale sequence-number references.
#[derive(Debug, Default, Clone)]
pub struct DirParentIndex {
    parents: HashMap<u64, u64>,
    paths: HashMap<u64, VerbatimPath>,
}

impl DirParentIndex {
    pub fn new(parents: HashMap<u64, u64>, paths: HashMap<u64, VerbatimPath>) -> Self {
        Self { parents, paths }
    }

    pub fn resolve_project_root(
        &self,
        dir_reference: u64,
        project_by_ref: &HashMap<u64, VerbatimPath>,
        cache: &mut HashMap<u64, Option<VerbatimPath>>,
    ) -> Option<VerbatimPath> {
        if let Some(cached) = cache.get(&dir_reference) {
            return cached.clone();
        }
        let mut chain = Vec::new();
        let mut visiting = HashSet::new();
        let mut cur = dir_reference;
        let resolved = loop {
            if let Some(cached) = cache.get(&cur) {
                break cached.clone();
            }
            if let Some(proj) = project_by_ref.get(&cur) {
                break Some(proj.clone());
            }
            if !visiting.insert(cur) {
                break None;
            }
            chain.push(cur);
            let Some(&parent_ref) = self.parents.get(&cur) else {
                break None;
            };
            if parent_ref == cur {
                break None;
            }
            cur = parent_ref;
        };
        for node in chain {
            cache.insert(node, resolved.clone());
        }
        resolved
    }

    fn build_project_lookup(&self, project_roots: &[VerbatimPath]) -> HashMap<u64, VerbatimPath> {
        let mut by_key: HashMap<Vec<u16>, VerbatimPath> =
            HashMap::with_capacity(project_roots.len());
        for root in project_roots {
            let mut key = Vec::with_capacity(root.as_wide().len());
            write_ascii_ci_wide_key(root, &mut key);
            by_key.insert(key, root.clone());
        }
        let mut result = HashMap::new();
        let mut key_buf: Vec<u16> = Vec::new();
        for (&dir_ref, path) in &self.paths {
            write_ascii_ci_wide_key(path, &mut key_buf);
            if let Some(proj) = by_key.get(key_buf.as_slice()) {
                result.insert(dir_ref, proj.clone());
            }
        }
        result
    }
}

fn write_ascii_ci_wide_key(path: &VerbatimPath, out: &mut Vec<u16>) {
    out.clear();
    out.extend(path.as_wide().iter().map(|&u| {
        if (u16::from(b'A')..=u16::from(b'Z')).contains(&u) {
            u + 32
        } else {
            u
        }
    }));
}

/// Pure aggregator filtering USN events by `DEVELOPER_WRITE_REASONS` and keeping the latest
/// write timestamp per project root.
pub fn aggregate_usn_events<I>(
    events: I,
    mut resolve_project: impl FnMut(u64) -> Option<VerbatimPath>,
) -> ActivityMap
where
    I: IntoIterator<Item = (u64, Reason, SystemTime)>,
{
    let mut map: ActivityMap = BTreeMap::new();
    for (parent_record_num, reason, ts) in events {
        if !reason.intersects(DEVELOPER_WRITE_REASONS) {
            continue;
        }
        let Some(project) = resolve_project(parent_record_num) else {
            continue;
        };
        map.entry(project)
            .and_modify(|rec| {
                let replace = rec.last_active.is_none_or(|cur| ts > cur);
                if replace {
                    rec.last_active = Some(ts);
                    rec.source = ActivitySource::UsnJournal;
                }
            })
            .or_insert(ActivityRecord {
                last_active: Some(ts),
                source: ActivitySource::UsnJournal,
            });
    }
    map
}

/// Elevated NTFS USN Change Journal activity reader with automatic `FsActivityReader` fallback.
#[derive(Debug, Default, Clone)]
pub struct UsnActivityReader {
    dir_indices: HashMap<char, DirParentIndex>,
}

impl UsnActivityReader {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_dir_index(drive_letter: char, index: DirParentIndex) -> Self {
        let mut dir_indices = HashMap::new();
        dir_indices.insert(drive_letter.to_ascii_uppercase(), index);
        Self { dir_indices }
    }

    /// Read only the live USN Change Journal for `drive` using a caller-supplied
    /// [`DirParentIndex`], without invoking `FsActivityReader`.
    pub fn read_usn_with_index(
        drive: char,
        index: &DirParentIndex,
        roots: &[VerbatimPath],
        cancel: &CancellationToken,
    ) -> ActivityMap {
        if cancel.is_cancelled() {
            return ActivityMap::new();
        }
        let project_by_ref = index.build_project_lookup(roots);
        if project_by_ref.is_empty() {
            return ActivityMap::new();
        }
        let drive_upper = drive.to_ascii_uppercase();
        let dev_path = format!(r"\\.\{drive_upper}:");
        let Ok(volume) = Volume::new(&dev_path) else {
            return ActivityMap::new();
        };
        Self::read_usn_for_volume_with_lookup(volume, index, &project_by_ref, cancel)
    }

    /// Read the live USN Change Journal directly from an already-opened [`Volume`]
    /// (supports both drive letters and `\\?\Volume{GUID}` folder mount points).
    pub fn read_usn_for_volume(
        volume: Volume,
        index: &DirParentIndex,
        roots: &[VerbatimPath],
        cancel: &CancellationToken,
    ) -> ActivityMap {
        if cancel.is_cancelled() {
            return ActivityMap::new();
        }
        let project_by_ref = index.build_project_lookup(roots);
        if project_by_ref.is_empty() {
            return ActivityMap::new();
        }
        Self::read_usn_for_volume_with_lookup(volume, index, &project_by_ref, cancel)
    }

    fn read_usn_for_volume_with_lookup(
        volume: Volume,
        index: &DirParentIndex,
        project_by_ref: &HashMap<u64, VerbatimPath>,
        cancel: &CancellationToken,
    ) -> ActivityMap {
        let options = JournalOptions {
            reason_mask: DEVELOPER_WRITE_REASONS,
            next_usn: NextUsn::First,
            max_history_size: HistorySize::Limited(0),
        };
        if cancel.is_cancelled() {
            return ActivityMap::new();
        }
        let Ok(mut journal) = Journal::new(volume, options) else {
            return ActivityMap::new();
        };

        let mut resolve_cache: HashMap<u64, Option<VerbatimPath>> = HashMap::new();
        let mut latest_by_project: ActivityMap = BTreeMap::new();

        loop {
            if cancel.is_cancelled() {
                return ActivityMap::new();
            }
            let Ok(page) = journal.read_sized(USN_PAGE_BYTES) else {
                return ActivityMap::new();
            };
            let events = page.records.iter().filter_map(|rec| {
                let parent_ref = rec.parent_id.as_reference()?;
                let ts = win32::unix_nanos_to_system_time(rec.timestamp.unix_timestamp_nanos())?;
                Some((parent_ref, rec.reason, ts))
            });
            let batch = aggregate_usn_events(events, |parent_ref| {
                index.resolve_project_root(parent_ref, project_by_ref, &mut resolve_cache)
            });
            merge_activity_map(&mut latest_by_project, batch);
            if page.caught_up {
                break;
            }
        }
        latest_by_project
    }
}

impl ActivityReader for UsnActivityReader {
    fn read_activity(
        &self,
        project_roots: &[VerbatimPath],
        deny_list: &SystemDenyList,
        cancel: &CancellationToken,
    ) -> ActivityMap {
        let mut combined = FsActivityReader.read_activity(project_roots, deny_list, cancel);

        let mut by_drive: BTreeMap<char, Vec<VerbatimPath>> = BTreeMap::new();
        for root in project_roots {
            by_drive
                .entry(root.drive_letter())
                .or_default()
                .push(root.clone());
        }

        for (drive, roots) in by_drive {
            if cancel.is_cancelled() {
                break;
            }
            if let Some(index) = self.dir_indices.get(&drive.to_ascii_uppercase()) {
                let usn_map = Self::read_usn_with_index(drive, index, &roots, cancel);
                merge_activity_map(&mut combined, usn_map);
            }
        }

        combined
    }

    fn includes_usn_for_root(&self, root: &VerbatimPath) -> bool {
        root.is_volume_root()
            && self
                .dir_indices
                .contains_key(&root.drive_letter().to_ascii_uppercase())
    }
}

pub(crate) fn merge_activity_map(dst: &mut ActivityMap, src: ActivityMap) {
    for (proj, rec) in src {
        merge_activity_record(dst, proj, rec);
    }
}

fn merge_activity_record(map: &mut ActivityMap, project: VerbatimPath, incoming: ActivityRecord) {
    let Some(inc_ts) = incoming.last_active else {
        return;
    };
    map.entry(project)
        .and_modify(|existing| match existing.last_active {
            Some(cur_ts) => {
                // Prefer USN on ties or newer timestamps.
                let prefer_incoming = inc_ts > cur_ts
                    || (inc_ts == cur_ts && incoming.source == ActivitySource::UsnJournal);
                if prefer_incoming {
                    *existing = incoming;
                }
            }
            None => *existing = incoming,
        })
        .or_insert(incoming);
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, UNIX_EPOCH};

    use super::*;

    fn vp(s: &str) -> VerbatimPath {
        VerbatimPath::from_verbatim_str(s).unwrap()
    }

    #[test]
    fn developer_write_reasons_exclude_wof_and_metadata_churn() {
        let excluded = [
            Reason::COMPRESSION_CHANGE,
            Reason::REPARSE_POINT_CHANGE,
            Reason::BASIC_INFO_CHANGE,
            Reason::SECURITY_CHANGE,
            Reason::EA_CHANGE,
            Reason::INDEXABLE_CHANGE,
            Reason::OBJECT_ID_CHANGE,
        ];
        for r in excluded {
            assert!(
                !r.intersects(DEVELOPER_WRITE_REASONS),
                "unexpectedly included reason: {r}"
            );
        }
        let included = [
            Reason::DATA_OVERWRITE,
            Reason::DATA_EXTEND,
            Reason::DATA_TRUNCATION,
            Reason::FILE_CREATE,
            Reason::RENAME_NEW_NAME,
        ];
        for r in included {
            assert!(
                r.intersects(DEVELOPER_WRITE_REASONS),
                "missing developer write reason: {r}"
            );
        }
    }

    #[test]
    fn aggregate_usn_events_filters_and_keeps_latest() {
        let proj = vp(r"\\?\C:\dev\app");
        let t1 = UNIX_EPOCH + Duration::from_secs(100);
        let t2 = UNIX_EPOCH + Duration::from_secs(500);
        let t3 = UNIX_EPOCH + Duration::from_secs(900);

        let events = vec![
            (10, Reason::DATA_OVERWRITE | Reason::CLOSE, t1),
            (10, Reason::COMPRESSION_CHANGE | Reason::CLOSE, t3), // ignored!
            (10, Reason::REPARSE_POINT_CHANGE | Reason::CLOSE, t3), // ignored!
            (10, Reason::BASIC_INFO_CHANGE | Reason::CLOSE, t3),  // ignored!
            (10, Reason::FILE_CREATE | Reason::CLOSE, t2),
        ];

        let map = aggregate_usn_events(events, |id| (id == 10).then(|| proj.clone()));
        let rec = map.get(&proj).copied().unwrap();
        assert_eq!(rec.last_active, Some(t2));
        assert_eq!(rec.source, ActivitySource::UsnJournal);
    }

    #[test]
    fn dir_parent_index_validates_full_64bit_reference_sequence() {
        let proj = vp(r"\\?\C:\dev\app");
        let live_proj_ref = (2u64 << 48) | 0x002A;
        let stale_proj_ref = (1u64 << 48) | 0x002A;
        let child_ref = (3u64 << 48) | 0x0063;
        let stale_child_ref = (2u64 << 48) | 0x0063;

        let mut parents = HashMap::new();
        parents.insert(child_ref, live_proj_ref);
        let mut paths = HashMap::new();
        paths.insert(live_proj_ref, proj.clone());

        let index = DirParentIndex::new(parents, paths);
        let project_by_ref = index.build_project_lookup(std::slice::from_ref(&proj));
        let mut cache = HashMap::new();

        assert_eq!(
            index.resolve_project_root(live_proj_ref, &project_by_ref, &mut cache),
            Some(proj.clone())
        );
        assert_eq!(
            index.resolve_project_root(child_ref, &project_by_ref, &mut cache),
            Some(proj)
        );
        assert_eq!(
            index.resolve_project_root(stale_proj_ref, &project_by_ref, &mut cache),
            None
        );
        assert_eq!(
            index.resolve_project_root(stale_child_ref, &project_by_ref, &mut cache),
            None
        );
    }

    #[test]
    fn read_usn_with_index_short_circuits_when_no_roots_match() {
        let map = UsnActivityReader::read_usn_with_index(
            'Z',
            &DirParentIndex::default(),
            &[vp(r"\\?\Z:\dev\app")],
            &CancellationToken::new(),
        );
        assert!(map.is_empty());
    }

    #[test]
    fn includes_usn_for_root_only_matches_drive_letter_roots() {
        let reader = UsnActivityReader::with_dir_index('C', DirParentIndex::default());
        assert!(reader.includes_usn_for_root(&vp(r"\\?\C:\")));
        assert!(!reader.includes_usn_for_root(&vp(r"\\?\C:\mnt\volB")));
        assert!(!reader.includes_usn_for_root(&vp(r"\\?\D:\")));
    }
}
