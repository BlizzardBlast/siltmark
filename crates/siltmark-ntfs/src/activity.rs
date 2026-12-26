use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::Read;
use std::os::windows::ffi::OsStringExt;
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;
use std::time::SystemTime;

use siltmark_core::{
    ActivityMap, ActivityReader, ActivityRecord, ActivitySource, CancellationToken, SystemDenyList,
    VerbatimPath,
};
use windows::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;

use crate::win32;

const MAX_SOURCE_DEPTH: usize = 2;
const MAX_SOURCE_FILES: usize = 64;
const MAX_GIT_ANCESTORS: usize = 3;
const MAX_GITDIR_FILE_BYTES: u64 = 4_096;
const GIT_MTIME_PATHS: &[&[&str]] = &[
    &["index"],
    &["logs", "HEAD"],
    &["HEAD"],
    &["FETCH_HEAD"],
    &["packed-refs"],
];

const IGNORED_SOURCE_DIRS: &[&str] = &[
    ".git",
    "target",
    "node_modules",
    ".next",
    ".nuxt",
    ".svelte-kit",
    ".turbo",
    ".parcel-cache",
    ".venv",
    "venv",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    ".tox",
    ".nox",
    "bin",
    "obj",
    ".gradle",
    "build",
    "out",
    ".dart_tool",
    ".zig-cache",
    "zig-out",
];

/// Phase 1 filesystem activity reader using Git metadata (including worktrees and bounded monorepo
/// ancestors) and bounded shallow source mtime scanning. Does not rely on NTFS `LastAccessTime`.
#[derive(Debug, Default, Clone, Copy)]
pub struct FsActivityReader;

impl ActivityReader for FsActivityReader {
    fn read_activity(
        &self,
        project_roots: &[VerbatimPath],
        deny_list: &SystemDenyList,
        cancel: &CancellationToken,
    ) -> ActivityMap {
        let mut map = BTreeMap::new();
        for root in project_roots {
            if cancel.is_cancelled() {
                break;
            }
            map.insert(root.clone(), read_project_activity(root, deny_list, cancel));
        }
        map
    }
}

fn read_project_activity(
    root: &VerbatimPath,
    deny_list: &SystemDenyList,
    cancel: &CancellationToken,
) -> ActivityRecord {
    if cancel.is_cancelled() {
        return ActivityRecord::unknown();
    }
    let git_time = find_git_mtime(root, deny_list, cancel);
    if cancel.is_cancelled() {
        return ActivityRecord::unknown();
    }

    let mut source_time: Option<SystemTime> = None;
    let mut visited = 0usize;
    scan_shallow_source(root, 0, &mut visited, &mut source_time, deny_list, cancel);
    if cancel.is_cancelled() {
        return ActivityRecord::unknown();
    }

    // Return the most recent signal, preferring `GitMetadata` on ties so uncommitted WIP
    // edits in `src/` always keep a project classified as `Active`.
    match (git_time, source_time) {
        (Some(g), Some(s)) if s > g => ActivityRecord {
            last_active: Some(s),
            source: ActivitySource::SourceMtime,
        },
        (Some(g), _) => ActivityRecord {
            last_active: Some(g),
            source: ActivitySource::GitMetadata,
        },
        (None, Some(s)) => ActivityRecord {
            last_active: Some(s),
            source: ActivitySource::SourceMtime,
        },
        (None, None) => ActivityRecord::unknown(),
    }
}

fn find_git_mtime(
    root: &VerbatimPath,
    deny_list: &SystemDenyList,
    cancel: &CancellationToken,
) -> Option<SystemTime> {
    let mut cur = Some(root.clone());
    for _ in 0..=MAX_GIT_ANCESTORS {
        if cancel.is_cancelled() {
            return None;
        }
        let dir = cur?;
        if deny_list.is_system_denied(&dir) {
            return None;
        }
        if let Some(ts) = read_git_mtime(&dir, deny_list) {
            return Some(ts);
        }
        cur = dir.parent();
    }
    None
}

fn is_safe_metadata(meta: &fs::Metadata) -> bool {
    let attrs = meta.file_attributes();
    !win32::is_reparse_point(attrs) && !win32::is_cloud_placeholder(attrs)
}

fn read_git_mtime(dir: &VerbatimPath, deny_list: &SystemDenyList) -> Option<SystemTime> {
    let git_path = dir.join_segment(OsStr::new(".git")).ok()?;
    let meta = fs::symlink_metadata(git_path.as_path()).ok()?;
    if !is_safe_metadata(&meta) {
        return None;
    }

    let mut latest: Option<SystemTime> = None;
    if meta.is_dir() {
        for rel in GIT_MTIME_PATHS {
            if let Some(ts) = join_mtime(&git_path, rel) {
                update_max(&mut latest, ts);
            }
        }
    } else if meta.is_file() {
        // Git worktree or submodule: `.git` is a small text file containing `gitdir: <path>`.
        if let Ok(ts) = meta.modified() {
            update_max(&mut latest, ts);
        }
        // Open without following reparse points to close the TOCTOU window (`INV-04`, `INV-05`).
        if let Ok(file) = fs::OpenOptions::new()
            .read(true)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0)
            .open(git_path.as_path())
            && let Ok(opened_meta) = file.metadata()
            && is_safe_metadata(&opened_meta)
            && opened_meta.is_file()
        {
            let mut content = String::new();
            if file
                .take(MAX_GITDIR_FILE_BYTES)
                .read_to_string(&mut content)
                .is_ok()
                && let Some(gitdir_raw) = content
                    .lines()
                    .find_map(|line| line.trim().strip_prefix("gitdir:"))
            {
                let trimmed = gitdir_raw.trim();
                // Reject UNC/SMB (including mixed-slash `\/` and `/\`) and NT object paths to
                // prevent credential leaks or hangs on untrusted repos.
                let is_two_sep_prefix = matches!(
                    (trimmed.as_bytes().first(), trimmed.as_bytes().get(1)),
                    (Some(b'\\' | b'/'), Some(b'\\' | b'/'))
                );
                if !trimmed.is_empty() && !is_two_sep_prefix && !trimmed.starts_with(r"\??\") {
                    let target = Path::new(trimmed);
                    let resolved = if target.is_absolute() {
                        target.to_path_buf()
                    } else {
                        // Strip `\\?\` so `GetFullPathNameW` resolves relative `..` and `/` segments.
                        let dos_base = OsString::from_wide(dir.as_wide().get(4..).unwrap_or(&[]));
                        Path::new(&dos_base).join(target)
                    };
                    if let Ok(info) = win32::canonicalize_dir_root(&resolved)
                        && !deny_list.is_system_denied(&info.path)
                    {
                        for rel in GIT_MTIME_PATHS {
                            if let Some(ts) = join_mtime(&info.path, rel) {
                                update_max(&mut latest, ts);
                            }
                        }
                    }
                }
            }
        }
    }
    latest
}

fn join_mtime(base: &VerbatimPath, segments: &[&str]) -> Option<SystemTime> {
    let mut cur = base.clone();
    let mut last_write = None;
    for (idx, seg) in segments.iter().enumerate() {
        cur = cur.join_segment(OsStr::new(seg)).ok()?;
        let entry = win32::read_path_entry(&cur)?;
        if idx + 1 < segments.len() {
            // Intermediate components must be real non-reparse, non-cloud directories (`INV-04`).
            if !win32::is_dir(entry.attributes)
                || win32::is_reparse_point(entry.attributes)
                || win32::is_cloud_placeholder(entry.attributes)
            {
                return None;
            }
        } else {
            // Allow WOF-compressed regular files (`INV-04`/`INV-05` exception) while rejecting
            // directories, cloud placeholders, and non-WOF file reparse points.
            if win32::is_dir(entry.attributes)
                || win32::is_cloud_placeholder(entry.attributes)
                || (win32::is_reparse_point(entry.attributes)
                    && !win32::is_wof_tag(entry.reparse_tag))
            {
                return None;
            }
            last_write = entry.last_write;
        }
    }
    last_write
}

fn scan_shallow_source(
    dir: &VerbatimPath,
    depth: usize,
    visited: &mut usize,
    latest: &mut Option<SystemTime>,
    deny_list: &SystemDenyList,
    cancel: &CancellationToken,
) {
    if cancel.is_cancelled() || *visited >= MAX_SOURCE_FILES || depth > MAX_SOURCE_DEPTH {
        return;
    }
    let Ok(entries) = win32::read_dir_entries(dir) else {
        return;
    };
    let mut subdirs: Vec<VerbatimPath> = Vec::new();
    for entry in entries {
        if cancel.is_cancelled() || *visited >= MAX_SOURCE_FILES {
            return;
        }
        // Allow WOF-compressed regular files (`INV-04`/`INV-05` exception) while still skipping
        // cloud placeholders, reparse directories, and non-WOF file reparse points.
        if win32::is_cloud_placeholder(entry.attributes)
            || (win32::is_reparse_point(entry.attributes)
                && (win32::is_dir(entry.attributes) || !win32::is_wof_tag(entry.reparse_tag)))
        {
            continue;
        }
        if win32::is_dir(entry.attributes) {
            if depth < MAX_SOURCE_DEPTH {
                let name_lossy = entry.name.to_string_lossy();
                if !is_ignored_dir(&name_lossy)
                    && let Ok(sub) = dir.join_segment(&entry.name)
                    && !deny_list.is_denied(&sub)
                {
                    subdirs.push(sub);
                }
            }
            continue;
        }
        *visited += 1;
        if let Some(ts) = entry.last_write {
            update_max(latest, ts);
        }
    }
    for sub in subdirs {
        if cancel.is_cancelled() || *visited >= MAX_SOURCE_FILES {
            return;
        }
        scan_shallow_source(&sub, depth + 1, visited, latest, deny_list, cancel);
    }
}

fn is_ignored_dir(name: &str) -> bool {
    if IGNORED_SOURCE_DIRS
        .iter()
        .any(|d| name.eq_ignore_ascii_case(d))
    {
        return true;
    }
    name.get(..12)
        .is_some_and(|head| head.eq_ignore_ascii_case("cmake-build-"))
}

fn update_max(slot: &mut Option<SystemTime>, candidate: SystemTime) {
    match slot {
        Some(existing) if candidate > *existing => *existing = candidate,
        None => *slot = Some(candidate),
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::Duration;

    use super::*;

    struct TempDir(std::path::PathBuf);

    impl TempDir {
        fn new(label: &str) -> Self {
            static NEXT_ID: AtomicU64 = AtomicU64::new(0);
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let seq = NEXT_ID.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "siltmark_{label}_{}_{nanos}_{seq}",
                std::process::id()
            ));
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn read_project_activity_returns_unknown_when_cancelled_despite_git_metadata() {
        let tmp = TempDir::new("act_cancel");
        let git_dir = tmp.0.join(".git");
        fs::create_dir_all(&git_dir).unwrap();
        fs::write(git_dir.join("HEAD"), "ref: refs/heads/main\n").unwrap();

        let root_info = win32::canonicalize_dir_root(&tmp.0).unwrap();
        let cancel = CancellationToken::new();
        cancel.cancel();

        let record =
            read_project_activity(&root_info.path, &SystemDenyList::default_windows(), &cancel);

        assert!(record.last_active.is_none());
        assert_eq!(record.source, ActivitySource::Unknown);
    }

    #[test]
    fn scan_shallow_source_checks_root_files_before_subdirectories() {
        let tmp = TempDir::new("act_order");
        let assets = tmp.0.join("assets");
        fs::create_dir_all(&assets).unwrap();
        let old_time = SystemTime::now() - Duration::from_secs(60);
        for i in 0..70 {
            let p = assets.join(format!("f_{i:02}.txt"));
            let file = fs::File::create(&p).unwrap();
            fs::write(&p, b"old").unwrap();
            file.set_modified(old_time).unwrap();
        }
        let main_file = tmp.0.join("main.rs");
        fs::write(&main_file, b"fn main() {}").unwrap();
        let main_mtime = fs::metadata(&main_file).unwrap().modified().unwrap();
        assert!(
            main_mtime > old_time,
            "expected main.rs mtime ({main_mtime:?}) to exceed backdated assets ({old_time:?})"
        );

        let root_info = win32::canonicalize_dir_root(&tmp.0).unwrap();
        let cancel = CancellationToken::new();
        let mut latest = None;
        let mut visited = 0usize;
        scan_shallow_source(
            &root_info.path,
            0,
            &mut visited,
            &mut latest,
            &SystemDenyList::default_windows(),
            &cancel,
        );

        assert_eq!(latest, Some(main_mtime));
    }

    #[test]
    fn join_mtime_reads_regular_git_index() {
        let tmp = TempDir::new("join_mtime");
        let git_dir = tmp.0.join(".git");
        fs::create_dir_all(&git_dir).unwrap();
        let index_file = git_dir.join("index");
        fs::write(&index_file, b"index").unwrap();
        let expected = fs::metadata(&index_file).unwrap().modified().unwrap();

        let git_info = win32::canonicalize_dir_root(&git_dir).unwrap();
        let got = join_mtime(&git_info.path, &["index"]);

        assert_eq!(got, Some(expected));
    }
}
