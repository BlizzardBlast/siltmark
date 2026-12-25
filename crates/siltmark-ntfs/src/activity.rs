use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::Read;
use std::os::windows::ffi::OsStringExt;
use std::os::windows::fs::MetadataExt;
use std::path::Path;
use std::time::SystemTime;

use siltmark_core::{
    ActivityMap, ActivityReader, ActivityRecord, ActivitySource, CancellationToken, SystemDenyList,
    VerbatimPath,
};

use crate::win32;

const MAX_SOURCE_DEPTH: usize = 2;
const MAX_SOURCE_FILES: usize = 64;
const MAX_GIT_ANCESTORS: usize = 3;
const MAX_GITDIR_FILE_BYTES: u64 = 4_096;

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
    let git_time = find_git_mtime(root, deny_list);

    let mut source_time: Option<SystemTime> = None;
    let mut visited = 0usize;
    scan_shallow_source(root, 0, &mut visited, &mut source_time, deny_list, cancel);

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

fn find_git_mtime(root: &VerbatimPath, deny_list: &SystemDenyList) -> Option<SystemTime> {
    let mut cur = Some(root.clone());
    for _ in 0..=MAX_GIT_ANCESTORS {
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
        for rel in [
            &["index"][..],
            &["logs", "HEAD"][..],
            &["HEAD"][..],
            &["FETCH_HEAD"][..],
            &["packed-refs"][..],
        ] {
            if let Some(ts) = join_mtime(&git_path, rel) {
                update_max(&mut latest, ts);
            }
        }
    } else if meta.is_file() {
        // Git worktree or submodule: `.git` is a small text file containing `gitdir: <path>`.
        if let Ok(ts) = meta.modified() {
            update_max(&mut latest, ts);
        }
        if let Ok(file) = fs::File::open(git_path.as_path()) {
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
                        for name in ["index", "HEAD", "FETCH_HEAD"] {
                            if let Ok(p) = info.path.join_segment(OsStr::new(name))
                                && let Ok(fmeta) = fs::symlink_metadata(p.as_path())
                                && is_safe_metadata(&fmeta)
                                && let Ok(ts) = fmeta.modified()
                            {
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
    for seg in segments {
        cur = cur.join_segment(OsStr::new(seg)).ok()?;
    }
    let meta = fs::symlink_metadata(cur.as_path()).ok()?;
    if !is_safe_metadata(&meta) {
        return None;
    }
    meta.modified().ok()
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
    for entry in entries {
        if cancel.is_cancelled() || *visited >= MAX_SOURCE_FILES {
            return;
        }
        if win32::is_reparse_point(entry.attributes)
            || win32::is_cloud_placeholder(entry.attributes)
        {
            continue;
        }
        let name_lossy = entry.name.to_string_lossy();
        if win32::is_dir(entry.attributes) {
            if depth < MAX_SOURCE_DEPTH
                && !is_ignored_dir(&name_lossy)
                && let Ok(sub) = dir.join_segment(&entry.name)
                && !deny_list.is_denied(&sub)
            {
                scan_shallow_source(&sub, depth + 1, visited, latest, deny_list, cancel);
            }
            continue;
        }
        *visited += 1;
        if let Some(ts) = entry.last_write {
            update_max(latest, ts);
        }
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
