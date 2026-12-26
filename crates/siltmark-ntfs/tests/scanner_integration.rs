#![allow(clippy::unwrap_used)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use siltmark_core::{
    CancellationToken, DetectorRegistry, Ecosystem, NoopProgressSink, ScanRequest, SkipReason,
    SystemDenyList, VolumeScanner,
};
use siltmark_ntfs::{FsActivityReader, WalkDirScanner};

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Minimal RAII temp directory helper (avoids pulling in `tempfile` + older `windows-sys`).
struct TestTempDir {
    path: PathBuf,
}

impl TestTempDir {
    fn new(prefix: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!("siltmark_{prefix}_{pid}_{nanos}_{seq}"));
        fs::create_dir_all(&path).unwrap();
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TestTempDir {
    fn drop(&mut self) {
        remove_tree_safe(&self.path);
    }
}

fn is_win_dir(meta: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0010;
    meta.file_attributes() & FILE_ATTRIBUTE_DIRECTORY != 0
}

fn remove_tree_safe(path: &Path) {
    let verbatim = if path.to_string_lossy().starts_with(r"\\?\") {
        path.to_path_buf()
    } else {
        PathBuf::from(format!(r"\\?\{}", path.display()))
    };
    let Ok(meta) = fs::symlink_metadata(&verbatim) else {
        return;
    };
    // Remove junctions/symlinks without descending into their target.
    // On Windows `FileType::is_dir()` is false for NTFS junctions, so inspect raw attributes.
    if meta.file_type().is_symlink() || is_win_reparse_point(&meta) {
        if is_win_dir(&meta) {
            let _ = fs::remove_dir(&verbatim);
        } else {
            let _ = fs::remove_file(&verbatim);
        }
        return;
    }
    if meta.is_dir() {
        if let Ok(rd) = fs::read_dir(&verbatim) {
            for entry in rd.flatten() {
                remove_tree_safe(&entry.path());
            }
        }
        let _ = fs::remove_dir(&verbatim);
    } else {
        let _ = fs::remove_file(&verbatim);
    }
}

fn is_win_reparse_point(meta: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
}

fn write_file(path: &Path, bytes: &[u8]) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, bytes).unwrap();
}

fn run_scan(root: &Path, cancel: &CancellationToken) -> siltmark_core::ScanSnapshot {
    let scanner = WalkDirScanner;
    let request = ScanRequest {
        roots: vec![root.to_path_buf()],
        ecosystems: None,
        min_size_bytes: 0,
        min_age_days: None,
        use_mft: false,
    };
    scanner
        .scan(
            &request,
            &DetectorRegistry::built_in(),
            &SystemDenyList::default_windows(),
            &FsActivityReader,
            cancel,
            &NoopProgressSink,
        )
        .unwrap()
}

#[test]
fn detects_all_eight_ecosystems_and_rejects_false_positives() {
    let tmp = TestTempDir::new("ecos");
    let r = tmp.path();

    // 1. Rust
    write_file(&r.join("rust_app/Cargo.toml"), b"[package]\nname = \"a\"\n");
    write_file(&r.join("rust_app/target/debug/app.exe"), &vec![1u8; 8192]);
    // 2. JS/TS
    write_file(&r.join("js_app/package.json"), b"{}");
    write_file(
        &r.join("js_app/node_modules/pkg/index.js"),
        &vec![2u8; 4096],
    );
    // 3. Python
    write_file(&r.join("py_app/pyproject.toml"), b"[project]\nname=\"p\"\n");
    write_file(&r.join("py_app/.venv/pyvenv.cfg"), b"home = C:\\Python\n");
    write_file(&r.join("py_app/.venv/Lib/site.py"), &vec![3u8; 4096]);
    // 4. .NET
    write_file(&r.join("net_app/App.csproj"), b"<Project/>");
    write_file(&r.join("net_app/bin/Debug/app.dll"), &vec![4u8; 4096]);
    // 5. Java (Gradle)
    write_file(&r.join("java_app/build.gradle.kts"), b"plugins {}");
    write_file(
        &r.join("java_app/build/classes/Main.class"),
        &vec![5u8; 4096],
    );
    // 6. C / C++
    write_file(&r.join("cpp_app/CMakeLists.txt"), b"project(x)");
    write_file(
        &r.join("cpp_app/build/CMakeCache.txt"),
        b"CMAKE_BUILD_TYPE:STRING=Release",
    );
    // 7. Dart / Flutter
    write_file(&r.join("dart_app/pubspec.yaml"), b"name: app");
    write_file(&r.join("dart_app/.dart_tool/package_config.json"), b"{}");
    // 8. Zig
    write_file(&r.join("zig_app/build.zig"), b"pub fn build() void {}");
    write_file(&r.join("zig_app/zig-out/bin/app.exe"), &vec![8u8; 4096]);

    // False positives (must NOT match)
    write_file(&r.join("fp_target/README.md"), b"not rust");
    write_file(&r.join("fp_target/target/data.bin"), b"keep");
    write_file(&r.join("fp_cmake/CMakeLists.txt"), b"project(y)");
    write_file(&r.join("fp_cmake/build/notes.txt"), b"no cache");
    write_file(&r.join("fp_venv/requirements.txt"), b"pytest");
    write_file(&r.join("fp_venv/venv/readme.txt"), b"no pyvenv.cfg");

    let snap = run_scan(r, &CancellationToken::new());
    let mut found_ecos: Vec<Ecosystem> = snap.artifacts.iter().map(|a| a.ecosystem).collect();
    found_ecos.sort();
    found_ecos.dedup();

    assert_eq!(found_ecos.len(), 8, "artifacts: {:?}", snap.artifacts);
    assert_eq!(snap.artifacts.len(), 8);
}

#[test]
fn handles_extended_length_paths_over_260_chars() {
    let tmp = TestTempDir::new("longpath");
    let seg = "a_very_long_directory_segment_name_1234567890";
    let mut deep = tmp.path().to_path_buf();
    for _ in 0..6 {
        deep = deep.join(seg);
    }
    let verbatim_deep = PathBuf::from(format!(r"\\?\{}", deep.display()));
    assert!(deep.to_string_lossy().len() > 260);
    fs::create_dir_all(verbatim_deep.join("target/debug")).unwrap();
    fs::write(
        verbatim_deep.join("Cargo.toml"),
        b"[package]\nname=\"deep\"\n",
    )
    .unwrap();
    fs::write(verbatim_deep.join("target/debug/out.bin"), vec![7u8; 8192]).unwrap();

    let snap = run_scan(tmp.path(), &CancellationToken::new());
    assert_eq!(snap.artifacts.len(), 1);
    assert_eq!(snap.artifacts[0].ecosystem, Ecosystem::Rust);
    assert_eq!(snap.artifacts[0].sizes.logical_bytes, 8192);
}

#[test]
fn skips_ntfs_junction_without_descending_or_double_counting() {
    let tmp = TestTempDir::new("junction");
    let external = tmp.path().join("external_secret");
    write_file(&external.join("Cargo.toml"), b"[package]\nname=\"ext\"\n");
    write_file(&external.join("target/debug/secret.bin"), &vec![9u8; 16384]);

    let scanned = tmp.path().join("scanned");
    write_file(
        &scanned.join("app/Cargo.toml"),
        b"[package]\nname=\"app\"\n",
    );
    write_file(&scanned.join("app/target/debug/app.bin"), &vec![1u8; 4096]);

    let junction_path = scanned.join("app").join("link_to_external");
    let status = Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(&junction_path)
        .arg(&external)
        .output()
        .unwrap();
    assert!(
        status.status.success(),
        "mklink /J failed: stdout={} stderr={}",
        String::from_utf8_lossy(&status.stdout),
        String::from_utf8_lossy(&status.stderr)
    );

    let snap = run_scan(&scanned, &CancellationToken::new());
    assert_eq!(snap.artifacts.len(), 1);
    assert_eq!(snap.artifacts[0].sizes.logical_bytes, 4096);
    assert!(
        snap.skipped
            .get(&SkipReason::ReparsePoint)
            .copied()
            .unwrap_or(0)
            >= 1
    );
}

#[test]
fn deduplicates_hardlinks_and_separates_unique_vs_shared_bytes() {
    let tmp = TestTempDir::new("hardlink");
    let r = tmp.path();
    let store_file = r.join("store_blob.bin");
    write_file(&store_file, &vec![42u8; 16384]);

    write_file(&r.join("pkg/package.json"), b"{}");
    let nm = r.join("pkg/node_modules");
    fs::create_dir_all(&nm).unwrap();
    fs::hard_link(&store_file, nm.join("a.bin")).unwrap();
    fs::hard_link(&store_file, nm.join("b.bin")).unwrap();
    write_file(&nm.join("unique.bin"), &vec![1u8; 8192]);

    let snap = run_scan(r, &CancellationToken::new());
    assert_eq!(snap.artifacts.len(), 1);
    let s = snap.artifacts[0].sizes;
    assert_eq!(s.file_count, 3);
    assert_eq!(s.hardlinked_file_count, 2);
    // 16384 counted once + 8192 unique = 24576 logical bytes
    assert_eq!(s.logical_bytes, 24576);
    assert!(s.unique_allocated_bytes >= 8192);
    assert!(s.shared_hardlink_bytes >= 16384);
    assert_eq!(
        s.allocated_bytes,
        s.unique_allocated_bytes + s.shared_hardlink_bytes
    );
}

#[test]
fn outer_wins_for_nested_and_keeps_monorepo_distinct() {
    let tmp = TestTempDir::new("rollup");
    let r = tmp.path();

    write_file(&r.join("root_app/package.json"), b"{}");
    write_file(&r.join("root_app/node_modules/pkg/package.json"), b"{}");
    write_file(
        &r.join("root_app/node_modules/pkg/node_modules/deep.js"),
        b"x",
    );

    write_file(&r.join("mono/packages/a/package.json"), b"{}");
    write_file(&r.join("mono/packages/a/node_modules/a.js"), b"a");
    write_file(&r.join("mono/packages/b/package.json"), b"{}");
    write_file(&r.join("mono/packages/b/node_modules/b.js"), b"b");

    let snap = run_scan(r, &CancellationToken::new());
    assert_eq!(snap.artifacts.len(), 3, "got: {:?}", snap.artifacts);
}

#[test]
fn pre_cancelled_token_returns_cancelled_snapshot() {
    let tmp = TestTempDir::new("cancel");
    write_file(
        &tmp.path().join("app/Cargo.toml"),
        b"[package]\nname=\"a\"\n",
    );
    write_file(&tmp.path().join("app/target/debug/a.bin"), b"data");

    let token = CancellationToken::new();
    token.cancel();
    let snap = run_scan(tmp.path(), &token);
    assert!(snap.cancelled);
    assert_eq!(snap.artifacts, []);
}

#[test]
fn deduplicates_shared_hardlinks_across_separate_artifacts() {
    let tmp = TestTempDir::new("cross_hardlink");
    let r = tmp.path();
    let store_blob = r.join("shared_store.bin");
    write_file(&store_blob, &vec![55u8; 16384]);

    write_file(&r.join("mono/a/package.json"), b"{}");
    fs::create_dir_all(r.join("mono/a/node_modules")).unwrap();
    fs::hard_link(&store_blob, r.join("mono/a/node_modules/blob.bin")).unwrap();
    write_file(&r.join("mono/a/node_modules/only_a.bin"), &vec![1u8; 8192]);

    write_file(&r.join("mono/b/package.json"), b"{}");
    fs::create_dir_all(r.join("mono/b/node_modules")).unwrap();
    fs::hard_link(&store_blob, r.join("mono/b/node_modules/blob.bin")).unwrap();
    write_file(&r.join("mono/b/node_modules/only_b.bin"), &vec![2u8; 8192]);

    let snap = run_scan(r, &CancellationToken::new());
    assert_eq!(snap.artifacts.len(), 2);
    for a in &snap.artifacts {
        assert!(a.sizes.shared_hardlink_bytes >= 16384);
        assert!(a.sizes.unique_allocated_bytes >= 8192);
    }
    // Global total counts the 16 KiB shared blob ONCE, not doubled!
    let expected_shared = snap.artifacts[0].sizes.shared_hardlink_bytes;
    assert_eq!(snap.total_sizes.shared_hardlink_bytes, expected_shared);
    assert_eq!(snap.total_sizes.logical_bytes, 16384 + 8192 + 8192);
    assert_eq!(
        snap.total_sizes.allocated_bytes,
        snap.total_sizes.unique_allocated_bytes + snap.total_sizes.shared_hardlink_bytes
    );
}

#[test]
fn deduplicates_and_collapses_overlapping_cli_roots() {
    let tmp = TestTempDir::new("overlap_roots");
    let r = tmp.path();
    write_file(&r.join("app/Cargo.toml"), b"[package]\nname=\"a\"\n");
    write_file(&r.join("app/target/debug/a.bin"), &vec![1u8; 8192]);

    let scanner = WalkDirScanner;
    let request = ScanRequest {
        roots: vec![r.to_path_buf(), r.to_path_buf(), r.join("app")],
        ecosystems: None,
        min_size_bytes: 0,
        min_age_days: None,
        use_mft: false,
    };
    let snap = scanner
        .scan(
            &request,
            &DetectorRegistry::built_in(),
            &SystemDenyList::default_windows(),
            &FsActivityReader,
            &CancellationToken::new(),
            &NoopProgressSink,
        )
        .unwrap();
    assert_eq!(snap.roots.len(), 1);
    assert_eq!(snap.artifacts.len(), 1);
}

#[test]
fn supports_direct_artifact_cli_root() {
    let tmp = TestTempDir::new("direct_root");
    let app = tmp.path().join("demo");
    write_file(&app.join("Cargo.toml"), b"[package]\nname=\"demo\"\n");
    write_file(&app.join("target/debug/demo.exe"), &vec![3u8; 8192]);

    let snap = run_scan(&app.join("target"), &CancellationToken::new());
    assert_eq!(snap.artifacts.len(), 1);
    assert_eq!(snap.artifacts[0].ecosystem, Ecosystem::Rust);
    assert_eq!(snap.artifacts[0].sizes.logical_bytes, 8192);
}

#[test]
fn uncommitted_wip_overrides_stale_git_metadata() {
    use std::time::Duration;

    let tmp = TestTempDir::new("wip_override");
    let app = tmp.path().join("repo");
    write_file(&app.join("Cargo.toml"), b"[package]\nname=\"wip\"\n");
    write_file(&app.join("target/debug/wip.exe"), &vec![4u8; 8192]);
    let git_index = app.join(".git/index");
    write_file(&git_index, b"old");

    // Backdate `.git/index` by 120 days while `src/main.rs` is brand new.
    let old_time = SystemTime::now() - Duration::from_secs(120 * 86_400);
    fs::File::options()
        .write(true)
        .open(&git_index)
        .unwrap()
        .set_modified(old_time)
        .unwrap();
    write_file(&app.join("src/main.rs"), b"fn main() {}\n");

    let snap = run_scan(tmp.path(), &CancellationToken::new());
    assert_eq!(snap.artifacts.len(), 1);
    assert_eq!(
        snap.artifacts[0].dormancy_band,
        siltmark_core::DormancyBand::Active
    );
    assert_eq!(
        snap.artifacts[0].activity_source,
        siltmark_core::ActivitySource::SourceMtime
    );
}

#[test]
fn ignores_unc_gitdir_in_untrusted_dot_git_file() {
    for (tag, payload) in [
        (
            "bs",
            b"gitdir: \\\\127.0.0.1\\nonexistent\\share\n".as_slice(),
        ),
        (
            "mix_bf",
            b"gitdir: \\/127.0.0.1\\nonexistent\\share\n".as_slice(),
        ),
        (
            "mix_fb",
            b"gitdir: /\\127.0.0.1/nonexistent/share\n".as_slice(),
        ),
    ] {
        let tmp = TestTempDir::new(&format!("unc_gitdir_{tag}"));
        let app = tmp.path().join("repo");
        write_file(&app.join("Cargo.toml"), b"[package]\nname=\"u\"\n");
        write_file(&app.join("target/debug/u.exe"), &vec![6u8; 8192]);
        write_file(&app.join(".git"), payload);

        let snap = run_scan(tmp.path(), &CancellationToken::new());
        assert_eq!(snap.artifacts.len(), 1);
        assert_eq!(
            snap.artifacts[0].activity_source,
            siltmark_core::ActivitySource::GitMetadata
        );
    }
}

#[test]
fn measure_artifact_subtree_prunes_denied_subdirectory() {
    let tmp = TestTempDir::new("prune_denied_sub");
    let app = tmp.path().join("demo");
    let keep_dir = app.join("target/keep_secret");
    write_file(&app.join("Cargo.toml"), b"[package]\nname=\"demo\"\n");
    write_file(&app.join("target/debug/demo.exe"), &vec![1u8; 4096]);
    write_file(&keep_dir.join("a.bin"), &vec![2u8; 4096]);
    write_file(&keep_dir.join("nested/b.bin"), &vec![3u8; 4096]);

    let keep_canon = siltmark_ntfs::win32::canonicalize_dir_root(&keep_dir)
        .unwrap()
        .path;
    let deny_list = SystemDenyList::default_windows().with_absolute_prefixes([keep_canon]);

    let req = ScanRequest {
        roots: vec![tmp.path().to_path_buf()],
        ecosystems: None,
        min_size_bytes: 0,
        min_age_days: None,
        use_mft: false,
    };
    let snap = WalkDirScanner
        .scan(
            &req,
            &DetectorRegistry::built_in(),
            &deny_list,
            &FsActivityReader,
            &CancellationToken::new(),
            &NoopProgressSink,
        )
        .unwrap();
    assert_eq!(snap.artifacts.len(), 1);
    assert_eq!(snap.artifacts[0].sizes.file_count, 1);
    assert_eq!(
        snap.artifacts[0]
            .skipped
            .get(&SkipReason::DeniedSystemPath)
            .copied(),
        Some(1)
    );
}

#[test]
fn activity_reader_skips_denied_subdirectory_in_shallow_source_scan() {
    use std::time::Duration;

    let tmp = TestTempDir::new("activity_denied_sub");
    let app = tmp.path().join("demo");
    let cargo = app.join("Cargo.toml");
    let main_rs = app.join("src/main.rs");
    let bin = app.join("target/debug/demo.exe");
    let denied_sub = app.join("denied_sub");
    let fresh_in_denied = denied_sub.join("fresh.rs");

    write_file(&cargo, b"[package]\nname=\"demo\"\n");
    write_file(&main_rs, b"fn main() {}\n");
    write_file(&bin, &vec![1u8; 4096]);
    write_file(&fresh_in_denied, b"// brand new inside denied subdir\n");

    let old_time = SystemTime::now() - Duration::from_secs(60 * 86_400);
    for p in [&cargo, &main_rs, &bin] {
        fs::File::options()
            .write(true)
            .open(p)
            .unwrap()
            .set_modified(old_time)
            .unwrap();
    }

    let denied_canon = siltmark_ntfs::win32::canonicalize_dir_root(&denied_sub)
        .unwrap()
        .path;
    let deny_list = SystemDenyList::default_windows().with_absolute_prefixes([denied_canon]);

    let req = ScanRequest {
        roots: vec![tmp.path().to_path_buf()],
        ecosystems: None,
        min_size_bytes: 0,
        min_age_days: None,
        use_mft: false,
    };
    let snap = WalkDirScanner
        .scan(
            &req,
            &DetectorRegistry::built_in(),
            &deny_list,
            &FsActivityReader,
            &CancellationToken::new(),
            &NoopProgressSink,
        )
        .unwrap();
    assert_eq!(snap.artifacts.len(), 1);
    assert_eq!(
        snap.artifacts[0].dormancy_band,
        siltmark_core::DormancyBand::Dormant,
        "denied_sub must not refresh project dormancy"
    );
    assert!(
        snap.artifacts[0].age_days.unwrap_or(0) >= 59,
        "expected age >= 59 days, got {:?}",
        snap.artifacts[0].age_days
    );
}

#[test]
fn accepts_direct_cli_root_over_260_chars() {
    let tmp = TestTempDir::new("direct_long");
    let seg = "a_very_long_directory_segment_name_1234567890";
    let mut deep = tmp.path().to_path_buf();
    for _ in 0..6 {
        deep = deep.join(seg);
    }
    assert!(deep.to_string_lossy().len() > 260);
    let verbatim_deep = PathBuf::from(format!(r"\\?\{}", deep.display()));
    fs::create_dir_all(verbatim_deep.join("target/debug")).unwrap();
    fs::write(
        verbatim_deep.join("Cargo.toml"),
        b"[package]\nname=\"dl\"\n",
    )
    .unwrap();
    fs::write(verbatim_deep.join("target/debug/dl.bin"), vec![2u8; 8192]).unwrap();

    // Pass non-verbatim >260-char path directly as CLI root.
    let snap = run_scan(&deep, &CancellationToken::new());
    assert_eq!(snap.artifacts.len(), 1);
    assert_eq!(snap.artifacts[0].ecosystem, Ecosystem::Rust);
    assert_eq!(snap.artifacts[0].sizes.logical_bytes, 8192);
}

#[test]
fn reads_relative_git_worktree_metadata() {
    use std::time::Duration;

    let tmp = TestTempDir::new("rel_worktree");
    let r = tmp.path();
    let git_index = r.join("repo_git/worktrees/wt1/index");
    write_file(&git_index, b"fresh");

    let wt = r.join("wt1");
    write_file(&wt.join("Cargo.toml"), b"[package]\nname=\"wt\"\n");
    write_file(&wt.join("target/debug/wt.exe"), &vec![5u8; 8192]);
    let dot_git = wt.join(".git");
    write_file(&dot_git, b"gitdir: ../repo_git/worktrees/wt1\n");

    // Backdate `.git`, `Cargo.toml`, and artifact file by 60 days while `worktrees/wt1/index` is fresh.
    let old_time = SystemTime::now() - Duration::from_secs(60 * 86_400);
    for p in [
        &dot_git,
        &wt.join("Cargo.toml"),
        &wt.join("target/debug/wt.exe"),
    ] {
        fs::File::options()
            .write(true)
            .open(p)
            .unwrap()
            .set_modified(old_time)
            .unwrap();
    }

    let snap = run_scan(&wt, &CancellationToken::new());
    assert_eq!(snap.artifacts.len(), 1);
    assert_eq!(
        snap.artifacts[0].dormancy_band,
        siltmark_core::DormancyBand::Active
    );
    assert_eq!(
        snap.artifacts[0].activity_source,
        siltmark_core::ActivitySource::GitMetadata
    );
}

#[test]
fn ignores_git_logs_junction_in_activity_reader() {
    use std::time::Duration;

    let tmp = TestTempDir::new("git_logs_junc");
    let r = tmp.path();
    let external = r.join("external_fresh");
    write_file(&external.join("HEAD"), b"000000 ref: refs/heads/main\n");

    let app = r.join("repo");
    let cargo = app.join("Cargo.toml");
    let bin = app.join("target/debug/app.exe");
    let git_index = app.join(".git/index");
    let git_head = app.join(".git/HEAD");
    write_file(&cargo, b"[package]\nname=\"j\"\n");
    write_file(&bin, &vec![1u8; 4096]);
    write_file(&git_index, b"old");
    write_file(&git_head, b"ref: refs/heads/main\n");

    let junc = app.join(".git").join("logs");
    let status = Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(&junc)
        .arg(&external)
        .output()
        .unwrap();
    assert!(
        status.status.success(),
        "mklink /J failed: stderr={}",
        String::from_utf8_lossy(&status.stderr)
    );

    let old_time = SystemTime::now() - Duration::from_secs(60 * 86_400);
    for p in [&cargo, &bin, &git_index, &git_head] {
        fs::File::options()
            .write(true)
            .open(p)
            .unwrap()
            .set_modified(old_time)
            .unwrap();
    }

    let snap = run_scan(&app, &CancellationToken::new());
    assert_eq!(snap.artifacts.len(), 1);
    assert_eq!(
        snap.artifacts[0].dormancy_band,
        siltmark_core::DormancyBand::Dormant,
        ".git\\logs junction must not refresh project dormancy"
    );
    assert!(
        snap.artifacts[0].age_days.unwrap_or(0) >= 59,
        "expected age >= 59, got {:?}",
        snap.artifacts[0].age_days
    );
}
