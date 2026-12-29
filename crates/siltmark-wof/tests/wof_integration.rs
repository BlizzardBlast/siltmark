#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::fs::{self, OpenOptions};
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use siltmark_core::{
    CancellationToken, CompactionBackend, CompactionError, CompactionInspector,
    CompressionAlgorithm, PurgeBackend, PurgeError, PurgeMode, SkipReason, SystemDenyList,
    VerbatimPath,
};
use siltmark_wof::win32_fs::{open_pinned, set_basic_info};
use siltmark_wof::{Win32PurgeBackend, WofCompactionBackend};
use windows::Win32::Storage::FileSystem::{
    FILE_ATTRIBUTE_OFFLINE, FILE_ATTRIBUTE_SYSTEM, FILE_BASIC_INFO, FILE_SHARE_DELETE,
    FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_WRITE_ATTRIBUTES,
};

const FILE_ATTRIBUTE_READONLY: u32 = 0x0001;

struct TestTempDir(PathBuf);

impl TestTempDir {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path =
            std::env::temp_dir().join(format!("siltmark_wof_{tag}_{}_{nanos}", std::process::id()));
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn verbatim(sub: &Path) -> VerbatimPath {
        let raw = format!(r"\\?\{}", sub.to_string_lossy());
        VerbatimPath::from_verbatim_str(&raw).unwrap()
    }
}

impl Drop for TestTempDir {
    fn drop(&mut self) {
        // Clear any lingering read-only bits inside the temp dir before cleanup.
        let mut stack = vec![self.0.clone()];
        while let Some(cur) = stack.pop() {
            if let Ok(entries) = fs::read_dir(&cur) {
                for entry in entries.flatten() {
                    let p = entry.path();
                    if let Ok(meta) = fs::symlink_metadata(&p) {
                        if meta.file_type().is_dir() && (meta.file_attributes() & 0x0400 == 0) {
                            stack.push(p);
                        } else if meta.file_attributes() & FILE_ATTRIBUTE_READONLY != 0 {
                            let mut perms = meta.permissions();
                            // Windows-only test temp-dir cleanup (`siltmark` targets Windows only).
                            #[allow(clippy::permissions_set_readonly_false)]
                            perms.set_readonly(false);
                            let _ = fs::set_permissions(&p, perms);
                        }
                    }
                }
            }
        }
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn pseudo_random_bytes(len: usize) -> Vec<u8> {
    let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
    let mut out = Vec::with_capacity(len);
    for _ in 0..len {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        out.push((state & 0xFF) as u8);
    }
    out
}

#[test]
fn wof_compact_inspect_recompress_and_decompress_roundtrip() {
    let tmp = TestTempDir::new("roundtrip");
    let file_path = tmp.0.join("compressible.bin");
    let payload = vec![b'A'; 256 * 1024];
    fs::write(&file_path, &payload).unwrap();
    let vp = TestTempDir::verbatim(&file_path);

    let backend = WofCompactionBackend::default();
    let before = backend.inspect(&vp).unwrap();
    assert!(!before.is_wof_compressed);
    assert_eq!(before.logical_bytes, payload.len() as u64);

    // Compact with XPRESS4K
    let after_x4 = backend
        .compact(&vp, CompressionAlgorithm::Xpress4k, false, false)
        .unwrap();
    assert!(after_x4.is_wof_compressed);
    assert_eq!(after_x4.algorithm, Some(CompressionAlgorithm::Xpress4k));
    assert!(
        after_x4.allocated_bytes < after_x4.logical_bytes,
        "expected space savings: alloc={} logical={}",
        after_x4.allocated_bytes,
        after_x4.logical_bytes
    );
    assert_eq!(fs::read(&file_path).unwrap(), payload);

    // Without --recompress, compacting with LZX skips with AlreadyCompacted.
    let err = backend
        .compact(&vp, CompressionAlgorithm::Lzx, false, false)
        .unwrap_err();
    assert!(
        matches!(err, CompactionError::Skipped(SkipReason::AlreadyCompacted)),
        "expected AlreadyCompacted, got: {err:?}"
    );

    // With --recompress, switch algorithm to LZX.
    let after_lzx = backend
        .compact(&vp, CompressionAlgorithm::Lzx, true, false)
        .unwrap();
    assert!(after_lzx.is_wof_compressed);
    assert_eq!(after_lzx.algorithm, Some(CompressionAlgorithm::Lzx));
    assert_eq!(fs::read(&file_path).unwrap(), payload);

    // Decompress back to normal file.
    let decomp = backend.decompress(&vp).unwrap();
    assert!(!decomp.is_wof_compressed);
    assert_eq!(decomp.algorithm, None);
    assert_eq!(fs::read(&file_path).unwrap(), payload);
}

#[test]
fn wof_respects_not_beneficial_too_small_ads_hardlinks_readonly_and_locks() {
    let tmp = TestTempDir::new("guards");
    let backend = WofCompactionBackend::default();

    // 1. Incompressible data -> NotBeneficial
    let rand_path = tmp.0.join("random.bin");
    fs::write(&rand_path, pseudo_random_bytes(64 * 1024)).unwrap();
    let err = backend
        .compact(
            &TestTempDir::verbatim(&rand_path),
            CompressionAlgorithm::Lzx,
            false,
            false,
        )
        .unwrap_err();
    assert!(
        matches!(err, CompactionError::Skipped(SkipReason::NotBeneficial)),
        "expected NotBeneficial, got: {err:?}"
    );

    // 2. Tiny file -> TooSmall
    let tiny_path = tmp.0.join("tiny.bin");
    fs::write(&tiny_path, vec![b'Z'; 128]).unwrap();
    let err = backend
        .compact(
            &TestTempDir::verbatim(&tiny_path),
            CompressionAlgorithm::Lzx,
            false,
            false,
        )
        .unwrap_err();
    assert!(
        matches!(err, CompactionError::Skipped(SkipReason::TooSmall)),
        "expected TooSmall, got: {err:?}"
    );

    // 3. Alternate Data Stream -> AlternateDataStream
    let ads_base = tmp.0.join("with_ads.bin");
    fs::write(&ads_base, vec![b'B'; 64 * 1024]).unwrap();
    fs::write(format!("{}:extra", ads_base.display()), b"stream-data").unwrap();
    let err = backend
        .compact(
            &TestTempDir::verbatim(&ads_base),
            CompressionAlgorithm::Lzx,
            false,
            false,
        )
        .unwrap_err();
    assert!(
        matches!(
            err,
            CompactionError::Skipped(SkipReason::AlternateDataStream)
        ),
        "expected AlternateDataStream, got: {err:?}"
    );

    // 4. Hardlinked file -> HardlinkSkipped by default, succeeds with include_hardlinks=true
    let hl_a = tmp.0.join("hl_a.bin");
    let hl_b = tmp.0.join("hl_b.bin");
    fs::write(&hl_a, vec![b'C'; 128 * 1024]).unwrap();
    fs::hard_link(&hl_a, &hl_b).unwrap();
    let err = backend
        .compact(
            &TestTempDir::verbatim(&hl_a),
            CompressionAlgorithm::Lzx,
            false,
            false,
        )
        .unwrap_err();
    assert!(
        matches!(err, CompactionError::Skipped(SkipReason::HardlinkSkipped)),
        "expected HardlinkSkipped, got: {err:?}"
    );
    let hl_status = backend
        .compact(
            &TestTempDir::verbatim(&hl_a),
            CompressionAlgorithm::Lzx,
            false,
            true,
        )
        .unwrap();
    assert!(hl_status.is_wof_compressed);

    // 5. Read-only file -> compacts cleanly, restores READONLY, preserves mtime!
    let ro_path = tmp.0.join("readonly.bin");
    fs::write(&ro_path, vec![b'D'; 128 * 1024]).unwrap();
    let orig_mtime = fs::metadata(&ro_path).unwrap().modified().unwrap();
    let mut perms = fs::metadata(&ro_path).unwrap().permissions();
    perms.set_readonly(true);
    fs::set_permissions(&ro_path, perms).unwrap();

    let ro_status = backend
        .compact(
            &TestTempDir::verbatim(&ro_path),
            CompressionAlgorithm::Xpress4k,
            false,
            false,
        )
        .unwrap();
    assert!(ro_status.is_wof_compressed);
    let post_meta = fs::metadata(&ro_path).unwrap();
    assert_ne!(
        post_meta.file_attributes() & FILE_ATTRIBUTE_READONLY,
        0,
        "READONLY attribute must be restored after compaction"
    );
    assert_eq!(
        post_meta.modified().unwrap(),
        orig_mtime,
        "mtime must be preserved by -1 timestamps in ReadOnlyGuard"
    );

    // Decompress the READONLY file and verify READONLY and mtime remain preserved.
    let decomp_ro = backend
        .decompress(&TestTempDir::verbatim(&ro_path))
        .unwrap();
    assert!(!decomp_ro.is_wof_compressed);
    let post_decomp_meta = fs::metadata(&ro_path).unwrap();
    assert_ne!(
        post_decomp_meta.file_attributes() & FILE_ATTRIBUTE_READONLY,
        0,
        "READONLY attribute must be restored after decompression"
    );
    assert_eq!(
        post_decomp_meta.modified().unwrap(),
        orig_mtime,
        "mtime must be preserved after READONLY decompression"
    );

    // Self-excluded directory allows read-only inspect_dir, rejects compact/decompress.
    // Protected exact root rejects compact_dir with DeniedSystemPath.
    let self_dir = tmp.0.join("self_target");
    let self_debug = self_dir.join("debug");
    let protected_exact = tmp.0.join("protected_exact");
    fs::create_dir_all(&self_debug).unwrap();
    fs::create_dir_all(&protected_exact).unwrap();
    let self_exe_path = self_debug.join("siltmark.exe");
    fs::write(&self_exe_path, b"exe").unwrap();
    let self_exe = TestTempDir::verbatim(&self_exe_path);
    let self_target = TestTempDir::verbatim(&self_dir);
    let protected_exact_vp = TestTempDir::verbatim(&protected_exact);
    let self_backend = WofCompactionBackend::new(
        SystemDenyList::default_windows()
            .with_self_exe(self_exe)
            .with_protected_exact_roots([protected_exact_vp.clone()]),
    );
    let inspect_self = self_backend
        .inspect_dir(&self_target, &CancellationToken::new())
        .unwrap();
    assert_eq!(inspect_self.total_files, 1);
    let self_err = self_backend
        .compact_dir(
            &self_target,
            CompressionAlgorithm::Lzx,
            false,
            false,
            None,
            &CancellationToken::new(),
        )
        .unwrap_err();
    assert!(
        matches!(self_err, CompactionError::Skipped(SkipReason::SelfExcluded)),
        "expected SelfExcluded on compact_dir, got: {self_err:?}"
    );
    let self_decomp_err = self_backend
        .decompress_dir(&self_target, None, &CancellationToken::new())
        .unwrap_err();
    assert!(
        matches!(
            self_decomp_err,
            CompactionError::Skipped(SkipReason::SelfExcluded)
        ),
        "expected SelfExcluded on decompress_dir, got: {self_decomp_err:?}"
    );
    let protected_err = self_backend
        .compact_dir(
            &protected_exact_vp,
            CompressionAlgorithm::Lzx,
            false,
            false,
            None,
            &CancellationToken::new(),
        )
        .unwrap_err();
    assert!(
        matches!(
            protected_err,
            CompactionError::Skipped(SkipReason::DeniedSystemPath)
        ),
        "expected DeniedSystemPath on protected exact root, got: {protected_err:?}"
    );

    // FILE_ATTRIBUTE_SYSTEM is rejected even on --recompress of an already-WOF file.
    let sys_path = tmp.0.join("sys_wof.bin");
    fs::write(&sys_path, vec![b'S'; 128 * 1024]).unwrap();
    let sys_vp = TestTempDir::verbatim(&sys_path);
    let sys_wof = backend
        .compact(&sys_vp, CompressionAlgorithm::Xpress4k, false, false)
        .unwrap();
    assert!(sys_wof.is_wof_compressed);
    let sys_handle = open_pinned(
        &sys_vp,
        FILE_WRITE_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        false,
    )
    .unwrap();
    let sys_attrs = fs::metadata(&sys_path).unwrap().file_attributes() | FILE_ATTRIBUTE_SYSTEM.0;
    set_basic_info(
        &sys_handle,
        &FILE_BASIC_INFO {
            CreationTime: -1,
            LastAccessTime: -1,
            LastWriteTime: -1,
            ChangeTime: -1,
            FileAttributes: sys_attrs,
        },
    )
    .unwrap();
    drop(sys_handle);
    let sys_err = backend
        .compact(&sys_vp, CompressionAlgorithm::Lzx, true, false)
        .unwrap_err();
    assert!(
        matches!(
            sys_err,
            CompactionError::Skipped(SkipReason::SystemAttribute)
        ),
        "expected SystemAttribute on --recompress, got: {sys_err:?}"
    );
    let sys_decomp_err = backend.decompress(&sys_vp).unwrap_err();
    assert!(
        matches!(
            sys_decomp_err,
            CompactionError::Skipped(SkipReason::SystemAttribute)
        ),
        "expected SystemAttribute on decompress, got: {sys_decomp_err:?}"
    );

    // 6. Exclusively locked file -> Locked while unlocked sibling compacts inside compact_dir
    let lock_dir = tmp.0.join("lock_dir");
    fs::create_dir_all(&lock_dir).unwrap();
    let locked_file = lock_dir.join("locked.bin");
    let free_file = lock_dir.join("free.bin");
    fs::write(&locked_file, vec![b'E'; 128 * 1024]).unwrap();
    fs::write(&free_file, vec![b'F'; 128 * 1024]).unwrap();
    let _lock_guard = OpenOptions::new()
        .read(true)
        .write(true)
        .share_mode(0)
        .open(&locked_file)
        .unwrap();

    let outcome = backend
        .compact_dir(
            &TestTempDir::verbatim(&lock_dir),
            CompressionAlgorithm::Lzx,
            false,
            false,
            Some(2),
            &CancellationToken::new(),
        )
        .unwrap();
    assert_eq!(outcome.files_modified, 1);
    assert_eq!(outcome.skipped.get(&SkipReason::Locked).copied(), Some(1));
    assert!(outcome.has_partial_failure());
}

#[test]
fn purge_permanent_handles_readonly_junctions_locks_and_deny_list() {
    let tmp = TestTempDir::new("purge");
    let external = tmp.0.join("external_keep");
    fs::create_dir_all(&external).unwrap();
    let ext_file = external.join("precious.txt");
    fs::write(&ext_file, b"do not delete").unwrap();

    let artifact = tmp.0.join("artifact");
    fs::create_dir_all(artifact.join("sub")).unwrap();
    let ro_file = artifact.join("sub").join("ro.bin");
    fs::write(&ro_file, b"readonly").unwrap();
    let mut perms = fs::metadata(&ro_file).unwrap().permissions();
    perms.set_readonly(true);
    fs::set_permissions(&ro_file, perms).unwrap();

    // Junction pointing outside artifact (must be unlinked WITHOUT descending).
    let junc = artifact.join("link_out");
    let status = Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(&junc)
        .arg(&external)
        .status()
        .unwrap();
    assert!(status.success(), "mklink /J failed");

    let backend = Win32PurgeBackend::default();
    let outcome = backend
        .purge_dir_detailed(
            &TestTempDir::verbatim(&artifact),
            PurgeMode::Permanent,
            &CancellationToken::new(),
        )
        .unwrap();
    assert!(outcome.deleted);
    assert!(!artifact.exists());
    assert!(ext_file.exists(), "junction target must survive purge");
    assert_eq!(fs::read(&ext_file).unwrap(), b"do not delete");

    // Locked file records SkipReason::Locked and leaves artifact incomplete.
    let locked_art = tmp.0.join("locked_artifact");
    fs::create_dir_all(&locked_art).unwrap();
    let locked_file = locked_art.join("held.bin");
    let unlocked_file = locked_art.join("gone.bin");
    fs::write(&locked_file, b"held").unwrap();
    fs::write(&unlocked_file, b"gone").unwrap();
    let lock_guard = OpenOptions::new()
        .read(true)
        .write(true)
        .share_mode(0)
        .open(&locked_file)
        .unwrap();
    let outcome_locked = backend
        .purge_dir_detailed(
            &TestTempDir::verbatim(&locked_art),
            PurgeMode::Permanent,
            &CancellationToken::new(),
        )
        .unwrap();
    assert!(!outcome_locked.deleted);
    assert_eq!(
        outcome_locked.skipped.get(&SkipReason::Locked).copied(),
        Some(1)
    );
    assert!(!unlocked_file.exists());
    drop(lock_guard);

    // Denied system path rejected cleanly.
    let deny = SystemDenyList::default_windows().with_self_exe(
        VerbatimPath::from_verbatim_str(r"\\?\C:\app\target\debug\app.exe").unwrap(),
    );
    let guarded = Win32PurgeBackend::new(deny);
    assert!(matches!(
        guarded.purge_dir(
            &VerbatimPath::from_verbatim_str(r"\\?\C:\Windows").unwrap(),
            PurgeMode::Permanent
        ),
        Err(PurgeError::Skipped(SkipReason::DeniedSystemPath))
    ));
    assert!(matches!(
        guarded.purge_dir(
            &VerbatimPath::from_verbatim_str(r"\\?\C:\app\target").unwrap(),
            PurgeMode::Permanent
        ),
        Err(PurgeError::Skipped(SkipReason::SelfExcluded))
    ));

    // Cloud placeholder (FILE_ATTRIBUTE_OFFLINE) skipped during permanent purge and
    // surfaced as Err(PurgeError::Skipped(CloudPlaceholder)) by PurgeBackend::purge_dir.
    let cloud_art = tmp.0.join("cloud_artifact");
    fs::create_dir_all(&cloud_art).unwrap();
    let cloud_stub = cloud_art.join("cloud_stub.bin");
    fs::write(&cloud_stub, b"stub").unwrap();
    let cloud_stub_vp = TestTempDir::verbatim(&cloud_stub);
    let cloud_handle = open_pinned(
        &cloud_stub_vp,
        FILE_WRITE_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        false,
    )
    .unwrap();
    let cloud_attrs =
        fs::metadata(&cloud_stub).unwrap().file_attributes() | FILE_ATTRIBUTE_OFFLINE.0;
    set_basic_info(
        &cloud_handle,
        &FILE_BASIC_INFO {
            CreationTime: -1,
            LastAccessTime: -1,
            LastWriteTime: -1,
            ChangeTime: -1,
            FileAttributes: cloud_attrs,
        },
    )
    .unwrap();
    drop(cloud_handle);
    let cloud_art_vp = TestTempDir::verbatim(&cloud_art);
    let outcome_cloud = backend
        .purge_dir_detailed(
            &cloud_art_vp,
            PurgeMode::Permanent,
            &CancellationToken::new(),
        )
        .unwrap();
    assert!(!outcome_cloud.deleted);
    assert_eq!(
        outcome_cloud
            .skipped
            .get(&SkipReason::CloudPlaceholder)
            .copied(),
        Some(1)
    );
    assert!(cloud_stub.exists(), "cloud placeholder must survive purge");
    let cloud_err = backend
        .purge_dir(&cloud_art_vp, PurgeMode::Permanent)
        .unwrap_err();
    assert!(
        matches!(cloud_err, PurgeError::Skipped(SkipReason::CloudPlaceholder)),
        "expected CloudPlaceholder from purge_dir, got: {cloud_err:?}"
    );
}

#[test]
fn purge_trash_rejects_long_path_without_permanent_fallback() {
    let tmp = TestTempDir::new("trash_long");
    let seg = "a".repeat(60);
    let mut deep = tmp.0.clone();
    for _ in 0..5 {
        deep = deep.join(&seg);
    }
    let verbatim_deep =
        VerbatimPath::from_verbatim_str(&format!(r"\\?\{}", deep.display())).unwrap();
    fs::create_dir_all(verbatim_deep.as_path()).unwrap();
    let keep_file = verbatim_deep.join_segment("keep.txt".as_ref()).unwrap();
    fs::write(keep_file.as_path(), b"must survive").unwrap();

    let backend = Win32PurgeBackend::default();
    let err = backend
        .purge_dir(&verbatim_deep, PurgeMode::Trash)
        .unwrap_err();
    assert!(
        matches!(err, PurgeError::TrashUnavailable(_)),
        "expected TrashUnavailable, got: {err:?}"
    );
    assert!(
        keep_file.as_path().exists(),
        "long-path TrashUnavailable must NEVER fall back to permanent delete"
    );
}

#[test]
fn purge_trash_refuses_artifact_containing_denied_prefix() {
    use siltmark_wof::win32_fs::final_path_by_handle;
    use windows::Win32::Storage::FileSystem::FILE_READ_ATTRIBUTES;

    let tmp = TestTempDir::new("trash_denied_descendant");
    let artifact = tmp.0.join("target");
    let keep = artifact.join("keep");
    fs::create_dir_all(&keep).unwrap();
    let keep_file = keep.join("important.txt");
    fs::write(&keep_file, b"keep me").unwrap();

    // Canonicalize via handle so CI 8.3 temp paths (RUNNER~1) match `final_path_by_handle`.
    let keep_vp = TestTempDir::verbatim(&keep);
    let handle = open_pinned(
        &keep_vp,
        FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        true,
    )
    .unwrap();
    let keep_canon = final_path_by_handle(&handle).unwrap();
    drop(handle);

    let deny = SystemDenyList::default_windows().with_absolute_prefixes([keep_canon]);
    let backend = Win32PurgeBackend::new(deny);
    let err = backend
        .purge_dir_detailed(
            &TestTempDir::verbatim(&artifact),
            PurgeMode::Trash,
            &CancellationToken::new(),
        )
        .unwrap_err();
    assert!(
        matches!(err, PurgeError::Skipped(SkipReason::DeniedSystemPath)),
        "expected DeniedSystemPath for trash with denied descendant, got: {err:?}"
    );
    assert!(keep_file.exists(), "protected nested file must survive");
}

#[test]
fn rejects_ancestor_junction_redirection_across_wof_and_purge() {
    use std::process::Command;

    let tmp = TestTempDir::new("ancestor_junc");
    let external_dir = tmp.0.join("external_dir");
    let external_target = external_dir.join("target");
    fs::create_dir_all(&external_target).unwrap();
    let precious = external_target.join("precious.txt");
    let original_bytes = vec![0u8; 64 * 1024];
    fs::write(&precious, &original_bytes).unwrap();

    let parent_junc = tmp.0.join("parent_junc");
    let status = Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(&parent_junc)
        .arg(&external_dir)
        .status()
        .unwrap();
    assert!(status.success(), "mklink /J failed with status: {status:?}");

    let redirected = TestTempDir::verbatim(&parent_junc.join("target"));
    let cancel = CancellationToken::new();
    let wof = WofCompactionBackend::default();
    let purge = Win32PurgeBackend::default();

    assert!(matches!(
        wof.inspect_dir(&redirected, &cancel),
        Err(CompactionError::Skipped(SkipReason::ReparsePoint))
    ));
    assert!(matches!(
        wof.compact_dir(
            &redirected,
            CompressionAlgorithm::Lzx,
            false,
            false,
            None,
            &cancel
        ),
        Err(CompactionError::Skipped(SkipReason::ReparsePoint))
    ));
    assert!(matches!(
        wof.decompress_dir(&redirected, None, &cancel),
        Err(CompactionError::Skipped(SkipReason::ReparsePoint))
    ));
    assert!(matches!(
        purge.purge_dir_detailed(&redirected, PurgeMode::Trash, &cancel),
        Err(PurgeError::Skipped(SkipReason::ReparsePoint))
    ));
    assert!(matches!(
        purge.purge_dir_detailed(&redirected, PurgeMode::Permanent, &cancel),
        Err(PurgeError::Skipped(SkipReason::ReparsePoint))
    ));

    assert_eq!(fs::read(&precious).unwrap(), original_bytes);
    let report = wof
        .inspect_dir(&TestTempDir::verbatim(&external_target), &cancel)
        .unwrap();
    assert_eq!(report.wof_compressed_files, 0);
}

#[test]
fn parallel_hardlink_compact_and_decompress_do_not_self_lock() {
    let tmp = TestTempDir::new("hl_parallel");
    let dir = tmp.0.join("artifact");
    fs::create_dir_all(&dir).unwrap();
    let base = dir.join("hl_0.bin");
    fs::write(&base, vec![b'H'; 256 * 1024]).unwrap();
    for i in 1..4 {
        fs::hard_link(&base, dir.join(format!("hl_{i}.bin"))).unwrap();
    }
    let dir_vp = TestTempDir::verbatim(&dir);
    let backend = WofCompactionBackend::new(SystemDenyList::default_windows());
    let cancel = CancellationToken::new();

    let compacted = backend
        .compact_dir(
            &dir_vp,
            CompressionAlgorithm::Xpress16k,
            false,
            true,
            Some(4),
            &cancel,
        )
        .unwrap();
    assert_eq!(
        compacted.skipped.get(&SkipReason::Locked).copied(),
        None,
        "parallel hardlinks must not trigger self-contention Locked: {:?}",
        compacted.skipped
    );
    assert_eq!(compacted.files_modified, 1);

    let decompressed = backend.decompress_dir(&dir_vp, Some(4), &cancel).unwrap();
    assert_eq!(
        decompressed.skipped.get(&SkipReason::Locked).copied(),
        None,
        "parallel hardlink decompress must not trigger Locked: {:?}",
        decompressed.skipped
    );
    assert_eq!(decompressed.files_modified, 1);
}

#[test]
fn check_decompress_headroom_handles_uncompressed_slack_and_wof_files() {
    let tmp = TestTempDir::new("headroom_mix");
    let dir = tmp.0.join("artifact");
    fs::create_dir_all(&dir).unwrap();
    for i in 0..8 {
        fs::write(dir.join(format!("small_{i}.txt")), b"tiny").unwrap();
    }
    let wof_file = dir.join("big.bin");
    fs::write(&wof_file, vec![b'W'; 256 * 1024]).unwrap();

    let dir_vp = TestTempDir::verbatim(&dir);
    let backend = WofCompactionBackend::new(SystemDenyList::default_windows());
    let cancel = CancellationToken::new();

    backend
        .compact(
            &TestTempDir::verbatim(&wof_file),
            CompressionAlgorithm::Lzx,
            false,
            false,
        )
        .unwrap();
    backend
        .check_decompress_headroom(&[dir_vp], &cancel)
        .unwrap();
}
