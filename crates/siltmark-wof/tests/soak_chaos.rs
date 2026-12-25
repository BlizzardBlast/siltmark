#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use siltmark_core::{CancellationToken, CompressionAlgorithm, PurgeMode, SkipReason, VerbatimPath};
use siltmark_wof::win32_fs::{is_reparse_point, open_pinned, set_basic_info};
use siltmark_wof::{Win32PurgeBackend, WofCompactionBackend};
use windows::Win32::Storage::FileSystem::{
    FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_READONLY, FILE_BASIC_INFO, FILE_SHARE_DELETE,
    FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_WRITE_ATTRIBUTES,
};

struct TestTempDir(PathBuf);

impl TestTempDir {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "siltmark_soak_wof_{tag}_{}_{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn verbatim(p: &Path) -> VerbatimPath {
        VerbatimPath::from_verbatim_str(&format!(r"\\?\{}", p.display())).unwrap()
    }
}

impl Drop for TestTempDir {
    fn drop(&mut self) {
        cleanup_safe(&self.0);
    }
}

fn cleanup_safe(path: &Path) {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return;
    };
    let attrs = meta.file_attributes();
    if is_reparse_point(attrs) {
        if siltmark_wof::win32_fs::is_dir(attrs) {
            let _ = fs::remove_dir(path);
        } else {
            if attrs & FILE_ATTRIBUTE_READONLY.0 != 0 {
                let raw = path.display().to_string();
                let vp_str = if raw.starts_with(r"\\?\") {
                    raw
                } else {
                    format!(r"\\?\{raw}")
                };
                if let Ok(vp) = VerbatimPath::from_verbatim_str(&vp_str)
                    && let Ok(handle) = open_pinned(
                        &vp,
                        FILE_WRITE_ATTRIBUTES,
                        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                        false,
                    )
                {
                    let cleared = attrs & !FILE_ATTRIBUTE_READONLY.0;
                    let _ = set_basic_info(
                        &handle,
                        &FILE_BASIC_INFO {
                            CreationTime: -1,
                            LastAccessTime: -1,
                            LastWriteTime: -1,
                            ChangeTime: -1,
                            FileAttributes: if cleared == 0 {
                                FILE_ATTRIBUTE_NORMAL.0
                            } else {
                                cleared
                            },
                        },
                    );
                }
            }
            let _ = fs::remove_file(path);
        }
        return;
    }
    if meta.is_dir() {
        if let Ok(rd) = fs::read_dir(path) {
            for entry in rd.flatten() {
                cleanup_safe(&entry.path());
            }
        }
        let _ = fs::remove_dir(path);
    } else {
        let mut perms = meta.permissions();
        if perms.readonly() {
            #[allow(clippy::permissions_set_readonly_false)]
            perms.set_readonly(false);
            let _ = fs::set_permissions(path, perms);
        }
        let _ = fs::remove_file(path);
    }
}

/// Deterministic xorshift64 PRNG (zero external dependencies).
struct XorShift64(u64);

impl XorShift64 {
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn fill_random(&mut self, len: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(len);
        while out.len() < len {
            let bytes = self.next_u64().to_le_bytes();
            let remain = len - out.len();
            out.extend_from_slice(&bytes[..remain.min(8)]);
        }
        out
    }
}

/// Fast 64-bit FNV-1a content hash for verifying byte-for-byte integrity.
fn fnv1a_64(data: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in data {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    hash
}

fn compressible_payload(seed: u8, len: usize) -> Vec<u8> {
    let unit = format!("siltmark-soak-compressible-block-{seed:02x}-0123456789abcdef\n");
    let mut buf = Vec::with_capacity(len);
    while buf.len() < len {
        let take = (len - buf.len()).min(unit.len());
        buf.extend_from_slice(&unit.as_bytes()[..take]);
    }
    buf
}

fn snapshot_hashes(root: &Path) -> BTreeMap<PathBuf, u64> {
    let mut out = BTreeMap::new();
    collect_hashes(root, root, &mut out);
    out
}

fn collect_hashes(base: &Path, cur: &Path, out: &mut BTreeMap<PathBuf, u64>) {
    for entry in fs::read_dir(cur).unwrap().flatten() {
        let p = entry.path();
        let meta = fs::symlink_metadata(&p).unwrap();
        let attrs = meta.file_attributes();
        if is_reparse_point(attrs) && siltmark_wof::win32_fs::is_dir(attrs) {
            continue;
        }
        if siltmark_wof::win32_fs::is_dir(attrs) {
            collect_hashes(base, &p, out);
        } else {
            let rel = p.strip_prefix(base).unwrap().to_path_buf();
            let bytes =
                fs::read(&p).unwrap_or_else(|e| panic!("fs::read failed on {}: {e}", p.display()));
            out.insert(rel, fnv1a_64(&bytes));
        }
    }
}

fn set_readonly_preserving_mtime(path: &Path) -> SystemTime {
    let vp = TestTempDir::verbatim(path);
    let old_mtime = SystemTime::now() - Duration::from_secs(15 * 86_400);
    fs::File::options()
        .write(true)
        .open(path)
        .unwrap()
        .set_modified(old_mtime)
        .unwrap();
    let recorded = fs::metadata(path).unwrap().modified().unwrap();
    let handle = open_pinned(
        &vp,
        FILE_WRITE_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        false,
    )
    .unwrap();
    let attrs = fs::metadata(path).unwrap().file_attributes() | FILE_ATTRIBUTE_READONLY.0;
    set_basic_info(
        &handle,
        &FILE_BASIC_INFO {
            CreationTime: -1,
            LastAccessTime: -1,
            LastWriteTime: -1,
            ChangeTime: -1,
            FileAttributes: attrs,
        },
    )
    .unwrap();
    recorded
}

#[test]
fn soak_parallel_wof_compact_recompress_decompress_preserves_integrity() {
    let tmp = TestTempDir::new("integrity");
    let art = tmp.0.join("artifact");
    let external = tmp.0.join("external_keep");
    fs::create_dir_all(&art).unwrap();
    fs::create_dir_all(&external).unwrap();
    let sentinel = external.join("sentinel.txt");
    fs::write(&sentinel, b"external-untouched").unwrap();

    // 48 compressible files (8 KiB - 64 KiB) across nested directories.
    for i in 0..48usize {
        let sub = art.join(format!("sub_{}", i % 6));
        fs::create_dir_all(&sub).unwrap();
        let size = 8_192 + (i % 8) * 8_192;
        fs::write(
            sub.join(format!("file_{i:02}.dat")),
            compressible_payload(u8::try_from(i).unwrap(), size),
        )
        .unwrap();
    }

    // 8 tiny files (< 4 KiB).
    let tiny_dir = art.join("tiny");
    fs::create_dir_all(&tiny_dir).unwrap();
    for i in 0..8usize {
        fs::write(tiny_dir.join(format!("tiny_{i}.txt")), b"small").unwrap();
    }

    // 5 incompressible pseudo-random files (16 KiB).
    let rand_dir = art.join("random");
    fs::create_dir_all(&rand_dir).unwrap();
    let mut rng = XorShift64(0x9E37_79B9_7F4A_7C15);
    for i in 0..5usize {
        fs::write(
            rand_dir.join(format!("rand_{i}.bin")),
            rng.fill_random(16_384),
        )
        .unwrap();
    }

    // 6 read-only compressible files with backdated mtime.
    let ro_dir = art.join("readonly");
    fs::create_dir_all(&ro_dir).unwrap();
    let mut ro_mtimes = Vec::new();
    for i in 0..6usize {
        let p = ro_dir.join(format!("ro_{i}.log"));
        fs::write(
            &p,
            compressible_payload(0xA0 + u8::try_from(i).unwrap(), 32_768),
        )
        .unwrap();
        let mtime = set_readonly_preserving_mtime(&p);
        ro_mtimes.push((p, mtime));
    }

    // 2 NTFS hardlink pairs (4 directory entries sharing 2 inodes).
    let hl_dir = art.join("hardlinks");
    fs::create_dir_all(&hl_dir).unwrap();
    for i in 0..2usize {
        let a = hl_dir.join(format!("hl_{i}_a.bin"));
        let b = hl_dir.join(format!("hl_{i}_b.bin"));
        fs::write(
            &a,
            compressible_payload(0xC0 + u8::try_from(i).unwrap(), 32_768),
        )
        .unwrap();
        fs::hard_link(&a, &b).unwrap();
    }

    // 1 NTFS junction pointing outside the artifact.
    let junc = art.join("link_out");
    let status = Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(&junc)
        .arg(&external)
        .status()
        .unwrap();
    assert!(status.success(), "mklink /J failed");

    let expected_hashes = snapshot_hashes(&art);
    let backend = WofCompactionBackend::default();
    let art_vp = TestTempDir::verbatim(&art);
    let cancel = CancellationToken::new();

    // 1. Parallel LZX compaction (4 threads).
    let lzx_out = backend
        .compact_dir(
            &art_vp,
            CompressionAlgorithm::Lzx,
            false,
            false,
            Some(4),
            &cancel,
        )
        .unwrap();
    assert_eq!(
        lzx_out.files_modified, 54,
        "expected 48 regular + 6 read-only compressible files modified"
    );
    assert!(lzx_out.bytes_after < lzx_out.bytes_before);
    assert_eq!(lzx_out.skipped.get(&SkipReason::TooSmall).copied(), Some(8));
    assert_eq!(
        lzx_out.skipped.get(&SkipReason::NotBeneficial).copied(),
        Some(5)
    );
    assert_eq!(
        lzx_out.skipped.get(&SkipReason::HardlinkSkipped).copied(),
        Some(4)
    );
    assert_eq!(
        lzx_out.skipped.get(&SkipReason::ReparsePoint).copied(),
        Some(1)
    );
    assert_eq!(snapshot_hashes(&art), expected_hashes);
    assert_eq!(fs::read(&sentinel).unwrap(), b"external-untouched");
    for (p, orig_mtime) in &ro_mtimes {
        let meta = fs::metadata(p).unwrap();
        assert!(meta.permissions().readonly(), "readonly bit lost on {p:?}");
        assert_eq!(
            meta.modified().unwrap(),
            *orig_mtime,
            "mtime drifted on {p:?}"
        );
    }

    // 2. Parallel recompression to XPRESS4K.
    let x4_out = backend
        .compact_dir(
            &art_vp,
            CompressionAlgorithm::Xpress4k,
            true,
            false,
            Some(4),
            &cancel,
        )
        .unwrap();
    assert_eq!(x4_out.files_modified, 54);
    let insp_x4 = backend.inspect_dir(&art_vp, &cancel).unwrap();
    assert_eq!(
        insp_x4
            .by_algorithm
            .get(&CompressionAlgorithm::Xpress4k)
            .copied(),
        Some(x4_out.files_modified)
    );
    assert_eq!(snapshot_hashes(&art), expected_hashes);

    // 3. Parallel decompression back to uncompressed files.
    let dec_out = backend.decompress_dir(&art_vp, Some(4), &cancel).unwrap();
    assert_eq!(dec_out.files_modified, 54);
    let insp_dec = backend.inspect_dir(&art_vp, &cancel).unwrap();
    assert_eq!(insp_dec.wof_compressed_files, 0);
    assert_eq!(snapshot_hashes(&art), expected_hashes);
    for (p, orig_mtime) in &ro_mtimes {
        let meta = fs::metadata(p).unwrap();
        assert!(
            meta.permissions().readonly(),
            "readonly bit lost after decompress on {p:?}"
        );
        assert_eq!(
            meta.modified().unwrap(),
            *orig_mtime,
            "mtime drifted after decompress on {p:?}"
        );
    }
}

#[test]
fn chaos_concurrent_locks_deletions_and_cancellation() {
    let tmp = TestTempDir::new("chaos");
    let art = tmp.0.join("artifact");
    fs::create_dir_all(&art).unwrap();

    // Create 64 compressible files.
    let mut stable_hashes = BTreeMap::new();
    for i in 0..64usize {
        let name = format!("f_{i:02}.dat");
        let p = art.join(&name);
        let payload = compressible_payload(u8::try_from(i).unwrap(), 32_768);
        if i >= 8 {
            stable_hashes.insert(PathBuf::from(name), fnv1a_64(&payload));
        }
        fs::write(&p, payload).unwrap();
    }

    // Hold exclusive locks on files 0..4 and delete transient files 4..8 concurrently.
    let locked_handles: Vec<_> = (0..4)
        .map(|i| {
            OpenOptions::new()
                .read(true)
                .write(true)
                .share_mode(0)
                .open(art.join(format!("f_{i:02}.dat")))
                .unwrap()
        })
        .collect();
    let art_bg = art.clone();
    let deleter = std::thread::spawn(move || {
        for i in 4..8 {
            let _ = fs::remove_file(art_bg.join(format!("f_{i:02}.dat")));
        }
    });

    let backend = WofCompactionBackend::default();
    let art_vp = TestTempDir::verbatim(&art);
    let out = backend
        .compact_dir(
            &art_vp,
            CompressionAlgorithm::Lzx,
            false,
            false,
            Some(4),
            &CancellationToken::new(),
        )
        .unwrap();
    deleter.join().unwrap();
    let locked = out.skipped.get(&SkipReason::Locked).copied().unwrap_or(0);
    assert!(
        (4..=8).contains(&locked),
        "expected 4 locked files (plus at most 4 concurrently deleted transient files), got {locked}"
    );
    assert_eq!(
        out.skipped.get(&SkipReason::IoError).copied().unwrap_or(0),
        0,
        "transient deletions must not surface as IoError"
    );
    drop(locked_handles);

    // All surviving non-locked files keep exact content hashes.
    let after = snapshot_hashes(&art);
    for (rel, expected) in &stable_hashes {
        assert_eq!(
            after.get(rel).copied(),
            Some(*expected),
            "hash mismatch: {rel:?}"
        );
    }

    // Cooperative mid-batch cancellation.
    let cancel = CancellationToken::new();
    let cancel_bg = cancel.clone();
    let flag = Arc::new(AtomicBool::new(false));
    let flag_bg = Arc::clone(&flag);
    let stopper = std::thread::spawn(move || {
        cancel_bg.cancel();
        flag_bg.store(true, Ordering::Release);
    });
    while !flag.load(Ordering::Acquire) {
        std::thread::yield_now();
    }
    let cancelled_out = backend
        .decompress_dir_after_headroom_check(&art_vp, Some(4), &cancel)
        .unwrap();
    stopper.join().unwrap();
    assert!(cancelled_out.cancelled);

    // Permanent purge under exclusive lock leaves locked file and cleans unlocked siblings,
    // then succeeds cleanly after releasing the lock.
    let purge_art = tmp.0.join("purge_chaos");
    fs::create_dir_all(&purge_art).unwrap();
    let held = purge_art.join("held.bin");
    let gone = purge_art.join("gone.bin");
    fs::write(&held, b"lock").unwrap();
    fs::write(&gone, b"delete").unwrap();

    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .share_mode(0)
        .open(&held)
        .unwrap();
    let purge_backend = Win32PurgeBackend::default();
    let purge_vp = TestTempDir::verbatim(&purge_art);
    let first_purge = purge_backend
        .purge_dir_detailed(&purge_vp, PurgeMode::Permanent, &CancellationToken::new())
        .unwrap();
    assert!(!first_purge.deleted);
    assert_eq!(
        first_purge.skipped.get(&SkipReason::Locked).copied(),
        Some(1)
    );
    assert!(!gone.exists());
    drop(lock);

    let second_purge = purge_backend
        .purge_dir_detailed(&purge_vp, PurgeMode::Permanent, &CancellationToken::new())
        .unwrap();
    assert!(second_purge.deleted);
    assert!(!purge_art.exists());
}
