#![allow(clippy::unwrap_used)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use siltmark_core::{
    ActivitySource, CancellationToken, DetectorRegistry, NoopProgressSink, ScanRequest,
    SystemDenyList, VolumeScanner,
};
use siltmark_ntfs::{FsActivityReader, MftVolumeScanner, WalkDirScanner};

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path =
            std::env::temp_dir().join(format!("siltmark_l4_parity_{}_{nanos}", std::process::id()));
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn write_file(path: &Path, bytes: &[u8]) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, bytes).unwrap();
}

#[test]
#[ignore = "requires elevated Administrator privileges"]
fn elevated_mft_matches_walkdir_scanner_and_usn_activity() {
    let tmp = TempDir::new();
    let r = &tmp.0;

    write_file(&r.join("rust/Cargo.toml"), b"[package]\nname=\"p\"\n");
    write_file(&r.join("rust/target/debug/p.exe"), &vec![1u8; 8192]);
    let lznt_file = r.join("rust/target/debug/lznt1.bin");
    write_file(&lznt_file, &vec![0u8; 128 * 1024]);
    let lznt_compressed = match Command::new("compact")
        .args(["/c", "/q"])
        .arg(&lznt_file)
        .status()
    {
        Ok(st) if st.success() => true,
        Ok(st) => {
            eprintln!("warning: compact /c returned {st:?}; continuing without LZNT1 check");
            false
        }
        Err(err) => {
            eprintln!(
                "warning: failed to launch compact /c ({err}); continuing without LZNT1 check"
            );
            false
        }
    };
    write_file(&r.join("node/package.json"), b"{}");
    let shared = r.join("shared.bin");
    write_file(&shared, &vec![2u8; 16384]);
    fs::create_dir_all(r.join("node/node_modules")).unwrap();
    fs::hard_link(&shared, r.join("node/node_modules/a.bin")).unwrap();
    fs::hard_link(&shared, r.join("node/node_modules/b.bin")).unwrap();

    let external = r.join("ext");
    write_file(&external.join("Cargo.toml"), b"[package]\nname=\"e\"\n");
    write_file(&external.join("target/debug/e.exe"), &vec![3u8; 8192]);
    let junc = r.join("rust").join("junc");
    let status = Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(&junc)
        .arg(&external)
        .status()
        .unwrap();
    assert!(status.success(), "mklink /J failed with status: {status:?}");

    let req = ScanRequest {
        roots: vec![r.join("rust"), r.join("node")],
        ecosystems: None,
        min_size_bytes: 0,
        min_age_days: None,
        use_mft: false,
    };
    let det = DetectorRegistry::built_in();
    let deny = SystemDenyList::default_windows();
    let cancel = CancellationToken::new();

    let walk = WalkDirScanner
        .scan(
            &req,
            &det,
            &deny,
            &FsActivityReader,
            &cancel,
            &NoopProgressSink,
        )
        .unwrap();
    let mut mft_req = req.clone();
    mft_req.use_mft = true;
    let mft = MftVolumeScanner
        .scan(
            &mft_req,
            &det,
            &deny,
            &FsActivityReader,
            &cancel,
            &NoopProgressSink,
        )
        .unwrap();

    assert_eq!(walk.artifacts.len(), 2);
    assert_eq!(walk.artifacts.len(), mft.artifacts.len());
    assert!(
        walk.skipped
            .get(&siltmark_core::SkipReason::ReparsePoint)
            .copied()
            .unwrap_or(0)
            >= 1,
        "expected WalkDirScanner to skip junction as ReparsePoint"
    );
    assert!(
        mft.skipped
            .get(&siltmark_core::SkipReason::ReparsePoint)
            .copied()
            .unwrap_or(0)
            >= 1,
        "expected MftVolumeScanner to skip junction as ReparsePoint"
    );
    for (w, m) in walk.artifacts.iter().zip(mft.artifacts.iter()) {
        assert_eq!(w.path, m.path);
        assert_eq!(w.ecosystem, m.ecosystem);
        assert_eq!(w.sizes.file_count, m.sizes.file_count);
        assert_eq!(w.sizes.logical_bytes, m.sizes.logical_bytes);
        assert_eq!(w.sizes.hardlinked_file_count, m.sizes.hardlinked_file_count);
        if lznt_compressed {
            assert_eq!(
                w.sizes.allocated_bytes, m.sizes.allocated_bytes,
                "allocated_bytes mismatch for {}",
                w.path
            );
        }
    }
    assert!(
        mft.artifacts
            .iter()
            .any(|a| a.activity_source == ActivitySource::UsnJournal)
    );
}
