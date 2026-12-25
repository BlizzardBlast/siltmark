#![allow(clippy::unwrap_used)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use siltmark_core::{
    CancellationToken, DetectorRegistry, Ecosystem, NoopProgressSink, ProgressEvent, ProgressSink,
    ScanRequest, SystemDenyList, VolumeScanner,
};
use siltmark_ntfs::{FsActivityReader, WalkDirScanner};

struct TestTempDir(PathBuf);

impl TestTempDir {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "siltmark_soak_scan_{tag}_{}_{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }
}

impl Drop for TestTempDir {
    fn drop(&mut self) {
        cleanup_safe(&self.0);
    }
}

fn cleanup_safe(path: &Path) {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0010;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    let Ok(meta) = fs::symlink_metadata(path) else {
        return;
    };
    let attrs = meta.file_attributes();
    if attrs & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        if attrs & FILE_ATTRIBUTE_DIRECTORY != 0 {
            let _ = fs::remove_dir(path);
        } else {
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
        let _ = fs::remove_file(path);
    }
}

fn write_file(path: &Path, bytes: &[u8]) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, bytes).unwrap();
}

struct CancellingSink {
    seen: AtomicUsize,
    cancel_after: usize,
    token: CancellationToken,
}

impl ProgressSink for CancellingSink {
    fn emit(&self, event: ProgressEvent) {
        if matches!(event, ProgressEvent::ArtifactFound { .. }) {
            let count = self.seen.fetch_add(1, Ordering::AcqRel) + 1;
            if count >= self.cancel_after {
                self.token.cancel();
            }
        }
    }
}

#[test]
fn soak_multi_ecosystem_tree_repeatability_and_cancellation() {
    let tmp = TestTempDir::new("multi_eco");
    let root = &tmp.0;
    let payload = vec![b'S'; 8_192];

    // 1. Rust (+ denied .git dir inside repo)
    write_file(&root.join("p_rust/Cargo.toml"), b"[package]\nname=\"r\"\n");
    write_file(&root.join("p_rust/.git/index"), b"git");
    for i in 0..16 {
        write_file(
            &root.join(format!("p_rust/target/debug/f_{i}.rlib")),
            &payload,
        );
    }

    // 2. JS/TS (+ nested node_modules that must roll up into outer)
    write_file(&root.join("p_node/package.json"), b"{\"name\":\"n\"}");
    write_file(
        &root.join("p_node/node_modules/pkg/node_modules/sub/index.js"),
        &payload,
    );
    for i in 0..16 {
        write_file(
            &root.join(format!("p_node/node_modules/pkg/f_{i}.js")),
            &payload,
        );
    }

    // 3. Python .venv + __pycache__
    write_file(
        &root.join("p_py/pyproject.toml"),
        b"[project]\nname=\"p\"\n",
    );
    write_file(&root.join("p_py/.venv/pyvenv.cfg"), b"home = C:\\Python\n");
    for i in 0..12 {
        write_file(&root.join(format!("p_py/.venv/Lib/m_{i}.py")), &payload);
        write_file(&root.join(format!("p_py/__pycache__/m_{i}.pyc")), &payload);
    }

    // 4. .NET bin + obj
    write_file(&root.join("p_dotnet/App.csproj"), b"<Project/>");
    for i in 0..10 {
        write_file(
            &root.join(format!("p_dotnet/bin/Debug/a_{i}.dll")),
            &payload,
        );
        write_file(
            &root.join(format!("p_dotnet/obj/Debug/a_{i}.cache")),
            &payload,
        );
    }

    // 5. Java Maven
    write_file(&root.join("p_maven/pom.xml"), b"<project/>");
    for i in 0..12 {
        write_file(
            &root.join(format!("p_maven/target/classes/C_{i}.class")),
            &payload,
        );
    }

    // 6. Java Gradle
    write_file(&root.join("p_gradle/build.gradle.kts"), b"// gradle");
    for i in 0..12 {
        write_file(
            &root.join(format!("p_gradle/build/classes/G_{i}.class")),
            &payload,
        );
    }

    // 7. C++ CMake
    write_file(&root.join("p_cpp/CMakeLists.txt"), b"project(demo)");
    write_file(&root.join("p_cpp/build/CMakeCache.txt"), b"# cache");
    for i in 0..12 {
        write_file(&root.join(format!("p_cpp/build/obj_{i}.obj")), &payload);
    }

    // 8. Dart/Flutter (.dart_tool + build)
    write_file(&root.join("p_flutter/pubspec.yaml"), b"name: demo\n");
    for i in 0..10 {
        write_file(
            &root.join(format!("p_flutter/.dart_tool/c_{i}.json")),
            &payload,
        );
        write_file(
            &root.join(format!("p_flutter/build/flutter_assets/a_{i}.bin")),
            &payload,
        );
    }

    // 9. Zig (.zig-cache + zig-out)
    write_file(&root.join("p_zig/build.zig"), b"// zig");
    for i in 0..10 {
        write_file(&root.join(format!("p_zig/.zig-cache/z_{i}.o")), &payload);
        write_file(&root.join(format!("p_zig/zig-out/bin/z_{i}.exe")), &payload);
    }

    // 10. Rust with hardlink pair + NTFS junction inside artifact (use `join` for `\` separators
    // so `cmd /C mklink /J` does not parse `/` as switches).
    write_file(
        &root.join("p_links").join("Cargo.toml"),
        b"[package]\nname=\"l\"\n",
    );
    let hl_a = root.join("p_links").join("target").join("a.bin");
    let hl_b = root.join("p_links").join("target").join("b.bin");
    write_file(&hl_a, &payload);
    fs::hard_link(&hl_a, &hl_b).unwrap();
    let ext = root.join("external_junction_target");
    write_file(&ext.join("ignore.bin"), &payload);
    let junc = root.join("p_links").join("target").join("link_ext");
    let status = Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(&junc)
        .arg(&ext)
        .status()
        .unwrap();
    assert!(status.success(), "mklink /J failed");

    let req = ScanRequest {
        roots: vec![root.clone()],
        ecosystems: None,
        min_size_bytes: 0,
        min_age_days: None,
        use_mft: false,
    };
    let detectors = DetectorRegistry::built_in();
    let deny = SystemDenyList::default_windows();

    let s1 = WalkDirScanner
        .scan(
            &req,
            &detectors,
            &deny,
            &FsActivityReader,
            &CancellationToken::new(),
            &NoopProgressSink,
        )
        .unwrap();
    let s2 = WalkDirScanner
        .scan(
            &req,
            &detectors,
            &deny,
            &FsActivityReader,
            &CancellationToken::new(),
            &NoopProgressSink,
        )
        .unwrap();

    // Verify all 8 ecosystems discovered and results are 100% repeatable.
    assert_eq!(s1.artifacts.len(), s2.artifacts.len());
    assert_eq!(s1.total_sizes, s2.total_sizes);
    assert_eq!(s1.skipped, s2.skipped);
    for (a, b) in s1.artifacts.iter().zip(s2.artifacts.iter()) {
        assert_eq!(a.path, b.path);
        assert_eq!(a.ecosystem, b.ecosystem);
        assert_eq!(a.sizes, b.sizes);
    }
    for eco in Ecosystem::ALL {
        assert!(
            s1.artifacts.iter().any(|a| a.ecosystem == eco),
            "missing ecosystem {eco}"
        );
    }

    // Verify cooperative cancellation via ProgressSink produces a well-formed cancelled snapshot.
    let cancel = CancellationToken::new();
    let sink = CancellingSink {
        seen: AtomicUsize::new(0),
        cancel_after: 3,
        token: cancel.clone(),
    };
    let s_cancel = WalkDirScanner
        .scan(&req, &detectors, &deny, &FsActivityReader, &cancel, &sink)
        .unwrap();
    assert!(s_cancel.cancelled);
    assert_ne!(s_cancel.artifacts, [] as [siltmark_core::ArtifactMatch; 0]);
}
