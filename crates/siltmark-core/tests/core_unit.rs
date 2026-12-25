use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::time::{Duration, SystemTime};

use siltmark_core::{
    ActionKind, ActionPlanner, ActivityRecord, ActivitySource, ArtifactMatch, CanonicalRootInfo,
    CompressionAlgorithm, DetectorRegistry, DirContext, DormancyBand, DormancyScorer, Ecosystem,
    FileId, FileIdentity, GlobalSizeAggregator, HardlinkLedger, PlanPolicy, PurgeMode,
    ScanSnapshot, SizeMetrics, SkipReason, SystemDenyList, VerbatimPath, VolumeIdentity,
    collapse_overlapping_roots, rollup_outer_wins,
};

type DetectorCase<'a> = (
    &'a str,
    &'a [&'a str],
    &'a [&'a str],
    Option<(&'static str, Ecosystem)>,
);

#[allow(clippy::unwrap_used)]
fn vp(s: &str) -> VerbatimPath {
    VerbatimPath::from_verbatim_str(s).unwrap()
}

fn svec(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| (*s).to_owned()).collect()
}

#[test]
fn verbatim_path_normalizes_and_checks_boundaries() {
    let p = VerbatimPath::from_verbatim_str(r"\\?\c:/Dev/MyApp/target/").unwrap();
    assert_eq!(p.drive_letter(), 'C');
    assert_eq!(p.to_string(), r"C:\Dev\MyApp\target");
    assert_eq!(p.depth(), 3);
    assert_eq!(p.parent().unwrap().to_string(), r"C:\Dev\MyApp");
    assert_eq!(p.join_segment(OsStr::new("debug")).unwrap().depth(), 4);

    let p2 = vp(r"\\?\C:\Dev\MyApp\target2");
    assert!(!p2.starts_with_component_ci(&p));
    assert!(p.is_strict_ancestor_of_ci(&vp(r"\\?\C:\dev\myapp\TARGET\debug")));
    assert!(!p.is_strict_ancestor_of_ci(&vp(r"\\?\C:\DEV\MYAPP\TARGET")));

    assert!(VerbatimPath::from_verbatim_str(r"\\?\UNC\server\share\dir").is_err());
    assert!(VerbatimPath::from_verbatim_str(r"\\.\C:\dir").is_err());
    assert!(VerbatimPath::from_verbatim_str(r"C:\relative\no\prefix").is_err());
    assert!(VerbatimPath::from_verbatim_str(r"\\?\C:\a\..\b").is_err());
    assert!(vp(r"\\?\C:\").is_volume_root());
    assert_eq!(vp(r"\\?\C:\").depth(), 0);
}

#[test]
fn deny_list_enforces_inv02_and_self_exclusion() {
    let deny = SystemDenyList::default_windows()
        .with_absolute_prefixes([vp(r"\\?\D:\WinOS")])
        .with_protected_exact_roots([vp(r"\\?\C:\Users\dev")])
        .with_self_exe(vp(r"\\?\C:\src\siltmark\target\debug\siltmark.exe"));

    assert!(deny.is_denied(&vp(r"\\?\C:\Windows\System32")));
    assert!(deny.is_denied(&vp(r"\\?\C:\windows.old\Users")));
    assert!(deny.is_denied(&vp(r"\\?\C:\Program Files (x86)\Foo")));
    assert!(deny.is_denied(&vp(r"\\?\C:\MSOCache\All Users")));
    assert!(deny.is_denied(&vp(
        r"\\?\C:\Users\alice\AppData\Local\Programs\Microsoft VS Code\resources\app\node_modules"
    )));
    assert!(deny.is_denied(&vp(r"\\?\C:\Users\alice\AppData\Local\Packages\Pkg")));
    assert!(deny.is_denied(&vp(r"\\?\C:\Users\alice\AppData\Roaming\Microsoft\Foo")));
    assert!(deny.is_denied(&vp(r"\\?\D:\WinOS\System32")));
    assert!(deny.is_denied(&vp(r"\\?\C:\repo\.git\objects")));
    assert!(!deny.is_denied(&vp(r"\\?\C:\dev\project\target")));

    assert!(deny.is_forbidden_artifact_root(&vp(r"\\?\C:\")));
    assert!(deny.is_forbidden_artifact_root(&vp(r"\\?\C:\Users\dev")));
    assert!(!deny.is_forbidden_artifact_root(&vp(r"\\?\C:\Users\dev\code\target")));

    // Ancestor self-exclusion: excludes target/ when running target/debug/siltmark.exe
    assert!(deny.is_self_excluded(&vp(r"\\?\C:\src\siltmark\target")));
    assert!(deny.is_self_excluded(&vp(r"\\?\C:\src\siltmark\target\debug")));
    assert!(!deny.is_self_excluded(&vp(r"\\?\C:\src\other\target")));
}

#[test]
fn detector_registry_covers_all_eight_ecosystems_and_guards() {
    let reg = DetectorRegistry::built_in();

    let cases: &[DetectorCase<'_>] = &[
        // 1. Rust
        (
            "target",
            &["Cargo.toml"],
            &[],
            Some(("rust.target", Ecosystem::Rust)),
        ),
        (
            "TARGET",
            &["cargo.toml"],
            &[],
            Some(("rust.target", Ecosystem::Rust)),
        ),
        ("target", &["README.md"], &[], None),
        // 2. JS/TS
        (
            "node_modules",
            &["package.json"],
            &[],
            Some(("js.node_modules", Ecosystem::JsTs)),
        ),
        (
            ".next",
            &["package.json"],
            &[],
            Some(("js.next", Ecosystem::JsTs)),
        ),
        (
            ".nuxt",
            &["package.json"],
            &[],
            Some(("js.nuxt", Ecosystem::JsTs)),
        ),
        (
            ".svelte-kit",
            &["package.json"],
            &[],
            Some(("js.svelte_kit", Ecosystem::JsTs)),
        ),
        (
            ".turbo",
            &["package.json"],
            &[],
            Some(("js.turbo", Ecosystem::JsTs)),
        ),
        (
            ".parcel-cache",
            &["package.json"],
            &[],
            Some(("js.parcel_cache", Ecosystem::JsTs)),
        ),
        ("node_modules", &[], &[], None),
        // 3. Python
        (
            ".venv",
            &["pyproject.toml"],
            &["pyvenv.cfg"],
            Some(("python.venv", Ecosystem::Python)),
        ),
        (
            "venv",
            &["requirements.txt"],
            &["pyvenv.cfg"],
            Some(("python.venv", Ecosystem::Python)),
        ),
        (".venv", &["pyproject.toml"], &[], None), // missing pyvenv.cfg
        ("venv", &[], &["pyvenv.cfg"], None),      // missing python marker
        (
            "__pycache__",
            &["setup.py"],
            &[],
            Some(("python.cache", Ecosystem::Python)),
        ),
        (
            ".pytest_cache",
            &["uv.lock"],
            &[],
            Some(("python.cache", Ecosystem::Python)),
        ),
        (
            ".ruff_cache",
            &["poetry.lock"],
            &[],
            Some(("python.cache", Ecosystem::Python)),
        ),
        // 4. .NET
        (
            "bin",
            &["App.csproj"],
            &[],
            Some(("dotnet.bin_obj", Ecosystem::DotNet)),
        ),
        (
            "obj",
            &["Lib.FSPROJ"],
            &[],
            Some(("dotnet.bin_obj", Ecosystem::DotNet)),
        ),
        (
            "bin",
            &["Legacy.vbproj"],
            &[],
            Some(("dotnet.bin_obj", Ecosystem::DotNet)),
        ),
        ("bin", &["README.md"], &[], None),
        // 5. Java (Maven / Gradle)
        (
            "target",
            &["pom.xml"],
            &[],
            Some(("java.maven_target", Ecosystem::Java)),
        ),
        (
            ".gradle",
            &["settings.gradle.kts"],
            &[],
            Some(("java.gradle_cache", Ecosystem::Java)),
        ),
        (
            "build",
            &["build.gradle"],
            &["classes"],
            Some(("java.gradle_build", Ecosystem::Java)),
        ),
        ("build", &["build.gradle"], &[], None), // missing Gradle sub-marker
        // 6. C / C++
        (
            "build",
            &["CMakeLists.txt"],
            &["CMakeCache.txt"],
            Some(("cpp.cmake_build", Ecosystem::Cpp)),
        ),
        (
            "out",
            &["CMakeLists.txt"],
            &["CMakeCache.txt"],
            Some(("cpp.cmake_build", Ecosystem::Cpp)),
        ),
        (
            "cmake-build-release",
            &["CMakeLists.txt"],
            &["CMakeCache.txt"],
            Some(("cpp.cmake_build", Ecosystem::Cpp)),
        ),
        ("build", &["CMakeLists.txt"], &[], None), // missing CMakeCache.txt
        // 7. Dart / Flutter
        (
            ".dart_tool",
            &["pubspec.yaml"],
            &[],
            Some(("dart.tool", Ecosystem::DartFlutter)),
        ),
        (
            "build",
            &["pubspec.yaml", ".dart_tool"],
            &[],
            Some(("dart.build", Ecosystem::DartFlutter)),
        ),
        (
            "build",
            &["pubspec.yaml"],
            &["flutter_assets"],
            Some(("dart.build", Ecosystem::DartFlutter)),
        ),
        ("build", &["pubspec.yaml"], &[], None),
        // 8. Zig
        (
            ".zig-cache",
            &["build.zig"],
            &[],
            Some(("zig.artifacts", Ecosystem::Zig)),
        ),
        (
            "zig-out",
            &["build.zig"],
            &[],
            Some(("zig.artifacts", Ecosystem::Zig)),
        ),
        ("zig-out", &[], &[], None),
        // Precedence tie-breakers
        (
            "target",
            &["Cargo.toml", "pom.xml"],
            &[],
            Some(("rust.target", Ecosystem::Rust)),
        ),
        (
            "build",
            &["build.gradle", "CMakeLists.txt"],
            &["classes", "CMakeCache.txt"],
            Some(("java.gradle_build", Ecosystem::Java)),
        ),
        (
            "build",
            &["CMakeLists.txt", "pubspec.yaml"],
            &["CMakeCache.txt", "flutter_assets"],
            Some(("cpp.cmake_build", Ecosystem::Cpp)),
        ),
    ];

    for (dir, siblings, children, expected) in cases {
        let sibs = svec(siblings);
        let kids = svec(children);
        let ctx = DirContext {
            dir_name: dir,
            sibling_names: &sibs,
            child_names: &kids,
        };
        let got = reg.detect(&ctx).map(|h| (h.detector_id, h.ecosystem));
        assert_eq!(
            got, *expected,
            "dir={dir} siblings={siblings:?} children={children:?}"
        );
    }
}

#[test]
fn hardlink_ledger_deduplicates_and_separates_shared_bytes() {
    let mut ledger = HardlinkLedger::new();
    let mut metrics = SizeMetrics::default();
    let vol = VolumeIdentity(42);

    // Unique file
    assert!(ledger.record_file(
        &mut metrics,
        FileIdentity {
            volume: vol,
            file_id: FileId(1)
        },
        100,
        4096,
        1
    ));
    // Hardlinked file seen twice (e.g., pnpm store)
    assert!(ledger.record_file(
        &mut metrics,
        FileIdentity {
            volume: vol,
            file_id: FileId(2)
        },
        500,
        4096,
        2
    ));
    assert!(!ledger.record_file(
        &mut metrics,
        FileIdentity {
            volume: vol,
            file_id: FileId(2)
        },
        500,
        4096,
        2
    ));

    assert_eq!(metrics.file_count, 3);
    assert_eq!(metrics.hardlinked_file_count, 2);
    assert_eq!(metrics.logical_bytes, 600);
    assert_eq!(metrics.allocated_bytes, 8192);
    assert_eq!(metrics.unique_allocated_bytes, 4096);
    assert_eq!(metrics.shared_hardlink_bytes, 4096);
}

#[test]
fn outer_wins_rollup_collapses_nested_but_preserves_monorepo() {
    let mk = |path: &str, root: &str| ArtifactMatch {
        detector_id: "js.node_modules",
        ecosystem: Ecosystem::JsTs,
        path: vp(path),
        project_root: vp(root),
        sizes: SizeMetrics::default(),
        dormancy_band: DormancyBand::Dormant,
        age_days: Some(40),
        activity_source: ActivitySource::SourceMtime,
        self_excluded: false,
        skipped: BTreeMap::new(),
    };

    let rolled = rollup_outer_wins(vec![
        mk(
            r"\\?\C:\repo\node_modules\pkg\node_modules",
            r"\\?\C:\repo\node_modules\pkg",
        ),
        mk(r"\\?\C:\repo\node_modules", r"\\?\C:\repo"),
        mk(
            r"\\?\C:\repo\packages\a\node_modules",
            r"\\?\C:\repo\packages\a",
        ),
        mk(
            r"\\?\C:\repo\packages\b\node_modules",
            r"\\?\C:\repo\packages\b",
        ),
    ]);
    let paths: Vec<String> = rolled.iter().map(|m| m.path.to_string()).collect();
    assert_eq!(
        paths,
        vec![
            r"C:\repo\node_modules",
            r"C:\repo\packages\a\node_modules",
            r"C:\repo\packages\b\node_modules",
        ]
    );
}

#[test]
fn dormancy_scorer_bands_and_future_clamping() {
    let now = SystemTime::UNIX_EPOCH + Duration::from_secs(200 * 86_400);
    let scorer = DormancyScorer::default();

    let (b, age, src) = scorer.score(
        now,
        Some(&ActivityRecord {
            last_active: Some(now + Duration::from_secs(3600)),
            source: ActivitySource::GitMetadata,
        }),
    );
    assert_eq!(
        (b, age, src),
        (DormancyBand::Active, Some(0), ActivitySource::GitMetadata)
    );

    let (b, age, _) = scorer.score(
        now,
        Some(&ActivityRecord {
            last_active: Some(now - Duration::from_secs(10 * 86_400)),
            source: ActivitySource::SourceMtime,
        }),
    );
    assert_eq!((b, age), (DormancyBand::Cooling, Some(10)));

    let (b, age, _) = scorer.score(
        now,
        Some(&ActivityRecord {
            last_active: Some(now - Duration::from_secs(45 * 86_400)),
            source: ActivitySource::ArtifactMtime,
        }),
    );
    assert_eq!((b, age), (DormancyBand::Dormant, Some(45)));

    let (b, age, _) = scorer.score(
        now,
        Some(&ActivityRecord {
            last_active: Some(now - Duration::from_secs(120 * 86_400)),
            source: ActivitySource::UsnJournal,
        }),
    );
    assert_eq!((b, age), (DormancyBand::Stale, Some(120)));

    let (b, age, src) = scorer.score(now, None);
    assert_eq!(
        (b, age, src),
        (DormancyBand::Unknown, None, ActivitySource::Unknown)
    );
}

#[test]
fn skip_reason_partial_failure_classification() {
    assert!(SkipReason::Locked.is_partial_failure());
    assert!(SkipReason::AccessDenied.is_partial_failure());
    assert!(SkipReason::TrashUnavailable.is_partial_failure());
    assert!(SkipReason::IoError.is_partial_failure());

    assert!(!SkipReason::NotBeneficial.is_partial_failure());
    assert!(!SkipReason::TooSmall.is_partial_failure());
    assert!(!SkipReason::AlreadyCompacted.is_partial_failure());
    assert!(!SkipReason::ReparsePoint.is_partial_failure());
    assert!(!SkipReason::CloudPlaceholder.is_partial_failure());
    assert!(!SkipReason::SelfExcluded.is_partial_failure());
}

#[test]
fn action_planner_respects_self_exclusion_and_unknown_dormancy() {
    let sizes = SizeMetrics {
        logical_bytes: 10_000,
        allocated_bytes: 8_192,
        unique_allocated_bytes: 4_096,
        shared_hardlink_bytes: 4_096,
        file_count: 2,
        hardlinked_file_count: 1,
    };
    let snapshot = ScanSnapshot {
        artifacts: vec![
            ArtifactMatch {
                detector_id: "rust.target",
                ecosystem: Ecosystem::Rust,
                path: vp(r"\\?\C:\a\target"),
                project_root: vp(r"\\?\C:\a"),
                sizes,
                dormancy_band: DormancyBand::Stale,
                age_days: Some(100),
                activity_source: ActivitySource::GitMetadata,
                self_excluded: true,
                skipped: BTreeMap::new(),
            },
            ArtifactMatch {
                detector_id: "rust.target",
                ecosystem: Ecosystem::Rust,
                path: vp(r"\\?\C:\b\target"),
                project_root: vp(r"\\?\C:\b"),
                sizes,
                dormancy_band: DormancyBand::Unknown,
                age_days: None,
                activity_source: ActivitySource::Unknown,
                self_excluded: false,
                skipped: BTreeMap::new(),
            },
            ArtifactMatch {
                detector_id: "rust.target",
                ecosystem: Ecosystem::Rust,
                path: vp(r"\\?\C:\c\target"),
                project_root: vp(r"\\?\C:\c"),
                sizes,
                dormancy_band: DormancyBand::Dormant,
                age_days: Some(40),
                activity_source: ActivitySource::SourceMtime,
                self_excluded: false,
                skipped: BTreeMap::new(),
            },
        ],
        ..ScanSnapshot::default()
    };

    let plan = ActionPlanner::plan(
        &snapshot,
        &PlanPolicy {
            action: ActionKind::Purge {
                mode: PurgeMode::Trash,
            },
            min_age_days: Some(30),
            include_unknown_dormancy: false,
        },
    );
    assert_eq!(plan.actions.len(), 1);
    assert_eq!(plan.actions[0].path, vp(r"\\?\C:\c\target"));
    assert_eq!(plan.actions[0].estimated_bytes, 4_096); // unique only!
    assert_eq!(plan.skipped.len(), 2);
    assert_eq!(plan.skipped[0].reason, SkipReason::SelfExcluded);
    assert_eq!(plan.skipped[1].reason, SkipReason::UnknownDormancy);

    let compact_plan = ActionPlanner::plan(
        &snapshot,
        &PlanPolicy {
            action: ActionKind::Compact {
                algo: CompressionAlgorithm::Lzx,
                recompress: false,
                include_hardlinks: false,
            },
            min_age_days: Some(30),
            include_unknown_dormancy: false,
        },
    );
    assert_eq!(compact_plan.actions[0].estimated_bytes, 4_096); // unique only when include_hardlinks=false!
}

#[test]
fn verbatim_path_rejects_embedded_nul_and_supports_eq_ci() {
    let err = VerbatimPath::from_verbatim_str("\\\\?\\C:\\foo\0bar");
    assert_eq!(err, Err(siltmark_core::PathError::EmbeddedNul));
    assert!(vp(r"\\?\C:\Foo\Bar").eq_ci(&vp(r"\\?\c:\foo\BAR")));
    assert!(!vp(r"\\?\C:\Foo\Bar").eq_ci(&vp(r"\\?\C:\Foo\Bar2")));
}

#[test]
fn rollup_outer_wins_deduplicates_exact_duplicate_paths() {
    let mk = |path: &str, root: &str| ArtifactMatch {
        detector_id: "rust.target",
        ecosystem: Ecosystem::Rust,
        path: vp(path),
        project_root: vp(root),
        sizes: SizeMetrics::default(),
        dormancy_band: DormancyBand::Dormant,
        age_days: Some(40),
        activity_source: ActivitySource::SourceMtime,
        self_excluded: false,
        skipped: BTreeMap::new(),
    };

    let rolled = rollup_outer_wins(vec![
        mk(r"\\?\C:\repo\target", r"\\?\C:\repo"),
        mk(r"\\?\C:\repo\TARGET", r"\\?\C:\repo"),
    ]);
    assert_eq!(rolled.len(), 1);
}

#[test]
fn detector_registry_prefilters_dir_names() {
    let reg = DetectorRegistry::built_in();
    assert!(reg.could_match_dir_name("target"));
    assert!(reg.could_match_dir_name("NODE_MODULES"));
    assert!(reg.could_match_dir_name("cmake-build-Debug"));
    assert!(reg.could_match_dir_name(".venv"));
    assert!(reg.could_match_dir_name("zig-out"));
    assert!(!reg.could_match_dir_name("src"));
    assert!(!reg.could_match_dir_name("docs"));
    assert!(!reg.could_match_dir_name("components"));
}

#[test]
fn deny_list_is_system_denied_allows_dot_git_component() {
    let deny = SystemDenyList::default_windows();
    assert!(deny.is_denied(&vp(r"\\?\C:\dev\repo\.git")));
    assert!(!deny.is_system_denied(&vp(r"\\?\C:\dev\repo\.git")));
    assert!(deny.is_system_denied(&vp(r"\\?\C:\Windows\System32")));
}

#[test]
fn detector_registry_identifies_relevant_markers() {
    let reg = DetectorRegistry::built_in();
    for marker in [
        "Cargo.toml",
        "package.json",
        "pyproject.toml",
        "pyvenv.cfg",
        "App.CSPROJ",
        "Lib.fsproj",
        "Old.vbproj",
        "pom.xml",
        "build.gradle.kts",
        "classes",
        "CMakeLists.txt",
        "CMakeCache.txt",
        "pubspec.yaml",
        ".dart_tool",
        "flutter_assets",
        "build.zig",
    ] {
        assert!(reg.is_relevant_marker(marker), "expected marker: {marker}");
    }
    for unrelated in ["main.rs", "index.js", "README.md", ".csproj", "notes.txt"] {
        assert!(
            !reg.is_relevant_marker(unrelated),
            "unexpected marker: {unrelated}"
        );
    }
}

#[test]
fn global_size_aggregator_deduplicates_same_and_cross_artifact_hardlinks() {
    let vol = VolumeIdentity(7);
    let shared_cross = FileIdentity {
        volume: vol,
        file_id: FileId(100),
    };
    let shared_same = FileIdentity {
        volume: vol,
        file_id: FileId(200),
    };
    let unique_a = FileIdentity {
        volume: vol,
        file_id: FileId(300),
    };
    let unique_b = FileIdentity {
        volume: vol,
        file_id: FileId(400),
    };

    // Artifact A: unique_a (4 KiB), shared_cross (16 KiB), shared_same x2 (8 KiB logical/alloc)
    let mut ledger_a = HardlinkLedger::new();
    let mut sizes_a = SizeMetrics::default();
    let mut shared_a = Vec::new();
    assert!(ledger_a.record_file(&mut sizes_a, unique_a, 3_000, 4_096, 1));
    if ledger_a.record_file(&mut sizes_a, shared_cross, 15_000, 16_384, 2) {
        shared_a.push((shared_cross, 15_000, 16_384));
    }
    if ledger_a.record_file(&mut sizes_a, shared_same, 7_000, 8_192, 2) {
        shared_a.push((shared_same, 7_000, 8_192));
    }
    assert!(!ledger_a.record_file(&mut sizes_a, shared_same, 7_000, 8_192, 2));

    // Artifact B: unique_b (4 KiB), shared_cross (16 KiB)
    let mut ledger_b = HardlinkLedger::new();
    let mut sizes_b = SizeMetrics::default();
    let mut shared_b = Vec::new();
    assert!(ledger_b.record_file(&mut sizes_b, unique_b, 2_000, 4_096, 1));
    if ledger_b.record_file(&mut sizes_b, shared_cross, 15_000, 16_384, 2) {
        shared_b.push((shared_cross, 15_000, 16_384));
    }

    let mut agg = GlobalSizeAggregator::new();
    agg.fold_artifact(&sizes_a, &shared_a);
    agg.fold_artifact(&sizes_b, &shared_b);
    let total = agg.into_total();

    assert_eq!(total.file_count, 6);
    assert_eq!(total.hardlinked_file_count, 4);
    assert_eq!(total.logical_bytes, 3_000 + 2_000 + 15_000 + 7_000);
    assert_eq!(total.unique_allocated_bytes, 4_096 + 4_096);
    assert_eq!(total.shared_hardlink_bytes, 16_384 + 8_192);
    assert_eq!(total.allocated_bytes, 4_096 + 4_096 + 16_384 + 8_192);
}

#[test]
fn collapse_overlapping_roots_keeps_shallowest_and_distinct() {
    let mk = |p: &str| CanonicalRootInfo {
        path: vp(p),
        volume: VolumeIdentity(1),
        filesystem: "NTFS".to_owned(),
        cluster_size_bytes: 4096,
    };
    let collapsed = collapse_overlapping_roots(vec![
        mk(r"\\?\C:\dev\app\sub"),
        mk(r"\\?\C:\DEV\APP"),
        mk(r"\\?\C:\dev\app2"),
        mk(r"\\?\C:\dev\app"),
    ]);
    let paths: Vec<String> = collapsed.iter().map(|r| r.path.to_string()).collect();
    assert_eq!(paths, vec![r"C:\DEV\APP", r"C:\dev\app2"]);
}

#[test]
fn deny_list_contains_denied_prefix_checks_strict_descendants() {
    let deny = SystemDenyList::default_windows()
        .with_absolute_prefixes([vp(r"\\?\D:\dev\app\target\keep")]);

    assert!(deny.contains_denied_prefix(&vp(r"\\?\D:\dev\app\target")));
    assert!(deny.contains_denied_prefix(&vp(r"\\?\D:\DEV\APP")));
    assert!(!deny.contains_denied_prefix(&vp(r"\\?\D:\dev\app\target\keep")));
    assert!(!deny.contains_denied_prefix(&vp(r"\\?\D:\dev\app\target2")));
    assert!(!deny.contains_denied_prefix(&vp(r"\\?\C:\dev\app\target")));
}

#[test]
fn eq_ascii_ci_str_matches_ascii_and_unicode() {
    use siltmark_core::path::eq_ascii_ci_str;
    let to_u16 = |s: &str| s.encode_utf16().collect::<Vec<u16>>();

    assert!(eq_ascii_ci_str(&to_u16("AppData"), "appdata"));
    assert!(!eq_ascii_ci_str(&to_u16("AppData"), "appdat"));
    assert!(!eq_ascii_ci_str(&to_u16("AppData"), "appdatas"));
    assert!(eq_ascii_ci_str(&to_u16("Café"), "café"));
    assert!(!eq_ascii_ci_str(&to_u16("Café"), "cafe"));
}

#[test]
fn deny_list_contains_denied_prefix_covers_volume_roots_and_users_appdata_ancestors() {
    let deny = SystemDenyList::default_windows();
    for ancestor in [
        r"\\?\C:\",
        r"\\?\D:\",
        r"\\?\C:\Users",
        r"\\?\C:\Users\alice",
        r"\\?\C:\Users\alice\AppData",
        r"\\?\C:\Users\alice\AppData\Local",
        r"\\?\C:\Users\alice\AppData\Roaming",
        r"\\?\c:\users\ALICE\appdata\local",
    ] {
        assert!(
            deny.contains_denied_prefix(&vp(ancestor)),
            "expected contains_denied_prefix=true for {ancestor}"
        );
    }
    assert!(!deny.contains_denied_prefix(&vp(r"\\?\C:\Users\alice\projects")));
    assert!(!deny.contains_denied_prefix(&vp(r"\\?\C:\Users\alice\AppData\LocalLow")));

    let redirected = SystemDenyList::default_windows()
        .with_protected_exact_roots([vp(r"\\?\D:\Profiles\alice")]);
    assert!(redirected.contains_denied_prefix(&vp(r"\\?\D:\Profiles")));
    assert!(!redirected.contains_denied_prefix(&vp(r"\\?\D:\Profiles\alice")));
}

#[test]
fn deny_list_enforces_volume_relative_rules_on_folder_mount_points() {
    let deny = SystemDenyList::default_windows().with_volume_mount_roots([vp(r"\\?\C:\mnt\volB")]);
    assert!(deny.is_denied(&vp(r"\\?\C:\mnt\volB\Windows")));
    assert!(deny.is_denied(&vp(r"\\?\C:\mnt\volB\$Recycle.Bin")));
    assert!(deny.is_denied(&vp(r"\\?\C:\mnt\volB\Users\alice\AppData\Local\Microsoft")));
    assert!(deny.is_forbidden_artifact_root(&vp(r"\\?\C:\mnt\volB")));
    assert!(deny.contains_denied_prefix(&vp(r"\\?\C:\mnt\volB")));
    assert!(deny.contains_denied_prefix(&vp(r"\\?\C:\mnt")));
    assert!(deny.contains_denied_prefix(&vp(r"\\?\C:\mnt\volB\Users\alice\AppData")));
    assert!(!deny.is_denied(&vp(r"\\?\C:\mnt\volB\dev\app\target")));
    assert!(!deny.contains_denied_prefix(&vp(r"\\?\C:\mnt\volB\dev\app")));
}

#[test]
fn collapse_overlapping_roots_preserves_nested_distinct_volume_mount_points() {
    use siltmark_core::CanonicalRootInfo;
    let collapsed = collapse_overlapping_roots(vec![
        CanonicalRootInfo {
            path: vp(r"\\?\C:\"),
            volume: VolumeIdentity(1),
            filesystem: "NTFS".to_owned(),
            cluster_size_bytes: 4_096,
        },
        CanonicalRootInfo {
            path: vp(r"\\?\C:\mnt\volB\projects"),
            volume: VolumeIdentity(2),
            filesystem: "NTFS".to_owned(),
            cluster_size_bytes: 4_096,
        },
        CanonicalRootInfo {
            path: vp(r"\\?\C:\dev\same_vol"),
            volume: VolumeIdentity(1),
            filesystem: "NTFS".to_owned(),
            cluster_size_bytes: 4_096,
        },
    ]);
    let paths: Vec<String> = collapsed.iter().map(|r| r.path.to_string()).collect();
    assert_eq!(paths, vec![r"C:\", r"C:\mnt\volB\projects"]);
}

#[test]
fn action_planner_compact_estimate_respects_include_hardlinks() {
    let snapshot = ScanSnapshot {
        artifacts: vec![ArtifactMatch {
            detector_id: "js.node_modules",
            ecosystem: Ecosystem::JsTs,
            path: vp(r"\\?\C:\dev\app\node_modules"),
            project_root: vp(r"\\?\C:\dev\app"),
            sizes: SizeMetrics {
                logical_bytes: 10_000,
                allocated_bytes: 8_192,
                unique_allocated_bytes: 2_048,
                shared_hardlink_bytes: 6_144,
                file_count: 3,
                hardlinked_file_count: 2,
            },
            dormancy_band: DormancyBand::Dormant,
            age_days: Some(45),
            activity_source: ActivitySource::SourceMtime,
            self_excluded: false,
            skipped: BTreeMap::new(),
        }],
        ..ScanSnapshot::default()
    };

    let skip_hl = ActionPlanner::plan(
        &snapshot,
        &PlanPolicy {
            action: ActionKind::Compact {
                algo: CompressionAlgorithm::Lzx,
                recompress: false,
                include_hardlinks: false,
            },
            min_age_days: None,
            include_unknown_dormancy: false,
        },
    );
    assert_eq!(skip_hl.actions[0].estimated_bytes, 2_048);

    let incl_hl = ActionPlanner::plan(
        &snapshot,
        &PlanPolicy {
            action: ActionKind::Compact {
                algo: CompressionAlgorithm::Lzx,
                recompress: false,
                include_hardlinks: true,
            },
            min_age_days: None,
            include_unknown_dormancy: false,
        },
    );
    assert_eq!(incl_hl.actions[0].estimated_bytes, 8_192);
}

#[test]
fn global_size_aggregator_deduplicates_duplicate_shared_entries_in_single_call() {
    let shared_id = FileIdentity {
        volume: VolumeIdentity(7),
        file_id: FileId(9),
    };
    let sizes = SizeMetrics {
        logical_bytes: 10_000,
        allocated_bytes: 8_192,
        unique_allocated_bytes: 4_096,
        shared_hardlink_bytes: 4_096,
        file_count: 2,
        hardlinked_file_count: 1,
    };

    let mut clean = GlobalSizeAggregator::new();
    clean.fold_artifact(&sizes, &[(shared_id, 5_000, 4_096)]);

    let mut duped = GlobalSizeAggregator::new();
    duped.fold_artifact(
        &sizes,
        &[(shared_id, 5_000, 4_096), (shared_id, 5_000, 4_096)],
    );

    assert_eq!(duped.into_total(), clean.into_total());
}
