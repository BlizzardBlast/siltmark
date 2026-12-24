use crate::types::Ecosystem;

/// Context for evaluating a candidate artifact directory (`INV-10`).
/// All names are matched ASCII case-insensitively.
#[derive(Debug, Clone)]
pub struct DirContext<'a> {
    pub dir_name: &'a str,
    pub sibling_names: &'a [String],
    pub child_names: &'a [String],
}

impl DirContext<'_> {
    pub fn name_eq_ci(&self, expected: &str) -> bool {
        self.dir_name.eq_ignore_ascii_case(expected)
    }

    pub fn name_starts_with_ci(&self, prefix: &str) -> bool {
        self.dir_name
            .get(..prefix.len())
            .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
    }

    pub fn has_sibling_ci(&self, expected: &str) -> bool {
        self.sibling_names
            .iter()
            .any(|name| name.eq_ignore_ascii_case(expected))
    }

    pub fn has_any_sibling_ci(&self, expected: &[&str]) -> bool {
        expected.iter().any(|e| self.has_sibling_ci(e))
    }

    pub fn has_sibling_ext_ci(&self, ext: &str) -> bool {
        self.sibling_names.iter().any(|name| {
            name.len() > ext.len()
                && name
                    .get(name.len() - ext.len()..)
                    .is_some_and(|tail| tail.eq_ignore_ascii_case(ext))
        })
    }

    pub fn has_child_ci(&self, expected: &str) -> bool {
        self.child_names
            .iter()
            .any(|name| name.eq_ignore_ascii_case(expected))
    }

    pub fn has_any_child_ci(&self, expected: &[&str]) -> bool {
        expected.iter().any(|e| self.has_child_ci(e))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DetectorHit {
    pub detector_id: &'static str,
    pub ecosystem: Ecosystem,
}

/// Open/Closed artifact detector rule interface.
pub trait ArtifactDetector: Send + Sync {
    fn id(&self) -> &'static str;
    fn ecosystem(&self) -> Ecosystem;
    /// Fast name-only prefilter so scanners skip enumerating children of unrelated directories.
    fn matches_dir_name(&self, dir_name: &str) -> bool;
    /// Returns `true` if `name` is a sibling or internal marker referenced by this detector.
    /// Allows `$MFT` scanners to retain only marker filenames in memory.
    fn is_relevant_marker(&self, name: &str) -> bool;
    fn match_dir(&self, ctx: &DirContext<'_>) -> bool;
}

/// Deterministic priority-ordered registry of artifact detectors.
/// Lower index wins; at most one `DetectorHit` is returned per directory.
pub struct DetectorRegistry {
    detectors: Vec<Box<dyn ArtifactDetector>>,
}

impl DetectorRegistry {
    pub fn new(detectors: Vec<Box<dyn ArtifactDetector>>) -> Self {
        Self { detectors }
    }

    /// Registry containing all 8 built-in ecosystems in documented priority order.
    pub fn built_in() -> Self {
        Self::new(vec![
            Box::new(RustTargetDetector),
            Box::new(JsNodeModulesDetector),
            Box::new(JsNextDetector),
            Box::new(JsNuxtDetector),
            Box::new(JsSvelteKitDetector),
            Box::new(JsTurboDetector),
            Box::new(JsParcelCacheDetector),
            Box::new(PythonVenvDetector),
            Box::new(PythonCacheDetector),
            Box::new(DotNetBinObjDetector),
            Box::new(JavaMavenTargetDetector),
            Box::new(JavaGradleCacheDetector),
            Box::new(JavaGradleBuildDetector),
            Box::new(CppCmakeBuildDetector),
            Box::new(DartToolDetector),
            Box::new(DartBuildDetector),
            Box::new(ZigArtifactsDetector),
        ])
    }

    /// Returns `true` if at least one registered detector could match a directory with `dir_name`.
    pub fn could_match_dir_name(&self, dir_name: &str) -> bool {
        self.detectors
            .iter()
            .any(|detector| detector.matches_dir_name(dir_name))
    }

    /// Returns `true` if `name` is a sibling or internal marker used by any registered detector.
    pub fn is_relevant_marker(&self, name: &str) -> bool {
        self.detectors
            .iter()
            .any(|detector| detector.is_relevant_marker(name))
    }

    pub fn detect(&self, ctx: &DirContext<'_>) -> Option<DetectorHit> {
        for detector in &self.detectors {
            if detector.match_dir(ctx) {
                return Some(DetectorHit {
                    detector_id: detector.id(),
                    ecosystem: detector.ecosystem(),
                });
            }
        }
        None
    }

    pub fn len(&self) -> usize {
        self.detectors.len()
    }

    pub fn is_empty(&self) -> bool {
        self.detectors.is_empty()
    }
}

impl Default for DetectorRegistry {
    fn default() -> Self {
        Self::built_in()
    }
}

const PYTHON_MARKERS: &[&str] = &[
    "pyproject.toml",
    "requirements.txt",
    "requirements-dev.txt",
    "setup.py",
    "setup.cfg",
    "Pipfile",
    "poetry.lock",
    "uv.lock",
];

const GRADLE_BUILD_MARKERS: &[&str] = &[
    "classes",
    "libs",
    "tmp",
    "generated",
    "reports",
    "intermediates",
    "outputs",
];

const FLUTTER_BUILD_MARKERS: &[&str] = &["flutter_assets", "app", "cache", "unit_test_assets"];

macro_rules! simple_sibling_detector {
    ($name:ident, $id:expr, $eco:expr, $dirs:expr, $markers:expr) => {
        struct $name;
        impl ArtifactDetector for $name {
            fn id(&self) -> &'static str {
                $id
            }
            fn ecosystem(&self) -> Ecosystem {
                $eco
            }
            fn matches_dir_name(&self, dir_name: &str) -> bool {
                $dirs.iter().any(|d| dir_name.eq_ignore_ascii_case(d))
            }
            fn is_relevant_marker(&self, name: &str) -> bool {
                $markers.iter().any(|m| name.eq_ignore_ascii_case(m))
            }
            fn match_dir(&self, ctx: &DirContext<'_>) -> bool {
                self.matches_dir_name(ctx.dir_name) && ctx.has_any_sibling_ci($markers)
            }
        }
    };
}

simple_sibling_detector!(
    RustTargetDetector,
    "rust.target",
    Ecosystem::Rust,
    ["target"],
    &["Cargo.toml"]
);
simple_sibling_detector!(
    JsNodeModulesDetector,
    "js.node_modules",
    Ecosystem::JsTs,
    ["node_modules"],
    &["package.json"]
);
simple_sibling_detector!(
    JsNextDetector,
    "js.next",
    Ecosystem::JsTs,
    [".next"],
    &["package.json"]
);
simple_sibling_detector!(
    JsNuxtDetector,
    "js.nuxt",
    Ecosystem::JsTs,
    [".nuxt"],
    &["package.json"]
);
simple_sibling_detector!(
    JsSvelteKitDetector,
    "js.svelte_kit",
    Ecosystem::JsTs,
    [".svelte-kit"],
    &["package.json"]
);
simple_sibling_detector!(
    JsTurboDetector,
    "js.turbo",
    Ecosystem::JsTs,
    [".turbo"],
    &["package.json"]
);
simple_sibling_detector!(
    JsParcelCacheDetector,
    "js.parcel_cache",
    Ecosystem::JsTs,
    [".parcel-cache"],
    &["package.json"]
);
simple_sibling_detector!(
    PythonCacheDetector,
    "python.cache",
    Ecosystem::Python,
    [
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        ".tox",
        ".nox"
    ],
    PYTHON_MARKERS
);
simple_sibling_detector!(
    JavaMavenTargetDetector,
    "java.maven_target",
    Ecosystem::Java,
    ["target"],
    &["pom.xml"]
);
simple_sibling_detector!(
    JavaGradleCacheDetector,
    "java.gradle_cache",
    Ecosystem::Java,
    [".gradle"],
    &[
        "build.gradle",
        "build.gradle.kts",
        "settings.gradle",
        "settings.gradle.kts"
    ]
);
simple_sibling_detector!(
    DartToolDetector,
    "dart.tool",
    Ecosystem::DartFlutter,
    [".dart_tool"],
    &["pubspec.yaml"]
);
simple_sibling_detector!(
    ZigArtifactsDetector,
    "zig.artifacts",
    Ecosystem::Zig,
    [".zig-cache", "zig-out"],
    &["build.zig"]
);

struct PythonVenvDetector;
impl ArtifactDetector for PythonVenvDetector {
    fn id(&self) -> &'static str {
        "python.venv"
    }
    fn ecosystem(&self) -> Ecosystem {
        Ecosystem::Python
    }
    fn matches_dir_name(&self, dir_name: &str) -> bool {
        dir_name.eq_ignore_ascii_case(".venv") || dir_name.eq_ignore_ascii_case("venv")
    }
    fn is_relevant_marker(&self, name: &str) -> bool {
        name.eq_ignore_ascii_case("pyvenv.cfg")
            || PYTHON_MARKERS.iter().any(|m| name.eq_ignore_ascii_case(m))
    }
    fn match_dir(&self, ctx: &DirContext<'_>) -> bool {
        self.matches_dir_name(ctx.dir_name)
            && ctx.has_any_sibling_ci(PYTHON_MARKERS)
            && ctx.has_child_ci("pyvenv.cfg")
    }
}

struct DotNetBinObjDetector;
impl ArtifactDetector for DotNetBinObjDetector {
    fn id(&self) -> &'static str {
        "dotnet.bin_obj"
    }
    fn ecosystem(&self) -> Ecosystem {
        Ecosystem::DotNet
    }
    fn matches_dir_name(&self, dir_name: &str) -> bool {
        dir_name.eq_ignore_ascii_case("bin") || dir_name.eq_ignore_ascii_case("obj")
    }
    fn is_relevant_marker(&self, name: &str) -> bool {
        [".csproj", ".fsproj", ".vbproj"].iter().any(|ext| {
            name.len() > ext.len()
                && name
                    .get(name.len() - ext.len()..)
                    .is_some_and(|tail| tail.eq_ignore_ascii_case(ext))
        })
    }
    fn match_dir(&self, ctx: &DirContext<'_>) -> bool {
        self.matches_dir_name(ctx.dir_name)
            && (ctx.has_sibling_ext_ci(".csproj")
                || ctx.has_sibling_ext_ci(".fsproj")
                || ctx.has_sibling_ext_ci(".vbproj"))
    }
}

struct JavaGradleBuildDetector;
impl ArtifactDetector for JavaGradleBuildDetector {
    fn id(&self) -> &'static str {
        "java.gradle_build"
    }
    fn ecosystem(&self) -> Ecosystem {
        Ecosystem::Java
    }
    fn matches_dir_name(&self, dir_name: &str) -> bool {
        dir_name.eq_ignore_ascii_case("build")
    }
    fn is_relevant_marker(&self, name: &str) -> bool {
        name.eq_ignore_ascii_case("build.gradle")
            || name.eq_ignore_ascii_case("build.gradle.kts")
            || GRADLE_BUILD_MARKERS
                .iter()
                .any(|m| name.eq_ignore_ascii_case(m))
    }
    fn match_dir(&self, ctx: &DirContext<'_>) -> bool {
        self.matches_dir_name(ctx.dir_name)
            && ctx.has_any_sibling_ci(&["build.gradle", "build.gradle.kts"])
            && ctx.has_any_child_ci(GRADLE_BUILD_MARKERS)
    }
}

struct CppCmakeBuildDetector;
impl ArtifactDetector for CppCmakeBuildDetector {
    fn id(&self) -> &'static str {
        "cpp.cmake_build"
    }
    fn ecosystem(&self) -> Ecosystem {
        Ecosystem::Cpp
    }
    fn matches_dir_name(&self, dir_name: &str) -> bool {
        dir_name.eq_ignore_ascii_case("build")
            || dir_name.eq_ignore_ascii_case("out")
            || dir_name
                .get(..12)
                .is_some_and(|head| head.eq_ignore_ascii_case("cmake-build-"))
    }
    fn is_relevant_marker(&self, name: &str) -> bool {
        name.eq_ignore_ascii_case("CMakeLists.txt") || name.eq_ignore_ascii_case("CMakeCache.txt")
    }
    fn match_dir(&self, ctx: &DirContext<'_>) -> bool {
        self.matches_dir_name(ctx.dir_name)
            && ctx.has_sibling_ci("CMakeLists.txt")
            && ctx.has_child_ci("CMakeCache.txt")
    }
}

struct DartBuildDetector;
impl ArtifactDetector for DartBuildDetector {
    fn id(&self) -> &'static str {
        "dart.build"
    }
    fn ecosystem(&self) -> Ecosystem {
        Ecosystem::DartFlutter
    }
    fn matches_dir_name(&self, dir_name: &str) -> bool {
        dir_name.eq_ignore_ascii_case("build")
    }
    fn is_relevant_marker(&self, name: &str) -> bool {
        name.eq_ignore_ascii_case("pubspec.yaml")
            || name.eq_ignore_ascii_case(".dart_tool")
            || FLUTTER_BUILD_MARKERS
                .iter()
                .any(|m| name.eq_ignore_ascii_case(m))
    }
    fn match_dir(&self, ctx: &DirContext<'_>) -> bool {
        self.matches_dir_name(ctx.dir_name)
            && ctx.has_sibling_ci("pubspec.yaml")
            && (ctx.has_sibling_ci(".dart_tool") || ctx.has_any_child_ci(FLUTTER_BUILD_MARKERS))
    }
}
