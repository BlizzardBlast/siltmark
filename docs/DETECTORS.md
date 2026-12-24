# Siltmark — Artifact Detectors (`INV-10`)

All directory names, sibling project markers, and internal verification markers are matched **ASCII case-insensitively**. Every rule requires project-marker verification (`INV-10`) to prevent false positives on generic folders like `target/`, `build/`, `out/`, or `bin/`.

---

## 1. Built-In Ecosystems (8 Total)

Priority order is deterministic (lowest number wins). A directory produces at most one `ArtifactMatch`.

| Priority | Detector ID | Ecosystem | Directory Name | Required Sibling Marker(s) (in parent dir) | Required Internal Marker(s) (direct child of dir) |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `10` | `rust.target` | `Rust` | `target` | `Cargo.toml` | *(none)* |
| `20` | `js.node_modules` | `JsTs` | `node_modules` | `package.json` | *(none)* |
| `21` | `js.next` | `JsTs` | `.next` | `package.json` | *(none)* |
| `22` | `js.nuxt` | `JsTs` | `.nuxt` | `package.json` | *(none)* |
| `23` | `js.svelte_kit` | `JsTs` | `.svelte-kit` | `package.json` | *(none)* |
| `24` | `js.turbo` | `JsTs` | `.turbo` | `package.json` | *(none)* |
| `25` | `js.parcel_cache` | `JsTs` | `.parcel-cache` | `package.json` | *(none)* |
| `30` | `python.venv` | `Python` | `.venv`, `venv` | Any Python marker (`pyproject.toml`, `requirements.txt`, `requirements-dev.txt`, `setup.py`, `setup.cfg`, `Pipfile`, `poetry.lock`, `uv.lock`) | `pyvenv.cfg` |
| `31` | `python.cache` | `Python` | `__pycache__`, `.pytest_cache`, `.mypy_cache`, `.ruff_cache`, `.tox`, `.nox` | Any Python marker (same list as above) | *(none)* |
| `40` | `dotnet.bin_obj` | `DotNet` | `bin`, `obj` | `*.csproj`, `*.fsproj`, or `*.vbproj` | *(none)* |
| `50` | `java.maven_target` | `Java` | `target` | `pom.xml` | *(none)* |
| `51` | `java.gradle_cache` | `Java` | `.gradle` | `build.gradle`, `build.gradle.kts`, `settings.gradle`, or `settings.gradle.kts` | *(none)* |
| `52` | `java.gradle_build` | `Java` | `build` | `build.gradle` or `build.gradle.kts` | Any of `classes`, `libs`, `tmp`, `generated`, `reports`, `intermediates`, `outputs` |
| `60` | `cpp.cmake_build` | `Cpp` | `build`, `out`, or `cmake-build-*` | `CMakeLists.txt` | `CMakeCache.txt` |
| `70` | `dart.tool` | `DartFlutter` | `.dart_tool` | `pubspec.yaml` | *(none)* |
| `71` | `dart.build` | `DartFlutter` | `build` | `pubspec.yaml` | Sibling `.dart_tool` **OR** internal `flutter_assets`, `app`, `cache`, or `unit_test_assets` |
| `80` | `zig.artifacts` | `Zig` | `.zig-cache`, `zig-out` | `build.zig` | *(none)* |

---

## 2. Precedence & Tie-Breakers
- `target/` with both `Cargo.toml` and `pom.xml` → **`rust.target`** (`10 < 50`).
- `build/` with both `build.gradle(.kts)` (plus Gradle sub-marker) and `CMakeLists.txt` (plus `CMakeCache.txt`) → **`java.gradle_build`** (`52 < 60`).
- `build/` with both `CMakeLists.txt` (plus `CMakeCache.txt`) and `pubspec.yaml` → **`cpp.cmake_build`** (`60 < 71`).

---

## 3. False-Positive Guards
- `target/` without `Cargo.toml` or `pom.xml` → ignored.
- `bin/` or `obj/` without `*.csproj`, `*.fsproj`, or `*.vbproj` → ignored (protects generic CLI `bin/` folders).
- `venv/` or `.venv/` without a sibling Python marker **and** internal `pyvenv.cfg` → ignored.
- `build/` or `out/` next to `CMakeLists.txt` without internal `CMakeCache.txt` → ignored (protects hand-maintained build scripts or output docs).
- `build/` next to `build.gradle` without a Gradle internal subdirectory → ignored.
- `build/` next to `pubspec.yaml` without sibling `.dart_tool` or Flutter internal marker → ignored.
- Any path inside `.git` → unconditionally denied (`INV-02`).

---

## 4. Outer-Wins Rollup & Monorepo Rules
- **Nested artifacts roll into outer:** `app/node_modules/foo/node_modules` rolls into `app/node_modules` (during walking, Siltmark does not run detectors inside a matched artifact; `rollup_outer_wins` also guarantees this invariant post-scan for Phase 2 MFT results).
- **Separate monorepo packages remain distinct:** `repo/packages/a/node_modules` and `repo/packages/b/node_modules` are reported as separate `ArtifactMatch` entries because neither is an ancestor of the other.
- **Grouping:** `ArtifactGroup` groups artifacts sharing the same `project_root` (parent directory of the artifact).
