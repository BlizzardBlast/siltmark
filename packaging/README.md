# Packaging & Distribution Guide

This directory contains ready-to-use package-manager manifests targeting the live `v1.0.0` GitHub Release. Starting with `v1.1.0`, `.github/workflows/release.yml` publishes both `x86_64-pc-windows-msvc` and `aarch64-pc-windows-msvc` archives with a unified `SHA256SUMS.txt`.

## 1. Scoop

Install directly from this repository's manifest:

```powershell
scoop install https://raw.githubusercontent.com/BlizzardBlast/siltmark/main/packaging/scoop/siltmark.json
```

### Optional: Dedicated Scoop Bucket (`BlizzardBlast/scoop-bucket`)
1. Create a public GitHub repository named `BlizzardBlast/scoop-bucket` using the official [ScoopInstaller/BucketTemplate](https://github.com/ScoopInstaller/BucketTemplate).
2. Copy `packaging/scoop/siltmark.json` to `bucket/siltmark.json`.
3. Enable GitHub Actions in the bucket repo so Scoop's built-in `excavator` workflow automatically runs `checkver` and `autoupdate` against GitHub Releases and `SHA256SUMS.txt`. Note: Scoop's `autoupdate` only updates architecture keys already present under top-level `architecture`, so add top-level `architecture.arm64` and `autoupdate.architecture.arm64` together once `v1.1.0` ships.
4. Users can then run:
   ```powershell
   scoop bucket add blizzardblast https://github.com/BlizzardBlast/scoop-bucket
   scoop install siltmark
   ```

## 2. WinGet (`microsoft/winget-pkgs`)

The manifests under `packaging/winget/manifests/b/BlizzardBlast/Siltmark/1.0.0/` follow WinGet schema `1.10.0` and use `InstallerType: zip` with `NestedInstallerType: portable`.

### Validate locally
```powershell
winget validate --manifest packaging\winget\manifests\b\BlizzardBlast\Siltmark\1.0.0
```

### Initial submission (manual one-time PR)
1. Fork `microsoft/winget-pkgs` on GitHub.
2. Copy `packaging/winget/manifests/b/BlizzardBlast/Siltmark/1.0.0/` into the same path inside your fork (or run `komac new BlizzardBlast.Siltmark --version 1.1.0 --urls <x64-zip> <arm64-zip> --submit`).
3. Open a pull request against `microsoft/winget-pkgs` and wait for automated validation and merge.

### Automated updates on every `v*` tag
Once `BlizzardBlast.Siltmark` exists in `microsoft/winget-pkgs`:
1. Create a fine-grained or classic GitHub PAT with `public_repo` permission targeting your `winget-pkgs` fork.
2. Save it in this repository as the Actions secret **`WINGET_TOKEN`**.
3. `.github/workflows/release.yml` automatically detects `WINGET_TOKEN` and runs `vedantmgoyal9/winget-releaser` to open version-bump PRs on every tagged release.

## 3. crates.io & `cargo-binstall`

All workspace crates carry `crates.io` metadata (`readme`, `repository`, `license`, `keywords`, `categories`) and internal dependencies declare matching `version = "1.1.0"`. `crates/siltmark-cli/Cargo.toml` defines `[package.metadata.binstall]` pointing at GitHub Release `.zip` archives for both `x86_64-pc-windows-msvc` and `aarch64-pc-windows-msvc`.

Publish in topological order after logging in with `cargo login`:

```powershell
cargo publish --locked -p siltmark-core
# Wait ~30s for crates.io index propagation
cargo publish --locked -p siltmark-ntfs
cargo publish --locked -p siltmark-wof
# Wait ~30s for crates.io index propagation
cargo publish --locked -p siltmark-cli
```

Once published, users can install with either:

```powershell
cargo binstall siltmark-cli   # fast prebuilt binary from GitHub Releases
cargo install siltmark-cli    # build from source
```

## 4. Optional Authenticode Code Signing (SignPath Foundation)

Free Authenticode signing for qualifying open-source projects is available via [SignPath Foundation](https://signpath.org/):

1. Ensure the repository has a clear open-source license (`MIT`) and documented build pipeline (`.github/workflows/release.yml`).
2. Apply at `https://signpath.org/` linking `https://github.com/BlizzardBlast/siltmark`.
3. Once approved, configure SignPath's GitHub Actions signing step in `.github/workflows/release.yml` before zipping `siltmark.exe` so downloaded binaries avoid Windows SmartScreen warnings.
