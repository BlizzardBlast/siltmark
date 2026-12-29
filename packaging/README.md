# Packaging & Distribution Guide

This directory mirrors the live `v1.1.0` package-manager manifests (`x86_64-pc-windows-msvc` and `aarch64-pc-windows-msvc`, verified against `SHA256SUMS.txt`).

## 1. Scoop (`BlizzardBlast/scoop-bucket`)

Install via the dedicated [BlizzardBlast/scoop-bucket](https://github.com/BlizzardBlast/scoop-bucket) repository (configured with `64bit` + `arm64` and Scoop's `excavator` auto-updates):

```powershell
scoop bucket add blizzardblast https://github.com/BlizzardBlast/scoop-bucket
scoop install siltmark
```

`packaging/scoop/siltmark.json` in this repository mirrors `bucket/siltmark.json`.

## 2. WinGet (`microsoft/winget-pkgs`)

The manifests under `packaging/winget/manifests/b/BlizzardBlast/Siltmark/1.1.0/` follow WinGet schema `1.10.0` (`InstallerType: zip`, `NestedInstallerType: portable`, `x64` + `arm64`) and were submitted as [microsoft/winget-pkgs#520782](https://github.com/microsoft/winget-pkgs/pull/520782).

### Validate locally
```powershell
winget validate --manifest packaging\winget\manifests\b\BlizzardBlast\Siltmark\1.1.0
```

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
