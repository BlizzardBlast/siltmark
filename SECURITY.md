# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in Siltmark — such as a path-traversal bypass, `SystemDenyList` (`INV-02`) gap, reparse-point escape (`INV-04`), TOCTOU handle-pinning issue (`INV-06`), or config-loader bypass (`INV-13`) — **please do not open a public issue**.

Instead, report it privately via [GitHub Security Advisories](https://github.com/BlizzardBlast/siltmark/security/advisories/new) with:
- A clear description of the issue and affected invariant (if applicable).
- Minimal steps to reproduce on Windows 10/11.
- Impact assessment (e.g., arbitrary read, unintended compaction, or deletion outside target scope).

## Verifying Release Checksums

Every GitHub Release includes `SHA256SUMS.txt` covering all packaged `.zip` archives. Verify downloads in PowerShell before running `siltmark.exe`:

```powershell
$zip = "siltmark-v1.1.0-x86_64-pc-windows-msvc.zip"
$expected = (Get-Content SHA256SUMS.txt | Where-Object { $_ -match [regex]::Escape($zip) } | ForEach-Object { ($_ -split '\s+')[0] }).ToLowerInvariant()
$actual = (Get-FileHash -Path $zip -Algorithm SHA256).Hash.ToLowerInvariant()
if ($actual -ne $expected) { throw "SHA256 mismatch! expected=$expected actual=$actual" }
Write-Host "Checksum verified: $actual"
```

## Windows SmartScreen & Code Signing

Release binaries are currently **unsigned** open-source builds compiled directly by GitHub Actions (`.github/workflows/release.yml`), so Windows SmartScreen may display an "Unknown publisher" warning on first launch.

- You can always inspect the build provenance in the repository's Actions logs, verify `SHA256SUMS.txt` above, or build locally from source with `cargo build --release --locked -p siltmark-cli`.
- Authenticode signing via [SignPath Foundation](https://signpath.org/) is planned as a future release hardening milestone (see [packaging/README.md](packaging/README.md)).

## Supported Versions

Only the latest minor release series (`1.x`) receives security fixes.
