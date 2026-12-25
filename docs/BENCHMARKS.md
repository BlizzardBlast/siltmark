# Siltmark — Benchmarks

> **Note:** Synthetic repeatable benchmark numbers measured on a single local Windows 11 NTFS machine. Real-world compression ratios on mixed developer build artifacts (`target/`, `node_modules/`, `.venv/`, `bin/`, `obj/`) typically range from **40–70%** depending on file entropy, binary formats, and cluster size.

---

## Test Environment

| Property | Value |
| :--- | :--- |
| **OS** | Microsoft Windows 11 Home Single Language (`10.0.26300`) |
| **CPU** | 11th Gen Intel(R) Core(TM) i5-11300H @ 3.10GHz (4 cores / 8 logical) |
| **Toolchain** | `rustc 1.100.1 (20ddd0171 2026-11-25)` / `cargo 1.100.1 (3acc79c0c 2026-11-05)` |
| **Profile** | `--release` (`lto = "thin"`, `codegen-units = 1`, `strip = "symbols"`, `panic = "abort"`) |
| **Dataset** | 120 synthetic Rust build-artifact files across 4 projects (`200 KiB` each, `23.44 MiB` logical) |

---

## Reproduction

```powershell
cargo run --release -p siltmark-cli --example bench_siltmark
# Optional custom dataset size:
cargo run --release -p siltmark-cli --example bench_siltmark -- --files 400
```

---

## Results

### Discovery (`WalkDirScanner`)

| Artifacts | Files | Elapsed (ms) | Files/sec |
| ---: | ---: | ---: | ---: |
| 4 | 120 | 10.13 | 11840 |

### WOF Compaction

Each configuration starts from freshly decompressed identical input files.

| Algorithm | Threads | Before (MiB) | After (MiB) | Saved (%) | Elapsed (ms) | Throughput (MiB/s) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `xpress4k` | 1 | 23.44 | 1.88 | 92.0% | 314.31 | 74.6 |
| `xpress4k` | 4 | 23.44 | 1.88 | 92.0% | 109.86 | 213.3 |
| `xpress8k` | 1 | 23.44 | 0.94 | 96.0% | 555.22 | 42.2 |
| `xpress8k` | 4 | 23.44 | 0.94 | 96.0% | 139.84 | 167.6 |
| `xpress16k` | 1 | 23.44 | 0.94 | 96.0% | 180.18 | 130.1 |
| `xpress16k` | 4 | 23.44 | 0.94 | 96.0% | 90.00 | 260.4 |
| `lzx` | 1 | 23.44 | 0.47 | 98.0% | 579.56 | 40.4 |
| `lzx` | 4 | 23.44 | 0.47 | 98.0% | 414.21 | 56.6 |

### Inspect, Decompress & Permanent Purge

| Operation | Threads | Elapsed (ms) | Throughput (MiB/s) |
| :--- | ---: | ---: | ---: |
| `inspect_dir` (LZX-compressed) | 1 | 27.43 | 854.3 |
| `decompress_dir` (incl. headroom check) | 4 | 131.88 | 177.7 |
| `purge_dir` (`Permanent`) | 1 | 55.85 | 419.6 |

---

## Takeaways

- **`xpress16k` (4 threads)** delivers the highest measured compaction throughput (`260.4 MiB/s`, `4.6×` faster than `lzx` at 4 threads) with strong compression (`96.0%` saved on synthetic repetitive data).
- **`lzx`** achieves the smallest on-disk footprint (`0.47 MiB`, `98.0%` saved) at higher CPU cost (`56.6 MiB/s` at 4 threads) — ideal as the default for dormant/stale build artifacts.
- **Parallel scaling:** Moving from `1` to `4` threads speeds up `xpress4k` (`2.9×`), `xpress8k` (`4.0×`), `xpress16k` (`2.0×`), and `lzx` (`1.4×`).
- **Read-only inspection (`inspect_dir`)** is fast even on LZX-compressed files (`27.43 ms` / `854.3 MiB/s`).
- **Elevated `$MFT` & USN journal** numbers are not included here because they require Administrator privileges; run `cargo test -p siltmark-ntfs --test elevated_parity -- --ignored` in an elevated shell for live `$MFT` parity verification.
