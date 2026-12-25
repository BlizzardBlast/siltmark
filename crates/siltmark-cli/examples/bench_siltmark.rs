use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use siltmark_core::{
    CancellationToken, CompressionAlgorithm, DetectorRegistry, NoopProgressSink, PurgeMode,
    ScanRequest, SystemDenyList, VerbatimPath, VolumeScanner,
};
use siltmark_ntfs::{FsActivityReader, WalkDirScanner};
use siltmark_wof::{Win32PurgeBackend, WofCompactionBackend};

const DEFAULT_FILE_COUNT: usize = 120;
const FILE_SIZE_BYTES: usize = 200 * 1024; // 200 KiB (~23.4 MiB total at 120 files)
const PROJECTS: usize = 4;

struct BenchDir(PathBuf);

impl BenchDir {
    fn new() -> Result<Self, Box<dyn std::error::Error>> {
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let path =
            std::env::temp_dir().join(format!("siltmark_bench_{}_{nanos}", std::process::id()));
        fs::create_dir_all(&path)?;
        Ok(Self(path))
    }
}

impl Drop for BenchDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn parse_file_count() -> usize {
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        if arg == "--files"
            && let Some(val) = args.next()
            && let Ok(n) = val.parse::<usize>()
            && n > 0
        {
            return n;
        }
    }
    DEFAULT_FILE_COUNT
}

fn build_synthetic_payload(seed: usize, len: usize) -> Vec<u8> {
    let block = format!(
        "siltmark-bench-artifact-symbol-{seed:04x}-section-.text-align-16-payload-0123456789abcdef\n"
    );
    let bytes = block.as_bytes();
    let mut out = Vec::with_capacity(len);
    while out.len() < len {
        let take = (len - out.len()).min(bytes.len());
        if let Some(slice) = bytes.get(..take) {
            out.extend_from_slice(slice);
        }
    }
    out
}

fn to_verbatim(path: &Path) -> Result<VerbatimPath, Box<dyn std::error::Error>> {
    let info = siltmark_ntfs::win32::canonicalize_dir_root(path)?;
    Ok(info.path)
}

#[allow(clippy::cast_precision_loss)]
fn bytes_to_mib(bytes: u64) -> f64 {
    bytes as f64 / (1_024.0 * 1_024.0)
}

#[allow(clippy::cast_precision_loss)]
fn files_per_sec(count: u64, elapsed_secs: f64) -> f64 {
    if elapsed_secs <= 0.0 {
        return 0.0;
    }
    count as f64 / elapsed_secs
}

#[allow(clippy::cast_precision_loss)]
fn mib_per_sec(bytes: u64, elapsed_secs: f64) -> f64 {
    if elapsed_secs <= 0.0 {
        return 0.0;
    }
    bytes_to_mib(bytes) / elapsed_secs
}

#[allow(clippy::cast_precision_loss)]
fn saved_percent(before: u64, after: u64) -> f64 {
    if before == 0 {
        return 0.0;
    }
    (before.saturating_sub(after) as f64 / before as f64) * 100.0
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let file_count = parse_file_count();
    let bench = BenchDir::new()?;

    let mut targets = Vec::with_capacity(PROJECTS);
    for p in 0..PROJECTS {
        let proj = bench.0.join(format!("proj_{p}"));
        let target = proj.join("target").join("release");
        fs::create_dir_all(&target)?;
        fs::write(
            proj.join("Cargo.toml"),
            format!("[package]\nname = \"p{p}\"\n"),
        )?;
        targets.push(proj.join("target"));
    }

    for i in 0..file_count {
        let proj_idx = i % PROJECTS;
        if let Some(target_dir) = targets.get(proj_idx) {
            let p = target_dir.join("release").join(format!("art_{i:04}.rlib"));
            fs::write(p, build_synthetic_payload(i, FILE_SIZE_BYTES))?;
        }
    }

    let total_logical = (file_count as u64).saturating_mul(FILE_SIZE_BYTES as u64);
    println!(
        "Dataset: {file_count} files across {PROJECTS} Rust projects ({:.2} MiB logical)\n",
        bytes_to_mib(total_logical)
    );

    // 1. WalkDirScanner benchmark.
    let req = ScanRequest {
        roots: vec![bench.0.clone()],
        ecosystems: None,
        min_size_bytes: 0,
        min_age_days: None,
        use_mft: false,
    };
    let cancel = CancellationToken::new();
    let deny = SystemDenyList::default_windows();
    let t_scan = Instant::now();
    let snap = WalkDirScanner.scan(
        &req,
        &DetectorRegistry::built_in(),
        &deny,
        &FsActivityReader,
        &cancel,
        &NoopProgressSink,
    )?;
    let scan_dt = t_scan.elapsed();
    let scan_fps = files_per_sec(snap.total_sizes.file_count, scan_dt.as_secs_f64());
    println!(
        "### Discovery (`WalkDirScanner`)\n\n| Artifacts | Files | Elapsed (ms) | Files/sec |\n| ---: | ---: | ---: | ---: |\n| {} | {} | {:.2} | {:.0} |\n",
        snap.artifacts.len(),
        snap.total_sizes.file_count,
        scan_dt.as_secs_f64() * 1_000.0,
        scan_fps
    );

    // 2. WOF compaction across all 4 algorithms x {1, 4} threads.
    let wof = WofCompactionBackend::new(deny.clone());
    let target_vps: Vec<VerbatimPath> = targets
        .iter()
        .map(|p| to_verbatim(p))
        .collect::<Result<_, _>>()?;

    println!("### WOF Compaction\n");
    println!(
        "| Algorithm | Threads | Before (MiB) | After (MiB) | Saved (%) | Elapsed (ms) | Throughput (MiB/s) |"
    );
    println!("| :--- | ---: | ---: | ---: | ---: | ---: | ---: |");

    let mut last_inspect_ms = 0.0;
    let mut last_decomp_ms = 0.0;

    for algo in [
        CompressionAlgorithm::Xpress4k,
        CompressionAlgorithm::Xpress8k,
        CompressionAlgorithm::Xpress16k,
        CompressionAlgorithm::Lzx,
    ] {
        for threads in [1usize, 4usize] {
            let t0 = Instant::now();
            let mut before = 0u64;
            let mut after = 0u64;
            for vp in &target_vps {
                let out = wof.compact_dir(vp, algo, false, false, Some(threads), &cancel)?;
                before = before.saturating_add(out.bytes_before);
                after = after.saturating_add(out.bytes_after);
            }
            let dt = t0.elapsed();
            println!(
                "| `{}` | {} | {:.2} | {:.2} | {:.1}% | {:.2} | {:.1} |",
                algo.as_str(),
                threads,
                bytes_to_mib(before),
                bytes_to_mib(after),
                saved_percent(before, after),
                dt.as_secs_f64() * 1_000.0,
                mib_per_sec(before, dt.as_secs_f64())
            );

            // Measure inspect once on the last LZX 4-thread pass.
            if algo == CompressionAlgorithm::Lzx && threads == 4 {
                let ti = Instant::now();
                for vp in &target_vps {
                    let _ = wof.inspect_dir(vp, &cancel)?;
                }
                last_inspect_ms = ti.elapsed().as_secs_f64() * 1_000.0;
            }

            // Decompress before the next algorithm so each run compresses identical data.
            let td = Instant::now();
            wof.check_decompress_headroom(&target_vps, &cancel)?;
            for vp in &target_vps {
                let _ = wof.decompress_dir_after_headroom_check(vp, Some(4), &cancel)?;
            }
            let dec_dt = td.elapsed();
            if algo == CompressionAlgorithm::Lzx && threads == 4 {
                last_decomp_ms = dec_dt.as_secs_f64() * 1_000.0;
            }
        }
    }

    println!(
        "\n### Inspect, Decompress & Permanent Purge\n\n| Operation | Threads | Elapsed (ms) | Throughput (MiB/s) |\n| :--- | ---: | ---: | ---: |"
    );
    println!(
        "| `inspect_dir` (LZX-compressed) | 1 | {last_inspect_ms:.2} | {:.1} |",
        mib_per_sec(total_logical, last_inspect_ms / 1_000.0)
    );
    println!(
        "| `decompress_dir` (incl. headroom check) | 4 | {last_decomp_ms:.2} | {:.1} |",
        mib_per_sec(total_logical, last_decomp_ms / 1_000.0)
    );

    let purge = Win32PurgeBackend::new(deny);
    let tp = Instant::now();
    for vp in &target_vps {
        let _ = purge.purge_dir_detailed(vp, PurgeMode::Permanent, &cancel)?;
    }
    let purge_ms = tp.elapsed().as_secs_f64() * 1_000.0;
    println!(
        "| `purge_dir` (`Permanent`) | 1 | {purge_ms:.2} | {:.1} |",
        mib_per_sec(total_logical, purge_ms / 1_000.0)
    );

    Ok(())
}
