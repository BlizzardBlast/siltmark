#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::cast_possible_wrap,
    clippy::too_many_arguments
)]

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use siltmark_core::{
    ActivityMap, ActivityReader, CancellationToken, DetectorRegistry, Ecosystem, NoopProgressSink,
    ScanError, ScanRequest, SkipReason, SystemDenyList, VerbatimPath, VolumeIdentity,
};
use siltmark_ntfs::MftVolumeScanner;

const SECTOR_SIZE: usize = 512;
const CLUSTER_SIZE: usize = 4096;
const RECORD_SIZE: usize = 1024;
const SECTORS_PER_RECORD: usize = RECORD_SIZE / SECTOR_SIZE;
const FILETIME_UNIX_DIFF_100NS: u64 = 116_444_736_000_000_000;

const ATTR_STANDARD_INFO: u32 = 0x10;
const ATTR_FILE_NAME: u32 = 0x30;
const ATTR_DATA: u32 = 0x80;
const ATTR_BITMAP: u32 = 0xB0;
const ATTR_REPARSE_POINT: u32 = 0xC0;
const ATTR_END: u32 = 0xFFFF_FFFF;

const FLAG_IN_USE: u16 = 0x0001;
const FLAG_IS_DIR: u16 = 0x0002;

const FILE_ATTRIBUTE_ARCHIVE: u32 = 0x0020;
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
const FILE_ATTRIBUTE_OFFLINE: u32 = 0x1000;
const IO_REPARSE_TAG_WOF: u32 = 0x8000_0017;
const IO_REPARSE_TAG_CLOUD: u32 = 0x9000_001A;
const IO_REPARSE_TAG_MOUNT_POINT: u32 = 0xA000_0003;

static IMG_COUNTER: AtomicU64 = AtomicU64::new(0);

struct FlatImageGuard(PathBuf);

impl FlatImageGuard {
    fn write(bytes: &[u8]) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let seq = IMG_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "siltmark_mft_img_{}_{nanos}_{seq}.img",
            std::process::id()
        ));
        fs::write(&path, bytes).unwrap();
        Self(path)
    }
}

impl Drop for FlatImageGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

struct NoopActivity;
impl ActivityReader for NoopActivity {
    fn read_activity(
        &self,
        _project_roots: &[VerbatimPath],
        _deny_list: &SystemDenyList,
        _cancel: &CancellationToken,
    ) -> ActivityMap {
        ActivityMap::new()
    }
}

struct NtfsImageBuilder {
    records: Vec<Vec<u8>>,
    sequences: Vec<u16>,
}

impl NtfsImageBuilder {
    fn new(record_count: usize) -> Self {
        assert!(record_count >= 24);
        let mut b = Self {
            records: vec![vec![0u8; RECORD_SIZE]; record_count],
            sequences: vec![1u16; record_count],
        };
        // Record 5: root directory
        let root_rec = build_record(
            5,
            1,
            FLAG_IN_USE | FLAG_IS_DIR,
            &[
                std_info_attr(FILE_ATTRIBUTE_ARCHIVE, unix_to_filetime(1_700_000_000)),
                file_name_attr(5, 1, ".", 1),
            ],
        );
        b.records[5] = root_rec;
        b
    }

    fn ref_of(&self, rec: u64) -> u64 {
        (u64::from(self.sequences[rec as usize]) << 48) | rec
    }

    fn add_dir(
        &mut self,
        rec: usize,
        parent: u64,
        name: &str,
        attrs: u32,
        reparse_tag: Option<u32>,
    ) {
        let mut parts = vec![
            std_info_attr(attrs, unix_to_filetime(1_700_000_000)),
            file_name_attr(parent, self.sequences[parent as usize], name, 1),
        ];
        if let Some(tag) = reparse_tag {
            parts.push(reparse_point_attr(tag));
        }
        self.records[rec] = build_record(
            rec as u64,
            self.sequences[rec],
            FLAG_IN_USE | FLAG_IS_DIR,
            &parts,
        );
    }

    fn add_file(
        &mut self,
        rec: usize,
        links: &[(u64, &str)],
        attrs: u32,
        logical_bytes: u64,
        resident: bool,
        reparse_tag: Option<u32>,
        wof_stream_bytes: Option<u64>,
        mtime_unix: u64,
    ) {
        let raw_links: Vec<(u64, u16, &str)> = links
            .iter()
            .map(|&(parent, name)| (parent, self.sequences[parent as usize], name))
            .collect();
        self.add_file_raw_links(
            rec,
            &raw_links,
            attrs,
            logical_bytes,
            resident,
            reparse_tag,
            wof_stream_bytes,
            mtime_unix,
        );
    }

    fn add_file_raw_links(
        &mut self,
        rec: usize,
        links: &[(u64, u16, &str)],
        attrs: u32,
        logical_bytes: u64,
        resident: bool,
        reparse_tag: Option<u32>,
        wof_stream_bytes: Option<u64>,
        mtime_unix: u64,
    ) {
        let mut parts = vec![std_info_attr(attrs, unix_to_filetime(mtime_unix))];
        for &(parent, parent_seq, name) in links {
            parts.push(file_name_attr(parent, parent_seq, name, 1));
        }
        if let Some(tag) = reparse_tag {
            parts.push(reparse_point_attr(tag));
        }
        if resident {
            parts.push(resident_data_attr(None, logical_bytes as usize));
        } else {
            parts.push(nonresident_data_attr(None, logical_bytes));
        }
        if let Some(wof_bytes) = wof_stream_bytes {
            parts.push(nonresident_data_attr(Some("WofCompressedData"), wof_bytes));
        }
        self.records[rec] = build_record(rec as u64, self.sequences[rec], FLAG_IN_USE, &parts);
    }

    fn build(mut self) -> Vec<u8> {
        let mft_records = self.records.len();
        let mft_bytes = mft_records * RECORD_SIZE;
        let mft_clusters = mft_bytes.div_ceil(CLUSTER_SIZE);
        let mft_lcn: u64 = 1;

        // Bitmap marking all records 0..mft_records as allocated.
        let bitmap_len = mft_records.div_ceil(8);
        let mut bitmap = vec![0xFFu8; bitmap_len];
        let rem = mft_records % 8;
        if rem != 0 {
            bitmap[bitmap_len - 1] = (1u8 << rem) - 1;
        }

        // Record 0: $MFT with non-resident $DATA (pointing at cluster 1) and resident $BITMAP.
        let data_run = encode_data_run(mft_clusters as u64, mft_lcn as i64);
        let mft_data_attr = nonresident_data_attr_with_run(
            None,
            (mft_clusters * CLUSTER_SIZE) as u64,
            mft_bytes as u64,
            &data_run,
        );
        let bitmap_attr = resident_attr(ATTR_BITMAP, None, &bitmap);
        self.records[0] = build_record(0, 1, FLAG_IN_USE, &[mft_data_attr, bitmap_attr]);

        let total_clusters = (1 + mft_clusters + 4) as u64;
        let total_bytes = total_clusters as usize * CLUSTER_SIZE;
        let mut img = vec![0u8; total_bytes];

        // 512-byte boot sector at offset 0.
        img[0..3].copy_from_slice(&[0xEB, 0x52, 0x90]);
        img[3..11].copy_from_slice(b"NTFS    ");
        img[0x0B..0x0D].copy_from_slice(&(SECTOR_SIZE as u16).to_le_bytes());
        img[0x0D] = (CLUSTER_SIZE / SECTOR_SIZE) as u8;
        img[0x15] = 0xF8;
        let total_sectors = (total_bytes / SECTOR_SIZE) as u64;
        img[0x28..0x30].copy_from_slice(&total_sectors.to_le_bytes());
        img[0x30..0x38].copy_from_slice(&mft_lcn.to_le_bytes());
        img[0x38..0x40].copy_from_slice(&2u64.to_le_bytes());
        img[0x40] = (-10i8) as u8; // 1024-byte MFT records
        img[0x44] = 1;
        img[510] = 0x55;
        img[511] = 0xAA;

        // Place $MFT starting at cluster 1.
        let mft_offset = mft_lcn as usize * CLUSTER_SIZE;
        for (i, rec) in self.records.iter().enumerate() {
            let start = mft_offset + i * RECORD_SIZE;
            img[start..start + RECORD_SIZE].copy_from_slice(rec);
        }

        // Verify reference helper isn't dead-code in case future tests use it.
        let _ = self.ref_of(5);
        img
    }
}

fn unix_to_filetime(secs: u64) -> u64 {
    secs * 10_000_000 + FILETIME_UNIX_DIFF_100NS
}

fn build_record(_num: u64, seq: u16, flags: u16, attrs: &[Vec<u8>]) -> Vec<u8> {
    let mut rec = vec![0u8; RECORD_SIZE];
    let usa_offset: u16 = 48;
    let usa_count: u16 = 1 + SECTORS_PER_RECORD as u16;
    let attrs_offset: u16 = 56;

    let mut cursor = attrs_offset as usize;
    for attr in attrs {
        assert!(
            cursor + attr.len() + 8 <= RECORD_SIZE,
            "MFT record overflow"
        );
        rec[cursor..cursor + attr.len()].copy_from_slice(attr);
        cursor += attr.len();
    }
    rec[cursor..cursor + 4].copy_from_slice(&ATTR_END.to_le_bytes());
    cursor += 8;
    let used_size = cursor as u32;

    rec[0..4].copy_from_slice(b"FILE");
    rec[4..6].copy_from_slice(&usa_offset.to_le_bytes());
    rec[6..8].copy_from_slice(&usa_count.to_le_bytes());
    rec[16..18].copy_from_slice(&seq.to_le_bytes());
    rec[18..20].copy_from_slice(&1u16.to_le_bytes());
    rec[20..22].copy_from_slice(&attrs_offset.to_le_bytes());
    rec[22..24].copy_from_slice(&flags.to_le_bytes());
    rec[24..28].copy_from_slice(&used_size.to_le_bytes());
    rec[28..32].copy_from_slice(&(RECORD_SIZE as u32).to_le_bytes());

    // Apply valid Update Sequence Array fixups.
    let usn: u16 = 1;
    let u = usa_offset as usize;
    rec[u..u + 2].copy_from_slice(&usn.to_le_bytes());
    for sector in 0..SECTORS_PER_RECORD {
        let end = (sector + 1) * SECTOR_SIZE - 2;
        let orig = [rec[end], rec[end + 1]];
        let slot = u + (1 + sector) * 2;
        rec[slot..slot + 2].copy_from_slice(&orig);
        rec[end..end + 2].copy_from_slice(&usn.to_le_bytes());
    }
    rec
}

fn resident_attr(type_id: u32, name: Option<&str>, payload: &[u8]) -> Vec<u8> {
    let name_units: Vec<u16> = name.map_or_else(Vec::new, |s| s.encode_utf16().collect());
    let name_offset: u16 = 24;
    let name_bytes_len = name_units.len() * 2;
    let value_offset = align8(24 + name_bytes_len) as u16;
    let total_len = align8(value_offset as usize + payload.len());
    let mut buf = vec![0u8; total_len];
    buf[0..4].copy_from_slice(&type_id.to_le_bytes());
    buf[4..8].copy_from_slice(&(total_len as u32).to_le_bytes());
    buf[8] = 0; // resident
    buf[9] = name_units.len() as u8;
    buf[10..12].copy_from_slice(&name_offset.to_le_bytes());
    buf[16..20].copy_from_slice(&(payload.len() as u32).to_le_bytes());
    buf[20..22].copy_from_slice(&value_offset.to_le_bytes());
    for (i, unit) in name_units.iter().enumerate() {
        let o = name_offset as usize + i * 2;
        buf[o..o + 2].copy_from_slice(&unit.to_le_bytes());
    }
    buf[value_offset as usize..value_offset as usize + payload.len()].copy_from_slice(payload);
    buf
}

fn std_info_attr(file_attrs: u32, mtime_ft: u64) -> Vec<u8> {
    let mut payload = [0u8; 48];
    payload[0..8].copy_from_slice(&mtime_ft.to_le_bytes());
    payload[8..16].copy_from_slice(&mtime_ft.to_le_bytes());
    payload[16..24].copy_from_slice(&mtime_ft.to_le_bytes());
    payload[24..32].copy_from_slice(&mtime_ft.to_le_bytes());
    payload[32..36].copy_from_slice(&file_attrs.to_le_bytes());
    resident_attr(ATTR_STANDARD_INFO, None, &payload)
}

fn file_name_attr(parent: u64, parent_seq: u16, name: &str, namespace: u8) -> Vec<u8> {
    let units: Vec<u16> = name.encode_utf16().collect();
    let parent_ref = (u64::from(parent_seq) << 48) | parent;
    let mut payload = vec![0u8; 66 + units.len() * 2];
    payload[0..8].copy_from_slice(&parent_ref.to_le_bytes());
    payload[64] = units.len() as u8;
    payload[65] = namespace;
    for (i, u) in units.iter().enumerate() {
        let o = 66 + i * 2;
        payload[o..o + 2].copy_from_slice(&u.to_le_bytes());
    }
    resident_attr(ATTR_FILE_NAME, None, &payload)
}

fn reparse_point_attr(tag: u32) -> Vec<u8> {
    let mut payload = [0u8; 16];
    payload[0..4].copy_from_slice(&tag.to_le_bytes());
    resident_attr(ATTR_REPARSE_POINT, None, &payload)
}

fn resident_data_attr(name: Option<&str>, len: usize) -> Vec<u8> {
    let payload = vec![0xABu8; len];
    resident_attr(ATTR_DATA, name, &payload)
}

fn nonresident_data_attr(name: Option<&str>, data_size: u64) -> Vec<u8> {
    let clusters = data_size.div_ceil(CLUSTER_SIZE as u64).max(1);
    let allocated = clusters * CLUSTER_SIZE as u64;
    // Sparse run (length only, offset_len = 0) keeps synthetic images compact.
    let run = encode_sparse_run(clusters);
    nonresident_data_attr_with_run(name, allocated, data_size, &run)
}

fn nonresident_data_attr_with_run(
    name: Option<&str>,
    allocated_size: u64,
    data_size: u64,
    run: &[u8],
) -> Vec<u8> {
    let name_units: Vec<u16> = name.map_or_else(Vec::new, |s| s.encode_utf16().collect());
    let name_offset: u16 = 64;
    let runs_offset = align8(64 + name_units.len() * 2) as u16;
    let total_len = align8(runs_offset as usize + run.len());
    let highest_vcn = if allocated_size == 0 {
        0i64
    } else {
        (allocated_size / CLUSTER_SIZE as u64 - 1) as i64
    };

    let mut buf = vec![0u8; total_len];
    buf[0..4].copy_from_slice(&ATTR_DATA.to_le_bytes());
    buf[4..8].copy_from_slice(&(total_len as u32).to_le_bytes());
    buf[8] = 1; // non-resident
    buf[9] = name_units.len() as u8;
    buf[10..12].copy_from_slice(&name_offset.to_le_bytes());
    buf[16..24].copy_from_slice(&0i64.to_le_bytes()); // lowest_vcn = 0
    buf[24..32].copy_from_slice(&highest_vcn.to_le_bytes());
    buf[32..34].copy_from_slice(&runs_offset.to_le_bytes());
    buf[40..48].copy_from_slice(&allocated_size.to_le_bytes());
    buf[48..56].copy_from_slice(&data_size.to_le_bytes());
    buf[56..64].copy_from_slice(&data_size.to_le_bytes());
    for (i, u) in name_units.iter().enumerate() {
        let o = name_offset as usize + i * 2;
        buf[o..o + 2].copy_from_slice(&u.to_le_bytes());
    }
    buf[runs_offset as usize..runs_offset as usize + run.len()].copy_from_slice(run);
    buf
}

fn encode_data_run(clusters: u64, lcn: i64) -> Vec<u8> {
    let mut out = vec![0x11]; // 1-byte len, 1-byte offset
    out.push(clusters as u8);
    out.push(lcn as u8);
    out.push(0);
    out
}

fn encode_sparse_run(clusters: u64) -> Vec<u8> {
    let len_bytes = clusters.to_le_bytes();
    let count = 8 - len_bytes.iter().rev().take_while(|b| **b == 0).count();
    let count = count.max(1);
    let mut out = vec![count as u8]; // offset_len = 0 -> sparse
    out.extend_from_slice(&len_bytes[..count]);
    out.push(0);
    out
}

const fn align8(n: usize) -> usize {
    (n + 7) & !7
}

fn vp(s: &str) -> VerbatimPath {
    VerbatimPath::from_verbatim_str(s).unwrap()
}

fn build_fixture_image() -> Vec<u8> {
    let mut img = NtfsImageBuilder::new(96);
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let old_unix = now_unix.saturating_sub(60 * 86_400);

    // 1. \dev (24)
    img.add_dir(24, 5, "dev", FILE_ATTRIBUTE_ARCHIVE, None);

    // Rust project: \dev\rust_app (25), Cargo.toml (26), target (27), wof_compressed.exe (28)
    img.add_dir(25, 24, "rust_app", FILE_ATTRIBUTE_ARCHIVE, None);
    img.add_file(
        26,
        &[(25, "Cargo.toml")],
        FILE_ATTRIBUTE_ARCHIVE,
        16,
        true,
        None,
        None,
        old_unix,
    );
    img.add_dir(27, 25, "target", FILE_ATTRIBUTE_ARCHIVE, None);
    // WOF-compressed file: 64 KiB logical, 12 KiB compressed stream
    img.add_file(
        28,
        &[(27, "wof_app.exe")],
        FILE_ATTRIBUTE_ARCHIVE | FILE_ATTRIBUTE_REPARSE_POINT,
        65_536,
        false,
        Some(IO_REPARSE_TAG_WOF),
        Some(12_288),
        old_unix,
    );
    // Cloud placeholder file inside target (must be skipped)
    img.add_file(
        29,
        &[(27, "stub.bin")],
        FILE_ATTRIBUTE_ARCHIVE | FILE_ATTRIBUTE_OFFLINE,
        8_192,
        false,
        None,
        None,
        old_unix,
    );
    // Junction dir inside target (must be skipped)
    img.add_dir(
        30,
        27,
        "link_dir",
        FILE_ATTRIBUTE_ARCHIVE | FILE_ATTRIBUTE_REPARSE_POINT,
        Some(IO_REPARSE_TAG_MOUNT_POINT),
    );
    img.add_file(
        31,
        &[(30, "hidden.bin")],
        FILE_ATTRIBUTE_ARCHIVE,
        32_768,
        false,
        None,
        None,
        old_unix,
    );

    // Cloud-tagged dir under \dev (must be skipped)
    img.add_dir(
        32,
        24,
        "onedrive_sync",
        FILE_ATTRIBUTE_ARCHIVE | FILE_ATTRIBUTE_REPARSE_POINT,
        Some(IO_REPARSE_TAG_CLOUD),
    );
    img.add_file(
        33,
        &[(32, "Cargo.toml")],
        FILE_ATTRIBUTE_ARCHIVE,
        16,
        true,
        None,
        None,
        old_unix,
    );
    img.add_dir(34, 32, "target", FILE_ATTRIBUTE_ARCHIVE, None);
    img.add_file(
        35,
        &[(34, "skip.bin")],
        FILE_ATTRIBUTE_ARCHIVE,
        8_192,
        false,
        None,
        None,
        old_unix,
    );

    // Monorepo JS/TS with shared hardlink across a & b
    img.add_dir(36, 24, "mono", FILE_ATTRIBUTE_ARCHIVE, None);
    img.add_dir(37, 36, "a", FILE_ATTRIBUTE_ARCHIVE, None);
    img.add_file(
        38,
        &[(37, "package.json")],
        FILE_ATTRIBUTE_ARCHIVE,
        4,
        true,
        None,
        None,
        old_unix,
    );
    img.add_dir(39, 37, "node_modules", FILE_ATTRIBUTE_ARCHIVE, None);
    img.add_dir(40, 36, "b", FILE_ATTRIBUTE_ARCHIVE, None);
    img.add_file(
        41,
        &[(40, "package.json")],
        FILE_ATTRIBUTE_ARCHIVE,
        4,
        true,
        None,
        None,
        old_unix,
    );
    img.add_dir(42, 40, "node_modules", FILE_ATTRIBUTE_ARCHIVE, None);
    // One file hardlinked into BOTH node_modules
    img.add_file(
        43,
        &[(39, "shared.js"), (42, "shared.js")],
        FILE_ATTRIBUTE_ARCHIVE,
        16_384,
        false,
        None,
        None,
        old_unix,
    );
    img.add_file(
        44,
        &[(39, "only_a.js")],
        FILE_ATTRIBUTE_ARCHIVE,
        8_192,
        false,
        None,
        None,
        old_unix,
    );
    img.add_file(
        45,
        &[(42, "only_b.js")],
        FILE_ATTRIBUTE_ARCHIVE,
        8_192,
        false,
        None,
        None,
        old_unix,
    );

    // Python .venv with pyvenv.cfg
    img.add_dir(46, 24, "py_app", FILE_ATTRIBUTE_ARCHIVE, None);
    img.add_file(
        47,
        &[(46, "pyproject.toml")],
        FILE_ATTRIBUTE_ARCHIVE,
        12,
        true,
        None,
        None,
        old_unix,
    );
    img.add_dir(48, 46, ".venv", FILE_ATTRIBUTE_ARCHIVE, None);
    img.add_file(
        49,
        &[(48, "pyvenv.cfg")],
        FILE_ATTRIBUTE_ARCHIVE,
        16,
        true,
        None,
        None,
        old_unix,
    );
    img.add_file(
        50,
        &[(48, "lib.py")],
        FILE_ATTRIBUTE_ARCHIVE,
        4_096,
        false,
        None,
        None,
        old_unix,
    );

    // CMake build with CMakeCache.txt
    img.add_dir(51, 24, "cpp_app", FILE_ATTRIBUTE_ARCHIVE, None);
    img.add_file(
        52,
        &[(51, "CMakeLists.txt")],
        FILE_ATTRIBUTE_ARCHIVE,
        12,
        true,
        None,
        None,
        old_unix,
    );
    img.add_dir(53, 51, "build", FILE_ATTRIBUTE_ARCHIVE, None);
    img.add_file(
        54,
        &[(53, "CMakeCache.txt")],
        FILE_ATTRIBUTE_ARCHIVE,
        16,
        true,
        None,
        None,
        old_unix,
    );
    img.add_file(
        55,
        &[(53, "app.obj")],
        FILE_ATTRIBUTE_ARCHIVE,
        4_096,
        false,
        None,
        None,
        old_unix,
    );

    // False positives (must NOT match)
    img.add_dir(56, 24, "fp_target", FILE_ATTRIBUTE_ARCHIVE, None);
    img.add_dir(57, 56, "target", FILE_ATTRIBUTE_ARCHIVE, None);
    img.add_file(
        58,
        &[(57, "keep.bin")],
        FILE_ATTRIBUTE_ARCHIVE,
        4_096,
        false,
        None,
        None,
        old_unix,
    );
    img.add_dir(59, 24, "fp_cmake", FILE_ATTRIBUTE_ARCHIVE, None);
    img.add_file(
        60,
        &[(59, "CMakeLists.txt")],
        FILE_ATTRIBUTE_ARCHIVE,
        12,
        true,
        None,
        None,
        old_unix,
    );
    img.add_dir(61, 59, "build", FILE_ATTRIBUTE_ARCHIVE, None);
    img.add_file(
        62,
        &[(61, "notes.txt")],
        FILE_ATTRIBUTE_ARCHIVE,
        4_096,
        false,
        None,
        None,
        old_unix,
    );

    // Denied system tree: \Windows\target + \Windows\Cargo.toml
    img.add_dir(63, 5, "Windows", FILE_ATTRIBUTE_ARCHIVE, None);
    img.add_file(
        64,
        &[(63, "Cargo.toml")],
        FILE_ATTRIBUTE_ARCHIVE,
        16,
        true,
        None,
        None,
        old_unix,
    );
    img.add_dir(65, 63, "target", FILE_ATTRIBUTE_ARCHIVE, None);
    img.add_file(
        66,
        &[(65, "sys.bin")],
        FILE_ATTRIBUTE_ARCHIVE,
        8_192,
        false,
        None,
        None,
        old_unix,
    );

    img.build()
}

fn scan_image(
    image_path: &std::path::Path,
    scope_roots: &[VerbatimPath],
) -> siltmark_core::ScanSnapshot {
    let request = ScanRequest {
        roots: Vec::new(),
        ecosystems: None,
        min_size_bytes: 0,
        min_age_days: None,
        use_mft: true,
    };
    MftVolumeScanner::scan_flat_image(
        image_path,
        'Z',
        VolumeIdentity(0xDEAD_BEEF),
        scope_roots,
        &request,
        &DetectorRegistry::built_in(),
        &SystemDenyList::default_windows(),
        &NoopActivity,
        &CancellationToken::new(),
        &NoopProgressSink,
    )
    .unwrap()
}

#[test]
fn mft_flat_image_enforces_detectors_safety_wof_and_hardlinks() {
    let img = FlatImageGuard::write(&build_fixture_image());
    let snap = scan_image(&img.0, &[vp(r"\\?\Z:\")]);

    // Expect 5 artifacts: rust_app/target, mono/a/node_modules, mono/b/node_modules, py_app/.venv, cpp_app/build
    let paths: Vec<String> = snap.artifacts.iter().map(|a| a.path.to_string()).collect();
    assert_eq!(snap.artifacts.len(), 5, "got artifacts: {paths:?}");

    // Rust artifact: WOF file counted with 64 KiB logical / 12 KiB allocated; placeholder & junction skipped
    let rust = snap
        .artifacts
        .iter()
        .find(|a| a.ecosystem == Ecosystem::Rust)
        .unwrap();
    assert_eq!(rust.sizes.logical_bytes, 65_536);
    assert_eq!(rust.sizes.allocated_bytes, 12_288);
    assert_eq!(
        rust.skipped.get(&SkipReason::CloudPlaceholder).copied(),
        Some(1)
    );
    assert_eq!(
        rust.skipped.get(&SkipReason::ReparsePoint).copied(),
        Some(1)
    );

    // Monorepo hardlinks deduplicated globally in total_sizes
    let node_arts: Vec<_> = snap
        .artifacts
        .iter()
        .filter(|a| a.ecosystem == Ecosystem::JsTs)
        .collect();
    assert_eq!(node_arts.len(), 2);
    for a in node_arts {
        assert_eq!(a.sizes.shared_hardlink_bytes, 16_384);
        assert_eq!(a.sizes.unique_allocated_bytes, 8_192);
    }
    assert_eq!(snap.total_sizes.shared_hardlink_bytes, 16_384);
    assert_eq!(
        snap.total_sizes.unique_allocated_bytes,
        8_192 + 8_192 + 12_288 + 4_096 + 4_096
    );
    assert_eq!(
        snap.total_sizes.allocated_bytes,
        snap.total_sizes.unique_allocated_bytes + snap.total_sizes.shared_hardlink_bytes
    );

    // Safety skips recorded at volume scope
    assert!(
        snap.skipped
            .get(&SkipReason::DeniedSystemPath)
            .copied()
            .unwrap_or(0)
            >= 1
    );
    assert!(
        snap.skipped
            .get(&SkipReason::ReparsePoint)
            .copied()
            .unwrap_or(0)
            >= 1
    );
    assert!(
        snap.skipped
            .get(&SkipReason::CloudPlaceholder)
            .copied()
            .unwrap_or(0)
            >= 1
    );
}

#[test]
fn mft_flat_image_respects_scope_roots() {
    let img = FlatImageGuard::write(&build_fixture_image());
    let snap = scan_image(&img.0, &[vp(r"\\?\Z:\dev\py_app")]);
    assert_eq!(snap.artifacts.len(), 1);
    assert_eq!(snap.artifacts[0].ecosystem, Ecosystem::Python);
    assert_eq!(snap.artifacts[0].path.to_string(), r"Z:\dev\py_app\.venv");
}

#[test]
fn mft_flat_image_same_artifact_hardlinks_match_walkdir_counts() {
    let mut b = NtfsImageBuilder::new(48);
    let old_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        .saturating_sub(60 * 86_400);

    b.add_dir(24, 5, "dev", FILE_ATTRIBUTE_ARCHIVE, None);
    b.add_dir(25, 24, "app", FILE_ATTRIBUTE_ARCHIVE, None);
    b.add_file(
        26,
        &[(25, "package.json")],
        FILE_ATTRIBUTE_ARCHIVE,
        4,
        true,
        None,
        None,
        old_unix,
    );
    b.add_dir(27, 25, "node_modules", FILE_ATTRIBUTE_ARCHIVE, None);
    b.add_file(
        28,
        &[(27, "a.bin"), (27, "b.bin")],
        FILE_ATTRIBUTE_ARCHIVE,
        16_384,
        false,
        None,
        None,
        old_unix,
    );

    let img = FlatImageGuard::write(&b.build());
    let snap = scan_image(&img.0, &[vp(r"\\?\Z:\")]);
    assert_eq!(snap.artifacts.len(), 1);
    let art = &snap.artifacts[0];
    assert_eq!(art.sizes.file_count, 2);
    assert_eq!(art.sizes.hardlinked_file_count, 2);
    assert_eq!(art.sizes.logical_bytes, 16_384);
    assert_eq!(art.sizes.allocated_bytes, 16_384);
    assert_eq!(art.sizes.shared_hardlink_bytes, 16_384);
    assert_eq!(art.sizes.unique_allocated_bytes, 0);
    assert_eq!(snap.total_sizes.file_count, 2);
    assert_eq!(snap.total_sizes.hardlinked_file_count, 2);
    assert_eq!(snap.total_sizes.logical_bytes, 16_384);
    assert_eq!(snap.total_sizes.allocated_bytes, 16_384);
    assert_eq!(snap.total_sizes.shared_hardlink_bytes, 16_384);
    assert_eq!(snap.total_sizes.unique_allocated_bytes, 0);
}

#[test]
fn mft_flat_image_direct_artifact_scope_root() {
    let img = FlatImageGuard::write(&build_fixture_image());
    let snap = scan_image(&img.0, &[vp(r"\\?\Z:\dev\rust_app\target")]);
    assert_eq!(snap.artifacts.len(), 1);
    assert_eq!(snap.artifacts[0].ecosystem, Ecosystem::Rust);
    assert_eq!(
        snap.artifacts[0].path.to_string(),
        r"Z:\dev\rust_app\target"
    );
}

#[test]
fn mft_flat_image_rejects_stale_sequence_references() {
    let mut b = NtfsImageBuilder::new(48);
    let old_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        .saturating_sub(60 * 86_400);

    b.add_dir(24, 5, "dev", FILE_ATTRIBUTE_ARCHIVE, None);

    // Reused directory slot rec=40 now at sequence=2.
    b.sequences[40] = 2;
    b.add_dir(40, 24, "reused_dir", FILE_ATTRIBUTE_ARCHIVE, None);
    // Live target dir inside reused_dir with NO Cargo.toml at seq=2.
    b.add_dir(41, 40, "target", FILE_ATTRIBUTE_ARCHIVE, None);
    // Orphaned Cargo.toml pointing to old incarnation (rec=40, seq=1).
    b.add_file_raw_links(
        42,
        &[(40, 1, "Cargo.toml")],
        FILE_ATTRIBUTE_ARCHIVE,
        16,
        true,
        None,
        None,
        old_unix,
    );

    // Live Rust project with a target directory at rec=44 (sequence=2).
    b.add_dir(43, 24, "real_rust", FILE_ATTRIBUTE_ARCHIVE, None);
    b.add_file(
        45,
        &[(43, "Cargo.toml")],
        FILE_ATTRIBUTE_ARCHIVE,
        16,
        true,
        None,
        None,
        old_unix,
    );
    b.sequences[44] = 2;
    b.add_dir(44, 43, "target", FILE_ATTRIBUTE_ARCHIVE, None);
    b.add_file(
        46,
        &[(44, "live.bin")],
        FILE_ATTRIBUTE_ARCHIVE,
        4_096,
        false,
        None,
        None,
        old_unix,
    );
    // Orphaned data file pointing to stale (rec=44, seq=1) must NOT be counted.
    b.add_file_raw_links(
        47,
        &[(44, 1, "stale.bin")],
        FILE_ATTRIBUTE_ARCHIVE,
        65_536,
        false,
        None,
        None,
        old_unix,
    );

    let img = FlatImageGuard::write(&b.build());
    let snap = scan_image(&img.0, &[vp(r"\\?\Z:\")]);
    assert_eq!(snap.artifacts.len(), 1);
    assert_eq!(
        snap.artifacts[0].path.to_string(),
        r"Z:\dev\real_rust\target"
    );
    assert_eq!(snap.artifacts[0].sizes.file_count, 1);
    assert_eq!(snap.artifacts[0].sizes.logical_bytes, 4_096);
    assert_eq!(snap.artifacts[0].sizes.allocated_bytes, 4_096);
}

#[test]
fn mft_flat_image_classifies_hydrated_cloud_file_as_cloud_placeholder() {
    let mut b = NtfsImageBuilder::new(48);
    let old_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        .saturating_sub(60 * 86_400);

    b.add_dir(24, 5, "dev", FILE_ATTRIBUTE_ARCHIVE, None);
    b.add_dir(25, 24, "rust_app", FILE_ATTRIBUTE_ARCHIVE, None);
    b.add_file(
        26,
        &[(25, "Cargo.toml")],
        FILE_ATTRIBUTE_ARCHIVE,
        16,
        true,
        None,
        None,
        old_unix,
    );
    b.add_dir(27, 25, "target", FILE_ATTRIBUTE_ARCHIVE, None);
    // Hydrated cloud-tagged file: IO_REPARSE_TAG_CLOUD without FILE_ATTRIBUTE_OFFLINE.
    b.add_file(
        28,
        &[(27, "hydrated_cloud.bin")],
        FILE_ATTRIBUTE_ARCHIVE | FILE_ATTRIBUTE_REPARSE_POINT,
        8_192,
        false,
        Some(IO_REPARSE_TAG_CLOUD),
        None,
        old_unix,
    );

    let img = FlatImageGuard::write(&b.build());
    let snap = scan_image(&img.0, &[vp(r"\\?\Z:\")]);
    assert_eq!(snap.artifacts.len(), 1);
    let rust = &snap.artifacts[0];
    assert_eq!(rust.ecosystem, Ecosystem::Rust);
    assert_eq!(rust.sizes.file_count, 0);
    assert_eq!(rust.sizes.logical_bytes, 0);
    assert_eq!(rust.sizes.allocated_bytes, 0);
    assert_eq!(
        rust.skipped.get(&SkipReason::CloudPlaceholder).copied(),
        Some(1)
    );
    assert_eq!(rust.skipped.get(&SkipReason::ReparsePoint).copied(), None);
}

#[test]
fn mft_flat_image_corrupt_image_reports_volume_read_error_with_path() {
    let img = FlatImageGuard::write(&[0u8; 512]);
    let request = ScanRequest {
        roots: Vec::new(),
        ecosystems: None,
        min_size_bytes: 0,
        min_age_days: None,
        use_mft: true,
    };
    let err = MftVolumeScanner::scan_flat_image(
        &img.0,
        'Z',
        VolumeIdentity(0xDEAD_BEEF),
        &[vp(r"\\?\Z:\")],
        &request,
        &DetectorRegistry::built_in(),
        &SystemDenyList::default_windows(),
        &NoopActivity,
        &CancellationToken::new(),
        &NoopProgressSink,
    )
    .unwrap_err();
    match err {
        ScanError::VolumeRead { path, message } => {
            assert_eq!(path, img.0);
            assert_ne!(message, "");
        }
        other => panic!("expected ScanError::VolumeRead, got: {other:?}"),
    }
}
