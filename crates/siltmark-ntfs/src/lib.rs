#![deny(unsafe_code)]

pub mod activity;
pub mod canonicalizer;
pub mod mft_scanner;
pub mod scanner;
pub mod signal;
pub mod usn_activity;
pub mod win32;

pub use activity::FsActivityReader;
pub use canonicalizer::Win32PathCanonicalizer;
pub use mft_scanner::MftVolumeScanner;
pub use scanner::WalkDirScanner;
pub use signal::install_ctrlc_handler;
pub use usn_activity::{DEVELOPER_WRITE_REASONS, DirParentIndex, UsnActivityReader};
