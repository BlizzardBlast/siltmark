#![deny(unsafe_code)]

pub mod activity;
pub mod canonicalizer;
pub mod scanner;
pub mod signal;
pub mod win32;

pub use activity::FsActivityReader;
pub use canonicalizer::Win32PathCanonicalizer;
pub use scanner::WalkDirScanner;
pub use signal::install_ctrlc_handler;
