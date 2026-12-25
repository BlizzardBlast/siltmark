#![deny(unsafe_code)]

pub mod purge;
pub mod win32_fs;
pub mod wof;

pub use purge::Win32PurgeBackend;
pub use wof::WofCompactionBackend;
