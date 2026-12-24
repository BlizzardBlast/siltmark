use std::path::Path;

use siltmark_core::{CanonicalRootInfo, PathCanonicalizer, ScanError, VerbatimPath};

use crate::win32;

#[derive(Debug, Default, Clone, Copy)]
pub struct Win32PathCanonicalizer;

impl PathCanonicalizer for Win32PathCanonicalizer {
    fn canonicalize_dir(&self, path: &Path) -> Result<CanonicalRootInfo, ScanError> {
        win32::canonicalize_dir_root(path)
    }

    fn canonicalize_file(&self, path: &Path) -> Result<VerbatimPath, ScanError> {
        win32::canonicalize_file_path(path)
    }
}
