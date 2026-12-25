use std::cmp::Ordering;
use std::ffi::{OsStr, OsString};
use std::fmt;
use std::hash::{Hash, Hasher};
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::path::Path;

use crate::error::PathError;

const BACKSLASH: u16 = b'\\' as u16;
const SLASH: u16 = b'/' as u16;
const COLON: u16 = b':' as u16;
const DOT: u16 = b'.' as u16;
const UPPER_A: u16 = b'A' as u16;
const UPPER_Z: u16 = b'Z' as u16;

/// Canonical Windows extended-length local path (`\\?\X:\...`).
///
/// Invariants:
/// - Starts with `\\?\` followed by an uppercase ASCII drive letter `A..=Z` and `:\`.
/// - Uses `\` separators only (no forward slashes).
/// - No trailing `\` except on a volume root (`\\?\X:\`).
/// - No `.` or `..` path segments.
/// - Never a UNC path (`\\?\UNC\...`) or device path (`\\.\...`).
#[derive(Clone)]
pub struct VerbatimPath {
    inner: OsString,
    units: Vec<u16>,
}

impl PartialEq for VerbatimPath {
    fn eq(&self, other: &Self) -> bool {
        self.units == other.units
    }
}

impl Eq for VerbatimPath {}

impl PartialOrd for VerbatimPath {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for VerbatimPath {
    fn cmp(&self, other: &Self) -> Ordering {
        self.units.cmp(&other.units)
    }
}

impl Hash for VerbatimPath {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.units.hash(state);
    }
}

impl VerbatimPath {
    const PREFIX: [u16; 4] = [BACKSLASH, BACKSLASH, b'?' as u16, BACKSLASH];
    const UNC_TAG: [u16; 4] = [b'U' as u16, b'N' as u16, b'C' as u16, BACKSLASH];
    const DEVICE_PREFIX: [u16; 4] = [BACKSLASH, BACKSLASH, DOT, BACKSLASH];

    /// Construct a validated `VerbatimPath` from a Windows `OsStr` that already starts with
    /// `\\?\X:\` (for example, output from `GetFinalPathNameByHandleW(..., VOLUME_NAME_DOS)`).
    pub fn from_verbatim_os(raw: &OsStr) -> Result<Self, PathError> {
        let mut units: Vec<u16> = raw.encode_wide().collect();
        if units.is_empty() {
            return Err(PathError::Empty);
        }
        if units.contains(&0) {
            return Err(PathError::EmbeddedNul);
        }
        // Normalize forward slashes to backslashes before validating.
        for u in &mut units {
            if *u == SLASH {
                *u = BACKSLASH;
            }
        }
        if units.starts_with(&Self::DEVICE_PREFIX) {
            return Err(PathError::DevicePathNotSupported);
        }
        if !units.starts_with(&Self::PREFIX) {
            return Err(PathError::MissingVerbatimPrefix);
        }
        let rest = units.get(4..).ok_or(PathError::MissingVerbatimPrefix)?;
        if rest.len() >= 4
            && rest
                .get(..4)
                .is_some_and(|head| eq_ascii_ci_units(head, &Self::UNC_TAG))
        {
            return Err(PathError::UncNotSupported);
        }
        let drive = *rest.first().ok_or(PathError::InvalidDriveLetter)?;
        let colon = *rest.get(1).ok_or(PathError::MissingVerbatimPrefix)?;
        let slash = *rest.get(2).ok_or(PathError::MissingVerbatimPrefix)?;
        if drive > 127 || !u8::try_from(drive).is_ok_and(|b| b.is_ascii_alphabetic()) {
            return Err(PathError::InvalidDriveLetter);
        }
        if colon != COLON || slash != BACKSLASH {
            return Err(PathError::MissingVerbatimPrefix);
        }

        // Uppercase the ASCII drive letter.
        let drive_upper = u16::from(
            u8::try_from(drive)
                .map_err(|_| PathError::InvalidDriveLetter)?
                .to_ascii_uppercase(),
        );
        let mut normalized = Vec::with_capacity(units.len());
        normalized.extend_from_slice(&Self::PREFIX);
        normalized.push(drive_upper);
        normalized.push(COLON);
        normalized.push(BACKSLASH);

        let tail = rest.get(3..).unwrap_or(&[]);
        // Reject `.` / `..` segments and collapse duplicate backslashes.
        let mut segment_count = 0usize;
        for seg in tail.split(|u| *u == BACKSLASH) {
            if seg.is_empty() {
                continue;
            }
            if seg == [DOT] || seg == [DOT, DOT] {
                return Err(PathError::RelativeSegment);
            }
            if segment_count > 0 {
                normalized.push(BACKSLASH);
            }
            normalized.extend_from_slice(seg);
            segment_count += 1;
        }

        let inner = OsString::from_wide(&normalized);
        Ok(Self {
            inner,
            units: normalized,
        })
    }

    pub fn from_verbatim_str(raw: &str) -> Result<Self, PathError> {
        Self::from_verbatim_os(OsStr::new(raw))
    }

    pub fn as_os_str(&self) -> &OsStr {
        self.inner.as_os_str()
    }

    pub fn as_path(&self) -> &Path {
        Path::new(&self.inner)
    }

    pub fn as_wide(&self) -> &[u16] {
        &self.units
    }

    /// Returns `(lossy_utf8, had_lossy_chars)`.
    pub fn display_lossy(&self) -> (String, bool) {
        match self.inner.to_str() {
            Some(s) => (s.to_owned(), false),
            None => (self.inner.to_string_lossy().into_owned(), true),
        }
    }

    /// Uppercase ASCII drive letter (`'A'..='Z'`).
    pub fn drive_letter(&self) -> char {
        self.units
            .get(4)
            .and_then(|u| u8::try_from(*u).ok())
            .map_or('?', char::from)
    }

    /// Returns the volume-relative portion starting with `\`, e.g. `\Windows\System32` or `\`.
    pub fn volume_relative_lossy(&self) -> String {
        let rel = self.units.get(6..).unwrap_or(&[]);
        OsString::from_wide(rel).to_string_lossy().into_owned()
    }

    /// Returns the UTF-16 slice starting at the leading `\` after `\\?\X:`.
    pub fn volume_relative_units(&self) -> &[u16] {
        self.units.get(6..).unwrap_or(&[])
    }

    /// True if this path is a volume root (`\\?\X:\`).
    pub fn is_volume_root(&self) -> bool {
        self.units.len() == 7
    }

    /// Number of path segments below the volume root (`\\?\C:\` -> `0`, `\\?\C:\a\b` -> `2`).
    pub fn depth(&self) -> usize {
        if self.is_volume_root() {
            return 0;
        }
        let rel = self.units.get(7..).unwrap_or(&[]);
        rel.iter().filter(|u| **u == BACKSLASH).count() + 1
    }

    /// Returns the ASCII case-insensitive component-boundary prefix check.
    ///
    /// For example, `\\?\C:\foo\target2` does NOT start with `\\?\C:\foo\target`.
    pub fn starts_with_component_ci(&self, prefix: &VerbatimPath) -> bool {
        let p = &prefix.units;
        let s = &self.units;
        if s.len() < p.len() {
            return false;
        }
        let Some(head) = s.get(..p.len()) else {
            return false;
        };
        if !eq_ascii_ci_units(head, p) {
            return false;
        }
        if prefix.is_volume_root() || s.len() == p.len() {
            return true;
        }
        s.get(p.len()) == Some(&BACKSLASH)
    }

    /// ASCII case-insensitive equality check over normalized UTF-16 code units.
    pub fn eq_ci(&self, other: &Self) -> bool {
        eq_ascii_ci_units(&self.units, &other.units)
    }

    /// True if `self` is a strict ancestor of `other` (same path returns `false`).
    pub fn is_strict_ancestor_of_ci(&self, other: &VerbatimPath) -> bool {
        other.units.len() > self.units.len() && other.starts_with_component_ci(self)
    }

    /// True if any path component matches `name` ASCII case-insensitively.
    pub fn has_component_ci(&self, name: &str) -> bool {
        self.volume_relative_units()
            .split(|u| *u == BACKSLASH)
            .any(|seg| !seg.is_empty() && eq_ascii_ci_str(seg, name))
    }

    /// Returns the parent directory, or `None` if `self` is a volume root.
    pub fn parent(&self) -> Option<Self> {
        if self.is_volume_root() {
            return None;
        }
        let rel = self.units.get(7..)?;
        let last_sep = rel.iter().rposition(|u| *u == BACKSLASH);
        let new_len = match last_sep {
            Some(pos) => 7 + pos,
            None => 7,
        };
        let units = self.units.get(..new_len)?.to_vec();
        let inner = OsString::from_wide(&units);
        Some(Self { inner, units })
    }

    /// Returns the final path component, or `None` for a volume root.
    pub fn file_name(&self) -> Option<OsString> {
        if self.is_volume_root() {
            return None;
        }
        let rel = self.units.get(7..)?;
        let seg = match rel.iter().rposition(|u| *u == BACKSLASH) {
            Some(pos) => rel.get(pos + 1..)?,
            None => rel,
        };
        Some(OsString::from_wide(seg))
    }

    /// Appends a single validated path segment.
    pub fn join_segment(&self, segment: &OsStr) -> Result<Self, PathError> {
        let seg_units: Vec<u16> = segment.encode_wide().collect();
        if seg_units.is_empty()
            || seg_units
                .iter()
                .any(|u| *u == BACKSLASH || *u == SLASH || *u == 0)
            || seg_units == [DOT]
            || seg_units == [DOT, DOT]
        {
            return Err(PathError::InvalidSegment);
        }
        let mut units = Vec::with_capacity(self.units.len() + 1 + seg_units.len());
        units.extend_from_slice(&self.units);
        if !self.is_volume_root() {
            units.push(BACKSLASH);
        }
        units.extend_from_slice(&seg_units);
        let inner = OsString::from_wide(&units);
        Ok(Self { inner, units })
    }

    /// Strip the `\\?\` prefix for display purposes only (never use for Win32 I/O).
    pub fn display_dos_lossy(&self) -> (String, bool) {
        let dos_units = self.units.get(4..).unwrap_or(&[]);
        let os = OsString::from_wide(dos_units);
        match os.to_str() {
            Some(s) => (s.to_owned(), false),
            None => (os.to_string_lossy().into_owned(), true),
        }
    }
}

impl fmt::Debug for VerbatimPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (s, _) = self.display_lossy();
        f.debug_tuple("VerbatimPath").field(&s).finish()
    }
}

impl fmt::Display for VerbatimPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (s, _) = self.display_dos_lossy();
        f.write_str(&s)
    }
}

/// Zero-allocation ASCII case-insensitive comparison between a UTF-16 slice and a `&str`.
pub fn eq_ascii_ci_str(units: &[u16], expected: &str) -> bool {
    if expected.is_ascii() {
        return units.len() == expected.len()
            && units
                .iter()
                .zip(expected.bytes())
                .all(|(u, b)| ascii_lower_u16(*u) == u16::from(b.to_ascii_lowercase()));
    }
    let mut iter = expected.encode_utf16();
    for &u in units {
        let Some(e) = iter.next() else {
            return false;
        };
        if ascii_lower_u16(u) != ascii_lower_u16(e) {
            return false;
        }
    }
    iter.next().is_none()
}

/// ASCII case-insensitive comparison over UTF-16 code units (preserves non-ASCII code units).
pub fn eq_ascii_ci_units(a: &[u16], b: &[u16]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b.iter()).all(|(x, y)| {
        let lx = ascii_lower_u16(*x);
        let ly = ascii_lower_u16(*y);
        lx == ly
    })
}

fn ascii_lower_u16(c: u16) -> u16 {
    if (UPPER_A..=UPPER_Z).contains(&c) {
        c + 32
    } else {
        c
    }
}
