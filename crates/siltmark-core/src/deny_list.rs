use crate::path::{VerbatimPath, eq_ascii_ci_str, eq_ascii_ci_units};

/// Hardcoded OS/system deny list (`INV-02`) plus dynamic env roots and ancestor self-exclusion.
#[derive(Debug, Clone)]
pub struct SystemDenyList {
    volume_relative_prefixes: Vec<Vec<u16>>,
    volume_mount_roots: Vec<VerbatimPath>,
    absolute_prefixes: Vec<VerbatimPath>,
    protected_exact_roots: Vec<VerbatimPath>,
    self_exe: Option<VerbatimPath>,
}

impl SystemDenyList {
    const DEFAULT_VOLUME_PREFIXES: [&'static str; 12] = [
        r"\Windows",
        r"\Windows.old",
        r"\Program Files",
        r"\Program Files (x86)",
        r"\ProgramData",
        r"\$Recycle.Bin",
        r"\System Volume Information",
        r"\Recovery",
        r"\PerfLogs",
        r"\Boot",
        r"\EFI",
        r"\MSOCache",
    ];

    /// Build the default hardcoded Windows deny list (`INV-02`).
    pub fn default_windows() -> Self {
        let volume_relative_prefixes = Self::DEFAULT_VOLUME_PREFIXES
            .iter()
            .map(|p| p.encode_utf16().collect())
            .collect();
        Self {
            volume_relative_prefixes,
            volume_mount_roots: Vec::new(),
            absolute_prefixes: Vec::new(),
            protected_exact_roots: Vec::new(),
            self_exe: None,
        }
    }

    /// Register non-drive-letter NTFS folder mount roots (for example `\\?\C:\mnt\volB`) so
    /// volume-relative `INV-02` deny prefixes are also enforced under each mounted volume.
    #[must_use]
    pub fn with_volume_mount_roots(
        mut self,
        roots: impl IntoIterator<Item = VerbatimPath>,
    ) -> Self {
        for root in roots {
            if !root.is_volume_root() && !self.volume_mount_roots.iter().any(|m| m.eq_ci(&root)) {
                self.volume_mount_roots.push(root);
            }
        }
        self
    }

    /// Add dynamic OS environment roots (for example `%SystemRoot%`, `%ProgramFiles%`,
    /// `%ProgramFiles(x86)%`, `%ProgramData%`) to handle non-`C:` Windows installations.
    #[must_use]
    pub fn with_absolute_prefixes(mut self, roots: impl IntoIterator<Item = VerbatimPath>) -> Self {
        self.absolute_prefixes.extend(roots);
        self
    }

    /// Protect exact directories (for example `%USERPROFILE%`) from ever being matched as an
    /// artifact while still allowing scanning inside their subdirectories.
    #[must_use]
    pub fn with_protected_exact_roots(
        mut self,
        roots: impl IntoIterator<Item = VerbatimPath>,
    ) -> Self {
        self.protected_exact_roots.extend(roots);
        self
    }

    /// Register the canonical path of the running `siltmark.exe` binary for ancestor self-exclusion.
    #[must_use]
    pub fn with_self_exe(mut self, self_exe: VerbatimPath) -> Self {
        self.self_exe = Some(self_exe);
        self
    }

    fn is_volume_rel_denied(&self, rel: &[u16]) -> bool {
        for prefix in &self.volume_relative_prefixes {
            if rel_starts_with_component_ci(rel, prefix) {
                return true;
            }
        }
        is_protected_users_appdata(rel)
    }

    /// True if `path` falls inside a denied OS/system directory (excluding the `.git` guard).
    pub fn is_system_denied(&self, path: &VerbatimPath) -> bool {
        if self.is_volume_rel_denied(path.volume_relative_units()) {
            return true;
        }
        for mount in &self.volume_mount_roots {
            if path.starts_with_component_ci(mount)
                && let Some(rel) = path.as_wide().get(mount.as_wide().len()..)
                && !rel.is_empty()
                && self.is_volume_rel_denied(rel)
            {
                return true;
            }
        }
        self.absolute_prefixes
            .iter()
            .any(|prefix| path.starts_with_component_ci(prefix))
    }

    /// True if `path` falls inside a denied OS/system directory or `.git` metadata tree.
    pub fn is_denied(&self, path: &VerbatimPath) -> bool {
        path.has_component_ci(".git") || self.is_system_denied(path)
    }

    /// True if `path` must never be flagged as a removable/compactable artifact root.
    pub fn is_forbidden_artifact_root(&self, path: &VerbatimPath) -> bool {
        if path.is_volume_root() || self.is_denied(path) {
            return true;
        }
        if self.volume_mount_roots.iter().any(|m| path.eq_ci(m)) {
            return true;
        }
        self.protected_exact_roots
            .iter()
            .any(|root| path.eq_ci(root))
    }

    /// True if `dir` is a strict ancestor of any hardcoded or configured denied prefix
    /// (for example, a volume root, `\Users\*\AppData`, or a `safety.extra_deny_paths` entry
    /// nested inside an artifact directory).
    pub fn contains_denied_prefix(&self, dir: &VerbatimPath) -> bool {
        if dir.is_volume_root() {
            return true;
        }
        if is_ancestor_of_protected_users_appdata(dir.volume_relative_units()) {
            return true;
        }
        for mount in &self.volume_mount_roots {
            if dir.eq_ci(mount) || dir.is_strict_ancestor_of_ci(mount) {
                return true;
            }
            if dir.starts_with_component_ci(mount)
                && let Some(rel) = dir.as_wide().get(mount.as_wide().len()..)
                && !rel.is_empty()
                && is_ancestor_of_protected_users_appdata(rel)
            {
                return true;
            }
        }
        self.protected_exact_roots
            .iter()
            .any(|root| dir.is_strict_ancestor_of_ci(root))
            || self
                .absolute_prefixes
                .iter()
                .any(|prefix| dir.is_strict_ancestor_of_ci(prefix))
    }

    /// True if `artifact_path` equals or is a strict ancestor of the running binary.
    ///
    /// During `cargo run`, this excludes `...\siltmark\target` (not just `...\target\debug`).
    pub fn is_self_excluded(&self, artifact_path: &VerbatimPath) -> bool {
        let Some(exe) = &self.self_exe else {
            return false;
        };
        artifact_path.eq_ci(exe) || artifact_path.is_strict_ancestor_of_ci(exe)
    }
}

fn rel_starts_with_component_ci(rel: &[u16], prefix: &[u16]) -> bool {
    if rel.len() < prefix.len() {
        return false;
    }
    let Some(head) = rel.get(..prefix.len()) else {
        return false;
    };
    if !eq_ascii_ci_units(head, prefix) {
        return false;
    }
    rel.len() == prefix.len() || rel.get(prefix.len()) == Some(&u16::from(b'\\'))
}

fn is_protected_users_appdata(rel: &[u16]) -> bool {
    let mut parts = rel.split(|u| *u == u16::from(b'\\')).skip(1);
    let Some(users) = parts.next() else {
        return false;
    };
    if !eq_ascii_ci_str(users, "Users") {
        return false;
    }
    // Skip <username>
    if parts.next().is_none() {
        return false;
    }
    let Some(appdata) = parts.next() else {
        return false;
    };
    if !eq_ascii_ci_str(appdata, "AppData") {
        return false;
    }
    let Some(scope) = parts.next() else {
        return false;
    };
    let Some(leaf) = parts.next() else {
        return false;
    };
    if eq_ascii_ci_str(scope, "Local") {
        eq_ascii_ci_str(leaf, "Microsoft")
            || eq_ascii_ci_str(leaf, "Packages")
            || eq_ascii_ci_str(leaf, "Programs")
    } else {
        eq_ascii_ci_str(scope, "Roaming") && eq_ascii_ci_str(leaf, "Microsoft")
    }
}

fn is_ancestor_of_protected_users_appdata(rel: &[u16]) -> bool {
    let mut parts = rel.split(|u| *u == u16::from(b'\\')).skip(1);
    let Some(users) = parts.next() else {
        return false;
    };
    if !eq_ascii_ci_str(users, "Users") {
        return false;
    }
    // `\Users`
    let Some(_username) = parts.next() else {
        return true;
    };
    // `\Users\<any>`
    let Some(appdata) = parts.next() else {
        return true;
    };
    if !eq_ascii_ci_str(appdata, "AppData") {
        return false;
    }
    // `\Users\<any>\AppData`
    let Some(scope) = parts.next() else {
        return true;
    };
    // `\Users\<any>\AppData\Local` or `\Users\<any>\AppData\Roaming`
    parts.next().is_none() && (eq_ascii_ci_str(scope, "Local") || eq_ascii_ci_str(scope, "Roaming"))
}
