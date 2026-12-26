use std::fmt;
use std::fs;
use std::io::{self, Read};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::str::FromStr;

use serde::Deserialize;
use siltmark_core::{CompressionAlgorithm, Ecosystem};

use crate::cli::{parse_human_duration_days, parse_human_size};

/// Defensive cap for user configuration files (64 KiB).
pub const MAX_CONFIG_BYTES: u64 = 64 * 1024;

const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
const FILE_ATTRIBUTE_OFFLINE: u32 = 0x1000;
const FILE_ATTRIBUTE_RECALL_ON_OPEN: u32 = 0x0004_0000;
const FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS: u32 = 0x0040_0000;
const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UserConfig {
    pub defaults: ConfigDefaults,
    pub safety: SafetyConfig,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)]
pub struct ConfigDefaults {
    pub algo: Option<CompressionAlgorithm>,
    pub min_size: Option<u64>,
    pub min_age: Option<u64>,
    pub threads: Option<usize>,
    pub ecosystems: Option<Vec<Ecosystem>>,
    pub recompress: bool,
    pub include_hardlinks: bool,
    pub include_unknown_dormancy: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SafetyConfig {
    pub extra_deny_paths: Vec<PathBuf>,
}

#[derive(Debug)]
pub enum ConfigError {
    NotFound(PathBuf),
    UnsafeFile(PathBuf, &'static str),
    TooLarge { path: PathBuf, size: u64, max: u64 },
    Read { path: PathBuf, source: io::Error },
    Parse { path: PathBuf, message: String },
    Validation { path: PathBuf, message: String },
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotFound(p) => write!(f, "config file not found: {}", p.display()),
            Self::UnsafeFile(p, reason) => {
                write!(
                    f,
                    "refusing to read unsafe config file {}: {reason}",
                    p.display()
                )
            }
            Self::TooLarge { path, size, max } => write!(
                f,
                "config file {} is too large ({size} bytes; max {max} bytes)",
                path.display()
            ),
            Self::Read { path, source } => {
                write!(f, "failed to read config file {}: {source}", path.display())
            }
            Self::Parse { path, message } => {
                write!(
                    f,
                    "invalid TOML in config file {}: {message}",
                    path.display()
                )
            }
            Self::Validation { path, message } => {
                write!(
                    f,
                    "invalid setting in config file {}: {message}",
                    path.display()
                )
            }
        }
    }
}

impl std::error::Error for ConfigError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Read { source, .. } => Some(source),
            _ => None,
        }
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawUserConfig {
    #[serde(default)]
    defaults: RawDefaults,
    #[serde(default)]
    safety: RawSafety,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawDefaults {
    algo: Option<String>,
    min_size: Option<String>,
    min_age: Option<String>,
    threads: Option<usize>,
    ecosystems: Option<Vec<String>>,
    #[serde(default)]
    recompress: bool,
    #[serde(default)]
    include_hardlinks: bool,
    #[serde(default)]
    include_unknown_dormancy: bool,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSafety {
    #[serde(default)]
    extra_deny_paths: Vec<PathBuf>,
}

/// Returns `%APPDATA%\siltmark\config.toml` when `APPDATA` is set.
///
/// Never inspects CWD or scanned project directories (`INV-13`).
pub fn default_config_path() -> Option<PathBuf> {
    let appdata = std::env::var_os("APPDATA")?;
    if appdata.is_empty() {
        return None;
    }
    Some(PathBuf::from(appdata).join("siltmark").join("config.toml"))
}

fn is_unsafe_config_path(path: &Path) -> bool {
    let units: Vec<u16> = path.as_os_str().encode_wide().collect();
    let is_sep = |u: u16| u == u16::from(b'\\') || u == u16::from(b'/');
    if let (Some(&first), Some(&second)) = (units.first(), units.get(1))
        && is_sep(first)
        && is_sep(second)
    {
        // Allow canonical local verbatim drive paths `\\?\X:\...`, reject UNC (`\\server\...`,
        // `//server/...`, `\/server\...`, `/\server\...`) and Win32 device namespaces (`\\.\...`).
        let is_verbatim_drive = units.len() >= 7
            && first == u16::from(b'\\')
            && second == u16::from(b'\\')
            && units.get(2) == Some(&u16::from(b'?'))
            && units.get(3) == Some(&u16::from(b'\\'))
            && units
                .get(4)
                .is_some_and(|u| u8::try_from(*u).is_ok_and(|b| b.is_ascii_alphabetic()))
            && units.get(5) == Some(&u16::from(b':'))
            && units.get(6) == Some(&u16::from(b'\\'));
        return !is_verbatim_drive;
    }
    false
}

fn validate_config_metadata(path: &Path, meta: &fs::Metadata) -> Result<(), ConfigError> {
    let attrs = meta.file_attributes();
    if attrs & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(ConfigError::UnsafeFile(
            path.to_path_buf(),
            "reparse points/symlinks are not allowed",
        ));
    }
    let cloud_mask = FILE_ATTRIBUTE_OFFLINE
        | FILE_ATTRIBUTE_RECALL_ON_OPEN
        | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS;
    if attrs & cloud_mask != 0 {
        return Err(ConfigError::UnsafeFile(
            path.to_path_buf(),
            "cloud placeholder files are not allowed",
        ));
    }
    if !meta.is_file() {
        return Err(ConfigError::UnsafeFile(
            path.to_path_buf(),
            "path is not a regular file",
        ));
    }
    if meta.len() > MAX_CONFIG_BYTES {
        return Err(ConfigError::TooLarge {
            path: path.to_path_buf(),
            size: meta.len(),
            max: MAX_CONFIG_BYTES,
        });
    }
    Ok(())
}

/// Load and validate user configuration (`INV-13`).
///
/// - When `explicit_path` is `Some(p)`, the file must exist and pass safety checks.
/// - When `explicit_path` is `None`, `%APPDATA%\siltmark\config.toml` is loaded if present;
///   a missing default config returns `UserConfig::default()`.
pub fn load_config(explicit_path: Option<&Path>) -> Result<UserConfig, ConfigError> {
    let (path, required) = match explicit_path {
        Some(p) => (p.to_path_buf(), true),
        None => match default_config_path() {
            Some(p) => (p, false),
            None => return Ok(UserConfig::default()),
        },
    };

    load_config_from_path(&path, required)
}

fn load_config_from_path(path: &Path, required: bool) -> Result<UserConfig, ConfigError> {
    if is_unsafe_config_path(path) {
        if !required {
            // Domain Folder Redirection can put `%APPDATA%` on a UNC share; skip silently when
            // `--config` was not explicitly supplied so normal CLI commands still work.
            return Ok(UserConfig::default());
        }
        return Err(ConfigError::UnsafeFile(
            path.to_path_buf(),
            "UNC and device namespace paths are not allowed",
        ));
    }

    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(err) if err.kind() == io::ErrorKind::NotFound && !required => {
            return Ok(UserConfig::default());
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            return Err(ConfigError::NotFound(path.to_path_buf()));
        }
        Err(source) => {
            return Err(ConfigError::Read {
                path: path.to_path_buf(),
                source,
            });
        }
    };

    validate_config_metadata(path, &meta)?;

    // Open without following reparse points so a swap between `symlink_metadata` and `open`
    // cannot bypass `validate_config_metadata`.
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
        .map_err(|source| ConfigError::Read {
            path: path.to_path_buf(),
            source,
        })?;
    let opened_meta = file.metadata().map_err(|source| ConfigError::Read {
        path: path.to_path_buf(),
        source,
    })?;
    validate_config_metadata(path, &opened_meta)?;

    let mut buf = Vec::new();
    file.take(MAX_CONFIG_BYTES.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|source| ConfigError::Read {
            path: path.to_path_buf(),
            source,
        })?;
    let actual_len = u64::try_from(buf.len()).unwrap_or(u64::MAX);
    if actual_len > MAX_CONFIG_BYTES {
        return Err(ConfigError::TooLarge {
            path: path.to_path_buf(),
            size: actual_len,
            max: MAX_CONFIG_BYTES,
        });
    }
    let path = path.to_path_buf();
    let raw_text = String::from_utf8(buf).map_err(|err| ConfigError::Parse {
        path: path.clone(),
        message: format!("invalid UTF-8: {err}"),
    })?;
    parse_config_str(&raw_text, &path)
}

fn parse_config_str(raw_text: &str, path: &Path) -> Result<UserConfig, ConfigError> {
    let parsed: RawUserConfig = toml::from_str(raw_text).map_err(|err| ConfigError::Parse {
        path: path.to_path_buf(),
        message: err.to_string(),
    })?;

    let algo =
        match parsed.defaults.algo {
            Some(ref s) => Some(CompressionAlgorithm::from_str(s).map_err(|message| {
                ConfigError::Validation {
                    path: path.to_path_buf(),
                    message,
                }
            })?),
            None => None,
        };

    let min_size = match parsed.defaults.min_size {
        Some(ref s) => Some(
            parse_human_size(s).map_err(|message| ConfigError::Validation {
                path: path.to_path_buf(),
                message,
            })?,
        ),
        None => None,
    };

    let min_age = match parsed.defaults.min_age {
        Some(ref s) => {
            Some(
                parse_human_duration_days(s).map_err(|message| ConfigError::Validation {
                    path: path.to_path_buf(),
                    message,
                })?,
            )
        }
        None => None,
    };

    if parsed.defaults.threads == Some(0) {
        return Err(ConfigError::Validation {
            path: path.to_path_buf(),
            message: "threads must be at least 1".to_owned(),
        });
    }

    let ecosystems = match parsed.defaults.ecosystems {
        Some(list) => {
            if list.is_empty() {
                return Err(ConfigError::Validation {
                    path: path.to_path_buf(),
                    message: "ecosystems list cannot be empty".to_owned(),
                });
            }
            let mut out = Vec::with_capacity(list.len());
            for item in list {
                let eco =
                    Ecosystem::from_str(&item).map_err(|message| ConfigError::Validation {
                        path: path.to_path_buf(),
                        message,
                    })?;
                out.push(eco);
            }
            Some(out)
        }
        None => None,
    };

    Ok(UserConfig {
        defaults: ConfigDefaults {
            algo,
            min_size,
            min_age,
            threads: parsed.defaults.threads,
            ecosystems,
            recompress: parsed.defaults.recompress,
            include_hardlinks: parsed.defaults.include_hardlinks,
            include_unknown_dormancy: parsed.defaults.include_unknown_dormancy,
        },
        safety: SafetyConfig {
            extra_deny_paths: parsed.safety.extra_deny_paths,
        },
    })
}

#[cfg(test)]
mod tests {
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::*;

    fn temp_config_path(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        std::env::temp_dir().join(format!(
            "siltmark_cfg_{tag}_{}_{nanos}.toml",
            std::process::id()
        ))
    }

    #[test]
    fn parses_empty_config_to_defaults() {
        let cfg = parse_config_str("", Path::new("config.toml")).unwrap();
        assert_eq!(cfg, UserConfig::default());
    }

    #[test]
    fn parses_full_valid_config() {
        let toml_text = r#"
[defaults]
algo = "xpress4k"
min_size = "10MiB"
min_age = "2w"
threads = 4
ecosystems = ["rust", "node", "flutter"]
recompress = true
include_hardlinks = true
include_unknown_dormancy = true

[safety]
extra_deny_paths = ['C:\Important\Keep']
"#;
        let cfg = parse_config_str(toml_text, Path::new("config.toml")).unwrap();
        assert_eq!(cfg.defaults.algo, Some(CompressionAlgorithm::Xpress4k));
        assert_eq!(cfg.defaults.min_size, Some(10 * 1024 * 1024));
        assert_eq!(cfg.defaults.min_age, Some(14));
        assert_eq!(cfg.defaults.threads, Some(4));
        assert_eq!(
            cfg.defaults.ecosystems,
            Some(vec![
                Ecosystem::Rust,
                Ecosystem::JsTs,
                Ecosystem::DartFlutter
            ])
        );
        assert!(cfg.defaults.recompress);
        assert!(cfg.defaults.include_hardlinks);
        assert!(cfg.defaults.include_unknown_dormancy);
        assert_eq!(
            cfg.safety.extra_deny_paths,
            vec![PathBuf::from(r"C:\Important\Keep")]
        );
    }

    #[test]
    fn rejects_unknown_and_forbidden_keys_inv13() {
        let with_apply = "[defaults]\napply = true\n";
        assert!(matches!(
            parse_config_str(with_apply, Path::new("config.toml")),
            Err(ConfigError::Parse { .. })
        ));

        let with_permanent = "[defaults]\npermanent = true\n";
        assert!(matches!(
            parse_config_str(with_permanent, Path::new("config.toml")),
            Err(ConfigError::Parse { .. })
        ));

        let with_unknown = "[unknown]\nfoo = 1\n";
        assert!(matches!(
            parse_config_str(with_unknown, Path::new("config.toml")),
            Err(ConfigError::Parse { .. })
        ));
    }

    #[test]
    fn rejects_invalid_field_values() {
        assert!(matches!(
            parse_config_str("[defaults]\nthreads = 0\n", Path::new("c.toml")),
            Err(ConfigError::Validation { .. })
        ));
        assert!(matches!(
            parse_config_str("[defaults]\nalgo = \"bogus\"\n", Path::new("c.toml")),
            Err(ConfigError::Validation { .. })
        ));
        assert!(matches!(
            parse_config_str("[defaults]\nmin_size = \"10XB\"\n", Path::new("c.toml")),
            Err(ConfigError::Validation { .. })
        ));
        assert!(matches!(
            parse_config_str("[defaults]\nmin_age = \"3m\"\n", Path::new("c.toml")),
            Err(ConfigError::Validation { .. })
        ));
        assert!(matches!(
            parse_config_str("[defaults]\necosystems = []\n", Path::new("c.toml")),
            Err(ConfigError::Validation { .. })
        ));
    }

    #[test]
    fn explicit_missing_path_returns_not_found() {
        let path = temp_config_path("missing");
        assert!(matches!(
            load_config(Some(&path)),
            Err(ConfigError::NotFound(_))
        ));
    }

    #[test]
    fn rejects_unc_and_device_paths() {
        for raw in [
            r"\\server\share\config.toml",
            "//server/share/config.toml",
            r"\/server\share\config.toml",
            r"/\server\share\config.toml",
            r"\\.\CON",
        ] {
            assert!(
                matches!(
                    load_config(Some(Path::new(raw))),
                    Err(ConfigError::UnsafeFile(_, _))
                ),
                "expected UnsafeFile for {raw}"
            );
        }
        assert!(!is_unsafe_config_path(Path::new(
            r"\\?\C:\Users\dev\config.toml"
        )));
        // Default (non-required) UNC %APPDATA% degrades to defaults instead of breaking CLI.
        assert_eq!(
            load_config_from_path(Path::new(r"\\server\share\config.toml"), false).unwrap(),
            UserConfig::default()
        );
    }

    #[test]
    fn rejects_oversized_and_directory_config_files() {
        let big = temp_config_path("big");
        let overs = usize::try_from(MAX_CONFIG_BYTES).unwrap() + 1;
        fs::write(&big, vec![b'#'; overs]).unwrap();
        let res = load_config(Some(&big));
        let _ = fs::remove_file(&big);
        assert!(matches!(res, Err(ConfigError::TooLarge { .. })));

        let dir = temp_config_path("dir");
        fs::create_dir_all(&dir).unwrap();
        let dir_res = load_config(Some(&dir));
        let _ = fs::remove_dir_all(&dir);
        assert!(matches!(dir_res, Err(ConfigError::UnsafeFile(_, _))));
    }
}
