use std::{
    fs::File,
    io::{BufReader, Read},
    path::{Component, Path, PathBuf},
};

use flate2::read::GzDecoder;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tar::{Archive, EntryType};
use zip::ZipArchive;

use crate::{
    config::ArchiveLimits,
    errors::{Result, SentinelError},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArchiveFormat {
    TarGz,
    Zip,
}

#[derive(Debug, Clone)]
pub struct InspectedFile {
    pub path: String,
    pub size: u64,
    pub content: String,
}

#[derive(Debug, Clone)]
pub struct InspectedArchive {
    pub format: ArchiveFormat,
    pub sha256: String,
    pub archive_size: u64,
    pub entry_count: usize,
    pub total_decompressed_bytes: u64,
    pub files: Vec<InspectedFile>,
    pub binary_files: Vec<String>,
    pub package_json_raw: Option<String>,
    pub pyproject_toml_raw: Option<String>,
    pub setup_py_raw: Option<String>,
    pub wheel_metadata_raw: Option<String>,
}

const TEXT_EXTENSIONS: &[&str] = &[
    ".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".jsx", ".tsx", ".json", ".sh", ".bash", ".zsh",
    ".py", ".pyi", ".toml", ".cfg", ".ini", ".txt", ".md", ".yml", ".yaml", ".ps1", ".bat", ".cmd",
];

const NATIVE_BINARY_EXTENSIONS: &[&str] = &[".node", ".so", ".dylib", ".dll", ".exe", ".pyd"];

/// Validates and inspects a package archive streaming in memory without extracting to disk.
/// Rejects path traversal (`..`), absolute paths, symlinks/hardlinks, malformed headers,
/// and archives exceeding size or entry-count limits.
pub fn inspect_archive_file(
    archive_path: &Path,
    format: ArchiveFormat,
    limits: &ArchiveLimits,
) -> Result<InspectedArchive> {
    let meta = std::fs::metadata(archive_path)?;
    let archive_size = meta.len();
    if archive_size > limits.max_download_bytes {
        return Err(SentinelError::ArchiveSecurity(format!(
            "archive size ({archive_size} bytes) exceeds limit ({} bytes)",
            limits.max_download_bytes
        )));
    }

    let sha256 = compute_sha256_path(archive_path)?;
    match format {
        ArchiveFormat::TarGz => inspect_tar_gz(archive_path, sha256, archive_size, limits),
        ArchiveFormat::Zip => inspect_zip(archive_path, sha256, archive_size, limits),
    }
}

pub fn compute_sha256_path(path: &Path) -> Result<String> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 16 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(format!("{:x}", hasher.finalize()))
}

fn inspect_tar_gz(
    archive_path: &Path,
    sha256: String,
    archive_size: u64,
    limits: &ArchiveLimits,
) -> Result<InspectedArchive> {
    let file = File::open(archive_path)?;
    let decoder = GzDecoder::new(BufReader::new(file));
    // Bound total gzip decompression stream to detect gzip bombs early.
    let bounded_reader = decoder.take(limits.max_decompressed_bytes + 1);
    let mut archive = Archive::new(bounded_reader);

    let mut out = InspectedArchive {
        format: ArchiveFormat::TarGz,
        sha256,
        archive_size,
        entry_count: 0,
        total_decompressed_bytes: 0,
        files: Vec::new(),
        binary_files: Vec::new(),
        package_json_raw: None,
        pyproject_toml_raw: None,
        setup_py_raw: None,
        wheel_metadata_raw: None,
    };

    let entries = archive
        .entries()
        .map_err(|e| SentinelError::MalformedArchive(format!("failed reading tar stream: {e}")))?;

    for entry_res in entries {
        let mut entry = entry_res.map_err(|e| {
            SentinelError::MalformedArchive(format!("corrupt tar entry header: {e}"))
        })?;

        out.entry_count += 1;
        if out.entry_count > limits.max_entry_count {
            return Err(SentinelError::ArchiveSecurity(format!(
                "archive entry count exceeded limit ({})",
                limits.max_entry_count
            )));
        }

        let entry_type = entry.header().entry_type();
        let raw_path = entry
            .path()
            .map_err(|e| SentinelError::MalformedArchive(format!("invalid tar entry path: {e}")))?
            .into_owned();
        let clean_path = validate_archive_entry_path(&raw_path)?;

        if matches!(entry_type, EntryType::Symlink | EntryType::Link) {
            return Err(SentinelError::ArchiveSecurity(format!(
                "symlinks and hardlinks are forbidden in untrusted package archives: '{clean_path}'"
            )));
        }
        if entry_type.is_dir() || !entry_type.is_file() {
            continue;
        }

        let entry_size = entry.size();
        out.total_decompressed_bytes = out.total_decompressed_bytes.saturating_add(entry_size);
        if out.total_decompressed_bytes > limits.max_decompressed_bytes {
            return Err(SentinelError::ArchiveSecurity(format!(
                "total decompressed size exceeded limit ({} bytes): possible decompression bomb",
                limits.max_decompressed_bytes
            )));
        }

        record_file_entry(&clean_path, entry_size, &mut entry, limits, &mut out)?;
    }

    Ok(out)
}

fn inspect_zip(
    archive_path: &Path,
    sha256: String,
    archive_size: u64,
    limits: &ArchiveLimits,
) -> Result<InspectedArchive> {
    let file = File::open(archive_path)?;
    let mut zip = ZipArchive::new(BufReader::new(file))
        .map_err(|e| SentinelError::MalformedArchive(format!("invalid zip/wheel archive: {e}")))?;

    let mut out = InspectedArchive {
        format: ArchiveFormat::Zip,
        sha256,
        archive_size,
        entry_count: zip.len(),
        total_decompressed_bytes: 0,
        files: Vec::new(),
        binary_files: Vec::new(),
        package_json_raw: None,
        pyproject_toml_raw: None,
        setup_py_raw: None,
        wheel_metadata_raw: None,
    };

    if out.entry_count > limits.max_entry_count {
        return Err(SentinelError::ArchiveSecurity(format!(
            "zip entry count ({}) exceeded limit ({})",
            out.entry_count, limits.max_entry_count
        )));
    }

    for idx in 0..zip.len() {
        let mut entry = zip.by_index(idx).map_err(|e| {
            SentinelError::MalformedArchive(format!("failed reading zip entry {idx}: {e}"))
        })?;

        let raw_name = entry.name().to_string();
        let clean_path = validate_archive_entry_path(Path::new(&raw_name))?;

        if entry.is_symlink() {
            return Err(SentinelError::ArchiveSecurity(format!(
                "symlinks are forbidden in untrusted wheel/zip archives: '{clean_path}'"
            )));
        }
        if entry.is_dir() {
            continue;
        }

        let declared_size = entry.size();
        out.total_decompressed_bytes = out.total_decompressed_bytes.saturating_add(declared_size);
        if out.total_decompressed_bytes > limits.max_decompressed_bytes {
            return Err(SentinelError::ArchiveSecurity(format!(
                "zip decompressed size exceeded limit ({} bytes): possible zip bomb",
                limits.max_decompressed_bytes
            )));
        }

        record_file_entry(&clean_path, declared_size, &mut entry, limits, &mut out)?;
    }

    Ok(out)
}

fn record_file_entry<R: Read>(
    clean_path: &str,
    declared_size: u64,
    reader: &mut R,
    limits: &ArchiveLimits,
    out: &mut InspectedArchive,
) -> Result<()> {
    let lower = clean_path.to_ascii_lowercase();
    if NATIVE_BINARY_EXTENSIONS
        .iter()
        .any(|ext| lower.ends_with(ext))
    {
        out.binary_files.push(clean_path.to_string());
        return Ok(());
    }

    let is_manifest = is_special_manifest(&lower);
    let is_text = is_manifest || TEXT_EXTENSIONS.iter().any(|ext| lower.ends_with(ext));
    if !is_text {
        return Ok(());
    }

    let cap = limits.max_file_scan_bytes;
    let mut buf = Vec::with_capacity((declared_size as usize).min(cap));
    let mut limited = reader.take((cap + 1) as u64);
    limited.read_to_end(&mut buf)?;

    if buf.len() > cap && is_manifest {
        return Err(SentinelError::ArchiveSecurity(format!(
            "manifest file '{clean_path}' exceeded max_file_scan_bytes ({cap})"
        )));
    }
    if buf.len() > cap {
        buf.truncate(cap);
    }

    let content = String::from_utf8_lossy(&buf).into_owned();
    let normalized_logical = strip_npm_package_prefix(clean_path);

    if normalized_logical == "package.json" && out.package_json_raw.is_none() {
        out.package_json_raw = Some(content.clone());
    } else if (normalized_logical == "pyproject.toml"
        || normalized_logical.ends_with("/pyproject.toml"))
        && out.pyproject_toml_raw.is_none()
    {
        out.pyproject_toml_raw = Some(content.clone());
    } else if (normalized_logical == "setup.py" || normalized_logical.ends_with("/setup.py"))
        && out.setup_py_raw.is_none()
    {
        out.setup_py_raw = Some(content.clone());
    } else if normalized_logical.ends_with(".dist-info/METADATA")
        && out.wheel_metadata_raw.is_none()
    {
        out.wheel_metadata_raw = Some(content.clone());
    }

    out.files.push(InspectedFile {
        path: clean_path.to_string(),
        size: declared_size,
        content,
    });
    Ok(())
}

fn is_special_manifest(lower_path: &str) -> bool {
    lower_path == "package.json"
        || lower_path.ends_with("/package.json")
        || lower_path == "pyproject.toml"
        || lower_path.ends_with("/pyproject.toml")
        || lower_path == "setup.py"
        || lower_path.ends_with("/setup.py")
        || lower_path.ends_with(".dist-info/metadata")
}

fn strip_npm_package_prefix(path: &str) -> &str {
    path.strip_prefix("package/").unwrap_or(path)
}

/// Validates that an archive entry path is relative, traversal-free, NUL-free, and backslash-free.
pub fn validate_archive_entry_path(raw: &Path) -> Result<String> {
    let raw_str = raw.to_string_lossy();
    if raw_str.contains('\0') || raw_str.contains('\\') {
        return Err(SentinelError::ArchiveSecurity(format!(
            "archive path contains unsafe NUL or backslash character: '{raw_str}'"
        )));
    }
    if raw.is_absolute() || raw_str.starts_with('/') {
        return Err(SentinelError::ArchiveSecurity(format!(
            "archive path must not be absolute: '{raw_str}'"
        )));
    }

    let mut clean_parts: Vec<String> = Vec::new();
    for comp in PathBuf::from(raw_str.as_ref()).components() {
        match comp {
            Component::Normal(seg) => {
                let s = seg.to_string_lossy();
                if s == ".." {
                    return Err(SentinelError::ArchiveSecurity(format!(
                        "archive path traversal detected: '{raw_str}'"
                    )));
                }
                clean_parts.push(s.into_owned());
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(SentinelError::ArchiveSecurity(format!(
                    "archive path traversal detected: '{raw_str}'"
                )));
            }
        }
    }

    if clean_parts.is_empty() {
        return Ok(".".into());
    }
    Ok(clean_parts.join("/"))
}
