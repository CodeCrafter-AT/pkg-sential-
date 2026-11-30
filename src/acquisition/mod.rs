use std::{
    fs::{self, File},
    io::Write,
    path::PathBuf,
};

use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use sha1::{Digest as _, Sha1};
use sha2::{Sha256, Sha512};
use tempfile::TempDir;

use crate::{
    archive::{compute_sha256_path, ArchiveFormat},
    config::{ArchiveLimits, Ecosystem, SentinelConfig},
    ecosystems::PackageMetadata,
    errors::{Result, SentinelError},
};

/// Parsed package installation or scan target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackageSpec {
    pub ecosystem: Ecosystem,
    pub name: String,
    pub version: Option<String>,
}

/// Parses `lodash`, `lodash@4.17.21`, `@scope/pkg`, `@scope/pkg@1.0.0`, or `requests==2.32.0`.
pub fn parse_package_spec(input: &str, ecosystem: Ecosystem) -> Result<PackageSpec> {
    let trimmed = input.trim();
    if trimmed.is_empty()
        || trimmed.contains("..")
        || trimmed.contains('\0')
        || trimmed.contains('\\')
    {
        return Err(SentinelError::InvalidPackageSpec(input.to_string()));
    }

    match ecosystem {
        Ecosystem::Npm => {
            if let Some(rest) = trimmed.strip_prefix('@') {
                // Scoped npm package: @scope/name or @scope/name@version
                let Some(slash_idx) = rest.find('/') else {
                    return Err(SentinelError::InvalidPackageSpec(input.to_string()));
                };
                let after_slash = &rest[slash_idx + 1..];
                if after_slash.is_empty() {
                    return Err(SentinelError::InvalidPackageSpec(input.to_string()));
                }
                if let Some(at_idx) = after_slash.find('@') {
                    let pkg_name = format!("@{}", &rest[..slash_idx + 1 + at_idx]);
                    let ver = after_slash[at_idx + 1..].trim();
                    if ver.is_empty() {
                        return Err(SentinelError::InvalidPackageSpec(input.to_string()));
                    }
                    validate_pkg_name(&pkg_name)?;
                    Ok(PackageSpec {
                        ecosystem,
                        name: pkg_name,
                        version: Some(ver.to_string()),
                    })
                } else {
                    validate_pkg_name(trimmed)?;
                    Ok(PackageSpec {
                        ecosystem,
                        name: trimmed.to_string(),
                        version: None,
                    })
                }
            } else if let Some(at_idx) = trimmed.find('@') {
                let name = trimmed[..at_idx].trim();
                let ver = trimmed[at_idx + 1..].trim();
                if name.is_empty() || ver.is_empty() {
                    return Err(SentinelError::InvalidPackageSpec(input.to_string()));
                }
                validate_pkg_name(name)?;
                Ok(PackageSpec {
                    ecosystem,
                    name: name.to_string(),
                    version: Some(ver.to_string()),
                })
            } else {
                validate_pkg_name(trimmed)?;
                Ok(PackageSpec {
                    ecosystem,
                    name: trimmed.to_string(),
                    version: None,
                })
            }
        }
        Ecosystem::Pypi => {
            if let Some((name, ver)) = trimmed.split_once("==") {
                if name.trim().is_empty() || ver.trim().is_empty() {
                    return Err(SentinelError::InvalidPackageSpec(input.to_string()));
                }
                validate_pkg_name(name.trim())?;
                Ok(PackageSpec {
                    ecosystem,
                    name: name.trim().to_string(),
                    version: Some(ver.trim().to_string()),
                })
            } else if let Some((name, ver)) = trimmed.split_once('@') {
                if name.trim().is_empty() || ver.trim().is_empty() {
                    return Err(SentinelError::InvalidPackageSpec(input.to_string()));
                }
                validate_pkg_name(name.trim())?;
                Ok(PackageSpec {
                    ecosystem,
                    name: name.trim().to_string(),
                    version: Some(ver.trim().to_string()),
                })
            } else {
                validate_pkg_name(trimmed)?;
                Ok(PackageSpec {
                    ecosystem,
                    name: trimmed.to_string(),
                    version: None,
                })
            }
        }
    }
}

fn validate_pkg_name(name: &str) -> Result<()> {
    if name.is_empty()
        || name.len() > 214
        || name
            .chars()
            .any(|c| c.is_whitespace() || c == ';' || c == '|' || c == '&' || c == '$')
    {
        return Err(SentinelError::InvalidPackageSpec(name.to_string()));
    }
    Ok(())
}

/// Preserved downloaded package artifact inside an isolated `0700` temporary directory.
pub struct AcquiredArtifact {
    pub _isolated_dir: TempDir,
    pub artifact_path: PathBuf,
    pub format: ArchiveFormat,
    pub sha256: String,
    pub size_bytes: u64,
    pub metadata: PackageMetadata,
}

impl AcquiredArtifact {
    /// Re-computes SHA-256 on disk immediately before installation to prevent TOCTOU swapping.
    pub fn verify_integrity_before_install(&self) -> Result<()> {
        if !self.artifact_path.exists() {
            return Err(SentinelError::IntegrityMismatch {
                expected: self.sha256.clone(),
                actual: "<missing file>".into(),
            });
        }
        let actual = compute_sha256_path(&self.artifact_path)?;
        if actual != self.sha256 {
            return Err(SentinelError::IntegrityMismatch {
                expected: self.sha256.clone(),
                actual,
            });
        }
        Ok(())
    }
}

pub fn build_http_client(config: &SentinelConfig) -> Result<reqwest::Client> {
    let mut builder = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(
            config.registries.request_timeout_secs,
        ))
        .user_agent("pkg-sentinel/0.1.0");

    // Bypass ambient HTTP_PROXY for local test mock registries on loopback.
    let npm_lower = config.registries.npm_registry_url.to_ascii_lowercase();
    let pypi_lower = config.registries.pypi_registry_url.to_ascii_lowercase();
    if npm_lower.contains("127.0.0.1")
        || npm_lower.contains("localhost")
        || pypi_lower.contains("127.0.0.1")
        || pypi_lower.contains("localhost")
    {
        builder = builder.no_proxy();
    }

    builder
        .build()
        .map_err(|e| SentinelError::Acquisition(format!("failed to build HTTP client: {e}")))
}

/// Downloads a package artifact into a `0700` isolated temp directory without executing it,
/// enforces download size limits, and checks registry SHA-256 / SHA-1 / SRI-SHA-512 digests.
pub async fn download_verified_artifact(
    client: &reqwest::Client,
    metadata: PackageMetadata,
    limits: &ArchiveLimits,
) -> Result<AcquiredArtifact> {
    let parsed = reqwest::Url::parse(&metadata.tarball_url).map_err(|e| {
        SentinelError::Acquisition(format!(
            "invalid tarball URL '{}': {e}",
            metadata.tarball_url
        ))
    })?;
    if parsed.scheme() != "http" && parsed.scheme() != "https" {
        return Err(SentinelError::ArchiveSecurity(format!(
            "unsupported tarball scheme '{}'",
            parsed.scheme()
        )));
    }

    let isolated_dir = tempfile::tempdir()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(isolated_dir.path(), fs::Permissions::from_mode(0o700))?;
    }

    let file_name = metadata
        .tarball_url
        .rsplit('/')
        .next()
        .filter(|s| !s.is_empty() && !s.contains(".."))
        .map(|s| {
            s.split('?').next().unwrap_or("artifact").replace(
                |c: char| !(c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_'),
                "_",
            )
        })
        .unwrap_or_else(|| match metadata.archive_format {
            ArchiveFormat::TarGz => "package.tgz".into(),
            ArchiveFormat::Zip => "package.whl".into(),
        });
    let artifact_path = isolated_dir.path().join(file_name);

    let mut resp = client
        .get(parsed)
        .send()
        .await
        .map_err(|e| SentinelError::Acquisition(format!("download failed: {e}")))?;

    if !resp.status().is_success() {
        return Err(SentinelError::Acquisition(format!(
            "registry returned HTTP {} for '{}'",
            resp.status(),
            metadata.tarball_url
        )));
    }

    if let Some(len) = resp.content_length() {
        if len > limits.max_download_bytes {
            return Err(SentinelError::ArchiveSecurity(format!(
                "declared Content-Length ({len} bytes) exceeds max_download_bytes ({})",
                limits.max_download_bytes
            )));
        }
    }

    let mut out_file = File::create(&artifact_path)?;
    let mut sha256_hasher = Sha256::new();
    let mut sha1_hasher = Sha1::new();
    let mut sha512_hasher = Sha512::new();
    let mut total_bytes = 0u64;

    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| SentinelError::Acquisition(format!("stream read error: {e}")))?
    {
        total_bytes = total_bytes.saturating_add(chunk.len() as u64);
        if total_bytes > limits.max_download_bytes {
            return Err(SentinelError::ArchiveSecurity(format!(
                "download stream exceeded max_download_bytes ({})",
                limits.max_download_bytes
            )));
        }
        out_file.write_all(&chunk)?;
        sha256_hasher.update(&chunk);
        sha1_hasher.update(&chunk);
        sha512_hasher.update(&chunk);
    }
    out_file.sync_all()?;

    let actual_sha256 = format!("{:x}", sha256_hasher.finalize());
    let actual_sha1 = format!("{:x}", sha1_hasher.finalize());
    let actual_sha512_b64 = BASE64.encode(sha512_hasher.finalize());

    if let Some(expected) = &metadata.expected_sha256 {
        if !expected.eq_ignore_ascii_case(&actual_sha256) {
            return Err(SentinelError::IntegrityMismatch {
                expected: expected.clone(),
                actual: actual_sha256,
            });
        }
    }
    if let Some(expected) = &metadata.expected_sha1 {
        if !expected.eq_ignore_ascii_case(&actual_sha1) {
            return Err(SentinelError::IntegrityMismatch {
                expected: expected.clone(),
                actual: actual_sha1,
            });
        }
    }
    if let Some(sri) = &metadata.expected_sri {
        if let Some(b64_part) = sri.strip_prefix("sha512-") {
            if b64_part.trim() != actual_sha512_b64 {
                return Err(SentinelError::IntegrityMismatch {
                    expected: sri.clone(),
                    actual: format!("sha512-{actual_sha512_b64}"),
                });
            }
        }
    }

    Ok(AcquiredArtifact {
        _isolated_dir: isolated_dir,
        artifact_path,
        format: metadata.archive_format,
        sha256: actual_sha256,
        size_bytes: total_bytes,
        metadata,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_npm_and_pypi_specs_accurately() {
        let s1 = parse_package_spec("lodash@4.17.21", Ecosystem::Npm).unwrap();
        assert_eq!(s1.name, "lodash");
        assert_eq!(s1.version.as_deref(), Some("4.17.21"));

        let s2 = parse_package_spec("@babel/core@7.26.0", Ecosystem::Npm).unwrap();
        assert_eq!(s2.name, "@babel/core");
        assert_eq!(s2.version.as_deref(), Some("7.26.0"));

        let s3 = parse_package_spec("@types/node", Ecosystem::Npm).unwrap();
        assert_eq!(s3.name, "@types/node");
        assert_eq!(s3.version, None);

        let s4 = parse_package_spec("requests==2.32.3", Ecosystem::Pypi).unwrap();
        assert_eq!(s4.name, "requests");
        assert_eq!(s4.version.as_deref(), Some("2.32.3"));
    }

    #[test]
    fn rejects_unsafe_package_specs() {
        assert!(parse_package_spec("../evil", Ecosystem::Npm).is_err());
        assert!(parse_package_spec("lodash;rm -rf /", Ecosystem::Npm).is_err());
    }
}
