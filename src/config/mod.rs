use std::{
    fs,
    path::{Path, PathBuf},
};

use serde::{Deserialize, Serialize};

use crate::errors::{Result, SentinelError};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Ecosystem {
    #[default]
    Npm,
    Pypi,
}

impl std::fmt::Display for Ecosystem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Npm => f.write_str("npm"),
            Self::Pypi => f.write_str("pypi"),
        }
    }
}

impl std::str::FromStr for Ecosystem {
    type Err = SentinelError;

    fn from_str(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "npm" => Ok(Self::Npm),
            "pypi" | "pip" | "python" => Ok(Self::Pypi),
            other => Err(SentinelError::Config(format!(
                "unsupported ecosystem '{other}' (expected 'npm' or 'pypi')"
            ))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RiskLevel {
    Low,
    Moderate,
    Elevated,
    High,
    Critical,
}

impl std::fmt::Display for RiskLevel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = match self {
            Self::Low => "LOW",
            Self::Moderate => "MODERATE",
            Self::Elevated => "ELEVATED",
            Self::High => "HIGH",
            Self::Critical => "CRITICAL",
        };
        f.write_str(s)
    }
}

impl std::str::FromStr for RiskLevel {
    type Err = SentinelError;

    fn from_str(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "low" => Ok(Self::Low),
            "moderate" => Ok(Self::Moderate),
            "elevated" => Ok(Self::Elevated),
            "high" => Ok(Self::High),
            "critical" => Ok(Self::Critical),
            other => Err(SentinelError::Config(format!(
                "invalid risk level '{other}' (expected low|moderate|elevated|high|critical)"
            ))),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct RiskThresholds {
    pub moderate_min: u8,
    pub elevated_min: u8,
    pub high_min: u8,
    pub critical_min: u8,
}

impl Default for RiskThresholds {
    fn default() -> Self {
        Self {
            moderate_min: 20,
            elevated_min: 40,
            high_min: 60,
            critical_min: 80,
        }
    }
}

impl RiskThresholds {
    pub fn classify(&self, score: u8) -> RiskLevel {
        if score >= self.critical_min {
            RiskLevel::Critical
        } else if score >= self.high_min {
            RiskLevel::High
        } else if score >= self.elevated_min {
            RiskLevel::Elevated
        } else if score >= self.moderate_min {
            RiskLevel::Moderate
        } else {
            RiskLevel::Low
        }
    }

    pub fn validate(&self) -> Result<()> {
        if !(self.moderate_min <= self.elevated_min
            && self.elevated_min <= self.high_min
            && self.high_min <= self.critical_min
            && self.critical_min <= 100)
        {
            return Err(SentinelError::Config(
                "risk thresholds must satisfy moderate <= elevated <= high <= critical <= 100"
                    .into(),
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ArchiveLimits {
    pub max_download_bytes: u64,
    pub max_decompressed_bytes: u64,
    pub max_entry_count: usize,
    pub max_file_scan_bytes: usize,
}

impl Default for ArchiveLimits {
    fn default() -> Self {
        Self {
            max_download_bytes: 50 * 1024 * 1024,
            max_decompressed_bytes: 150 * 1024 * 1024,
            max_entry_count: 10_000,
            max_file_scan_bytes: 2 * 1024 * 1024,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct PolicyConfig {
    /// Automatically deny packages at or above this risk level.
    pub deny_at_or_above: RiskLevel,
    /// Maximum risk level allowed for non-interactive `--yes` installs.
    pub non_interactive_max_risk: RiskLevel,
    /// Block installation if confirmed malicious intelligence indicators are present.
    pub block_confirmed_malicious: bool,
    /// Strict mode blocks unresolved transitive verification and critical findings.
    pub strict: bool,
    /// Explicit policy opt-in to run npm lifecycle scripts AFTER approval (default: false).
    pub allow_lifecycle_scripts_after_approval: bool,
}

impl Default for PolicyConfig {
    fn default() -> Self {
        Self {
            deny_at_or_above: RiskLevel::Critical,
            non_interactive_max_risk: RiskLevel::Moderate,
            block_confirmed_malicious: true,
            strict: false,
            allow_lifecycle_scripts_after_approval: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct RegistryConfig {
    pub npm_registry_url: String,
    pub pypi_registry_url: String,
    pub request_timeout_secs: u64,
    pub max_dependency_depth: usize,
    pub max_dependencies_inspected: usize,
}

impl Default for RegistryConfig {
    fn default() -> Self {
        Self {
            npm_registry_url: "https://registry.npmjs.org".into(),
            pypi_registry_url: "https://pypi.org".into(),
            request_timeout_secs: 30,
            max_dependency_depth: 3,
            max_dependencies_inspected: 40,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct SentinelConfig {
    pub thresholds: RiskThresholds,
    pub archive_limits: ArchiveLimits,
    pub policy: PolicyConfig,
    pub registries: RegistryConfig,
    pub data_dir: PathBuf,
}

impl Default for SentinelConfig {
    fn default() -> Self {
        let base_dir = std::env::var_os("HOME")
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir)
            .join(".local")
            .join("share")
            .join("pkg-sentinel");
        Self {
            thresholds: RiskThresholds::default(),
            archive_limits: ArchiveLimits::default(),
            policy: PolicyConfig::default(),
            registries: RegistryConfig::default(),
            data_dir: base_dir,
        }
    }
}

impl SentinelConfig {
    pub fn load_or_default(explicit_path: Option<&Path>) -> Result<Self> {
        if let Some(p) = explicit_path {
            return Self::from_toml_file(p);
        }
        let default_cfg = Self::default().config_file_path();
        if default_cfg.exists() {
            return Self::from_toml_file(&default_cfg);
        }
        let cfg = Self::default();
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn from_toml_file(path: &Path) -> Result<Self> {
        let raw = fs::read_to_string(path).map_err(|e| {
            SentinelError::Config(format!("failed reading config '{}': {e}", path.display()))
        })?;
        let cfg: Self = toml::from_str(&raw)
            .map_err(|e| SentinelError::Config(format!("invalid TOML config: {e}")))?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<()> {
        self.thresholds.validate()?;
        if self.archive_limits.max_download_bytes < 1024 {
            return Err(SentinelError::Config(
                "max_download_bytes must be >= 1024".into(),
            ));
        }
        if self.archive_limits.max_decompressed_bytes < self.archive_limits.max_download_bytes {
            return Err(SentinelError::Config(
                "max_decompressed_bytes must be >= max_download_bytes".into(),
            ));
        }
        if self.archive_limits.max_entry_count == 0 {
            return Err(SentinelError::Config("max_entry_count must be > 0".into()));
        }
        if self.registries.request_timeout_secs == 0 {
            return Err(SentinelError::Config(
                "request_timeout_secs must be > 0".into(),
            ));
        }
        Ok(())
    }

    pub fn audit_log_path(&self) -> PathBuf {
        self.data_dir.join("audit.jsonl")
    }

    pub fn reports_dir(&self) -> PathBuf {
        self.data_dir.join("reports")
    }

    pub fn config_file_path(&self) -> PathBuf {
        self.data_dir.join("config.toml")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_is_valid_and_classifies_scores() {
        let cfg = SentinelConfig::default();
        assert!(cfg.validate().is_ok());
        assert_eq!(cfg.thresholds.classify(5), RiskLevel::Low);
        assert_eq!(cfg.thresholds.classify(25), RiskLevel::Moderate);
        assert_eq!(cfg.thresholds.classify(45), RiskLevel::Elevated);
        assert_eq!(cfg.thresholds.classify(65), RiskLevel::High);
        assert_eq!(cfg.thresholds.classify(85), RiskLevel::Critical);
    }
}
