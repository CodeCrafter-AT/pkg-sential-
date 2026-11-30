use thiserror::Error;

/// Unified error type for pkg-sentinel acquisition, archive validation, scanning, approval, and installation.
#[derive(Debug, Error)]
pub enum SentinelError {
    #[error("configuration error: {0}")]
    Config(String),

    #[error("invalid package specification '{0}'")]
    InvalidPackageSpec(String),

    #[error("registry acquisition error: {0}")]
    Acquisition(String),

    #[error("archive security violation: {0}")]
    ArchiveSecurity(String),

    #[error("malformed archive: {0}")]
    MalformedArchive(String),

    #[error("artifact integrity mismatch: expected {expected}, actual {actual}")]
    IntegrityMismatch { expected: String, actual: String },

    #[error("policy denied installation: {0}")]
    PolicyDenied(String),

    #[error("installation rejected by user")]
    UserRejected,

    #[error("non-interactive approval required (pass --yes or run interactively)")]
    ApprovalRequired,

    #[error("installation failed (fail-closed): {0}")]
    InstallFailed(String),

    #[error("audit log integrity error: {0}")]
    AuditIntegrity(String),

    #[error("report '{0}' not found")]
    ReportNotFound(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

pub type Result<T> = std::result::Result<T, SentinelError>;
