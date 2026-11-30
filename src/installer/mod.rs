use std::{path::Path, process::Command};

use crate::{
    acquisition::AcquiredArtifact,
    config::{Ecosystem, PolicyConfig},
    errors::{Result, SentinelError},
};

#[derive(Debug, Clone)]
pub struct InstallExecutionSummary {
    pub command_display: String,
    pub scripts_ignored: bool,
    pub stdout: String,
    pub stderr: String,
}

/// Fail-closed controlled installation engine.
///
/// Security guarantees:
/// 1. Re-verifies artifact SHA-256 on disk immediately before invoking the package manager (TOCTOU guard).
/// 2. Installs the exact local `.tgz` / `.whl` file rather than re-resolving by package name.
/// 3. Disables lifecycle script execution (`--ignore-scripts`) by default on npm.
/// 4. Refuses automatic PyPI source-distribution (`sdist`) installs that would execute `setup.py`.
pub fn install_verified_artifact(
    artifact: &AcquiredArtifact,
    target_dir: &Path,
    policy: &PolicyConfig,
    allow_unverified_transitive: bool,
) -> Result<InstallExecutionSummary> {
    // Critical TOCTOU verification immediately prior to package-manager execution.
    artifact.verify_integrity_before_install()?;

    match artifact.metadata.ecosystem {
        Ecosystem::Npm => {
            install_npm_tarball(artifact, target_dir, policy, allow_unverified_transitive)
        }
        Ecosystem::Pypi => install_pypi_wheel(artifact, target_dir),
    }
}

fn install_npm_tarball(
    artifact: &AcquiredArtifact,
    target_dir: &Path,
    policy: &PolicyConfig,
    allow_unverified_transitive: bool,
) -> Result<InstallExecutionSummary> {
    let has_runtime_deps = !artifact.metadata.dependencies.is_empty()
        || !artifact.metadata.optional_dependencies.is_empty();

    if policy.strict && has_runtime_deps && !allow_unverified_transitive {
        return Err(SentinelError::PolicyDenied(
            "strict mode refuses npm installation when package declares transitive dependencies that npm would fetch outside the single verified tarball".into(),
        ));
    }

    // Re-verify immediately before spawn.
    artifact.verify_integrity_before_install()?;

    let mut cmd = Command::new("npm");
    cmd.current_dir(target_dir);
    cmd.arg("install");

    let scripts_ignored = !policy.allow_lifecycle_scripts_after_approval;
    if scripts_ignored {
        cmd.arg("--ignore-scripts");
    }

    // If package has no transitive dependencies, pass --offline so npm cannot contact the registry.
    if !has_runtime_deps {
        cmd.arg("--offline");
    }

    cmd.arg("--no-audit").arg("--no-fund");
    cmd.arg(&artifact.artifact_path);

    let command_display = format!(
        "npm install {} --no-audit --no-fund {}",
        if scripts_ignored {
            "--ignore-scripts"
        } else {
            "(scripts-enabled-by-policy)"
        },
        artifact.artifact_path.display()
    );

    let output = cmd
        .output()
        .map_err(|e| SentinelError::InstallFailed(format!("failed to launch npm CLI: {e}")))?;

    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();

    if !output.status.success() {
        return Err(SentinelError::InstallFailed(format!(
            "npm install exited with {}: {}",
            output.status, stderr
        )));
    }

    Ok(InstallExecutionSummary {
        command_display,
        scripts_ignored,
        stdout,
        stderr,
    })
}

fn install_pypi_wheel(
    artifact: &AcquiredArtifact,
    target_dir: &Path,
) -> Result<InstallExecutionSummary> {
    if !artifact.metadata.is_wheel {
        return Err(SentinelError::InstallFailed(
            "refusing automatic pip install of source distribution (.tar.gz/.zip sdist) because pip may execute setup.py; obtain a verified .whl wheel instead".into(),
        ));
    }

    artifact.verify_integrity_before_install()?;

    let mut cmd = Command::new("python3");
    cmd.current_dir(target_dir)
        .arg("-m")
        .arg("pip")
        .arg("install")
        .arg("--no-deps")
        .arg("--no-index")
        .arg(&artifact.artifact_path);

    let command_display = format!(
        "python3 -m pip install --no-deps --no-index {}",
        artifact.artifact_path.display()
    );

    let output = cmd.output().map_err(|e| {
        SentinelError::InstallFailed(format!("failed to launch python3 -m pip: {e}"))
    })?;

    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();

    if !output.status.success() {
        return Err(SentinelError::InstallFailed(format!(
            "pip install exited with {}: {}",
            output.status, stderr
        )));
    }

    Ok(InstallExecutionSummary {
        command_display,
        scripts_ignored: true,
        stdout,
        stderr,
    })
}
