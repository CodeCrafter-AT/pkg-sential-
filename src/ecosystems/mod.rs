pub mod npm;
pub mod pypi;

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::{
    acquisition::PackageSpec,
    archive::ArchiveFormat,
    config::{Ecosystem, RegistryConfig},
    errors::Result,
};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PackageMetadata {
    pub ecosystem: Ecosystem,
    pub name: String,
    pub version: String,
    pub description: Option<String>,
    pub tarball_url: String,
    pub archive_format: ArchiveFormat,
    pub expected_sha256: Option<String>,
    pub expected_sha1: Option<String>,
    pub expected_sri: Option<String>,
    pub dependencies: BTreeMap<String, String>,
    pub optional_dependencies: BTreeMap<String, String>,
    pub scripts: BTreeMap<String, String>,
    pub published_at: Option<String>,
    pub maintainers_count: usize,
    pub is_wheel: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransitiveNode {
    pub name: String,
    pub version: String,
    pub depth: usize,
    pub scripts: BTreeMap<String, String>,
    pub dependencies: Vec<String>,
    pub resolved: bool,
    pub resolution_error: Option<String>,
}

pub async fn fetch_package_metadata(
    client: &reqwest::Client,
    spec: &PackageSpec,
    registries: &RegistryConfig,
) -> Result<PackageMetadata> {
    match spec.ecosystem {
        Ecosystem::Npm => npm::fetch_npm_metadata(client, &registries.npm_registry_url, spec).await,
        Ecosystem::Pypi => {
            pypi::fetch_pypi_metadata(client, &registries.pypi_registry_url, spec).await
        }
    }
}

pub async fn collect_transitive_metadata(
    client: &reqwest::Client,
    root: &PackageMetadata,
    registries: &RegistryConfig,
) -> Vec<TransitiveNode> {
    match root.ecosystem {
        Ecosystem::Npm => {
            npm::collect_npm_transitive(
                client,
                &registries.npm_registry_url,
                root,
                registries.max_dependency_depth,
                registries.max_dependencies_inspected,
            )
            .await
        }
        Ecosystem::Pypi => {
            pypi::collect_pypi_transitive(
                client,
                &registries.pypi_registry_url,
                root,
                registries.max_dependency_depth,
                registries.max_dependencies_inspected,
            )
            .await
        }
    }
}
