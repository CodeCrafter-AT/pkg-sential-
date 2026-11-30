use std::collections::{BTreeMap, HashSet, VecDeque};

use serde::Deserialize;

use crate::{
    acquisition::PackageSpec,
    archive::ArchiveFormat,
    config::Ecosystem,
    ecosystems::{PackageMetadata, TransitiveNode},
    errors::{Result, SentinelError},
};

#[derive(Debug, Deserialize)]
struct NpmPackument {
    #[serde(rename = "dist-tags", default)]
    dist_tags: BTreeMap<String, String>,
    #[serde(default)]
    versions: BTreeMap<String, NpmVersionDoc>,
    #[serde(default)]
    time: BTreeMap<String, String>,
    #[serde(default)]
    maintainers: Vec<serde_json::Value>,
}

#[derive(Debug, Deserialize)]
struct NpmVersionDoc {
    name: String,
    version: String,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    dependencies: BTreeMap<String, String>,
    #[serde(rename = "optionalDependencies", default)]
    optional_dependencies: BTreeMap<String, String>,
    #[serde(default)]
    scripts: BTreeMap<String, String>,
    dist: NpmDist,
}

#[derive(Debug, Deserialize)]
struct NpmDist {
    tarball: String,
    #[serde(default)]
    shasum: Option<String>,
    #[serde(default)]
    integrity: Option<String>,
}

pub async fn fetch_npm_metadata(
    client: &reqwest::Client,
    registry_url: &str,
    spec: &PackageSpec,
) -> Result<PackageMetadata> {
    let encoded_name = spec.name.replace('/', "%2f");
    let url = format!("{}/{}", registry_url.trim_end_matches('/'), encoded_name);

    let resp = client.get(&url).send().await.map_err(|e| {
        SentinelError::Acquisition(format!(
            "npm registry request failed for '{}': {e}",
            spec.name
        ))
    })?;
    if !resp.status().is_success() {
        return Err(SentinelError::Acquisition(format!(
            "npm registry returned HTTP {} for '{}'",
            resp.status(),
            spec.name
        )));
    }

    let packument: NpmPackument = resp.json().await.map_err(|e| {
        SentinelError::Acquisition(format!(
            "invalid npm packument JSON for '{}': {e}",
            spec.name
        ))
    })?;

    let target_ver = resolve_npm_version(&packument, spec.version.as_deref())?;
    let doc = packument.versions.get(&target_ver).ok_or_else(|| {
        SentinelError::Acquisition(format!(
            "version '{}' not found for npm package '{}'",
            target_ver, spec.name
        ))
    })?;

    Ok(PackageMetadata {
        ecosystem: Ecosystem::Npm,
        name: doc.name.clone(),
        version: doc.version.clone(),
        description: doc.description.clone(),
        tarball_url: doc.dist.tarball.clone(),
        archive_format: ArchiveFormat::TarGz,
        expected_sha256: None,
        expected_sha1: doc.dist.shasum.clone(),
        expected_sri: doc.dist.integrity.clone(),
        dependencies: doc.dependencies.clone(),
        optional_dependencies: doc.optional_dependencies.clone(),
        scripts: doc.scripts.clone(),
        published_at: packument.time.get(&doc.version).cloned(),
        maintainers_count: packument.maintainers.len(),
        is_wheel: false,
    })
}

fn resolve_npm_version(packument: &NpmPackument, requested: Option<&str>) -> Result<String> {
    match requested {
        None | Some("latest") => packument
            .dist_tags
            .get("latest")
            .cloned()
            .or_else(|| packument.versions.keys().next_back().cloned())
            .ok_or_else(|| {
                SentinelError::Acquisition("no versions available in npm packument".into())
            }),
        Some(tag_or_range) => {
            if let Some(tagged) = packument.dist_tags.get(tag_or_range) {
                return Ok(tagged.clone());
            }
            let clean = tag_or_range.trim_start_matches(['^', '~', '=']);
            if packument.versions.contains_key(clean) {
                return Ok(clean.to_string());
            }
            // Match highest version starting with requested prefix (e.g., "4.17" -> "4.17.21").
            if let Some(matched) = packument
                .versions
                .keys()
                .rev()
                .find(|v| v.starts_with(clean))
            {
                return Ok(matched.clone());
            }
            Err(SentinelError::Acquisition(format!(
                "could not resolve npm version '{tag_or_range}'"
            )))
        }
    }
}

pub async fn collect_npm_transitive(
    client: &reqwest::Client,
    registry_url: &str,
    root: &PackageMetadata,
    max_depth: usize,
    max_nodes: usize,
) -> Vec<TransitiveNode> {
    let mut visited = HashSet::new();
    visited.insert(root.name.clone());

    let mut queue: VecDeque<(String, String, usize)> = VecDeque::new();
    for (dep, ver) in root
        .dependencies
        .iter()
        .chain(root.optional_dependencies.iter())
    {
        queue.push_back((dep.clone(), ver.clone(), 1));
    }

    let mut nodes = Vec::new();
    while let Some((name, req_ver, depth)) = queue.pop_front() {
        if nodes.len() >= max_nodes || depth > max_depth {
            break;
        }
        if !visited.insert(name.clone()) {
            continue;
        }

        let spec = PackageSpec {
            ecosystem: Ecosystem::Npm,
            name: name.clone(),
            version: Some(req_ver.clone()),
        };

        match fetch_npm_metadata(client, registry_url, &spec).await {
            Ok(meta) => {
                let child_names: Vec<String> = meta.dependencies.keys().cloned().collect();
                for (c_name, c_ver) in &meta.dependencies {
                    if !visited.contains(c_name) && depth < max_depth {
                        queue.push_back((c_name.clone(), c_ver.clone(), depth + 1));
                    }
                }
                nodes.push(TransitiveNode {
                    name: meta.name,
                    version: meta.version,
                    depth,
                    scripts: meta.scripts,
                    dependencies: child_names,
                    resolved: true,
                    resolution_error: None,
                });
            }
            Err(err) => {
                nodes.push(TransitiveNode {
                    name,
                    version: req_ver,
                    depth,
                    scripts: BTreeMap::new(),
                    dependencies: Vec::new(),
                    resolved: false,
                    resolution_error: Some(err.to_string()),
                });
            }
        }
    }

    nodes
}
