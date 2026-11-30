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
struct PypiResponse {
    info: PypiInfo,
    #[serde(default)]
    urls: Vec<PypiFileEntry>,
}

#[derive(Debug, Deserialize)]
struct PypiInfo {
    name: String,
    version: String,
    #[serde(default)]
    summary: Option<String>,
    #[serde(default)]
    requires_dist: Option<Vec<String>>,
}

#[derive(Debug, Deserialize)]
struct PypiFileEntry {
    packagetype: String,
    url: String,
    #[serde(default)]
    filename: String,
    #[serde(default)]
    digests: PypiDigests,
    #[serde(default)]
    upload_time_iso_8601: Option<String>,
}

#[derive(Debug, Deserialize, Default)]
struct PypiDigests {
    #[serde(default)]
    sha256: Option<String>,
}

pub async fn fetch_pypi_metadata(
    client: &reqwest::Client,
    registry_url: &str,
    spec: &PackageSpec,
) -> Result<PackageMetadata> {
    let base = registry_url.trim_end_matches('/');
    let url = match &spec.version {
        Some(v) => format!("{base}/pypi/{}/{}/json", spec.name, v),
        None => format!("{base}/pypi/{}/json", spec.name),
    };

    let resp = client.get(&url).send().await.map_err(|e| {
        SentinelError::Acquisition(format!(
            "PyPI registry request failed for '{}': {e}",
            spec.name
        ))
    })?;
    if !resp.status().is_success() {
        return Err(SentinelError::Acquisition(format!(
            "PyPI registry returned HTTP {} for '{}'",
            resp.status(),
            spec.name
        )));
    }

    let payload: PypiResponse = resp.json().await.map_err(|e| {
        SentinelError::Acquisition(format!("invalid PyPI JSON for '{}': {e}", spec.name))
    })?;

    // Prefer bdist_wheel (.whl) so static inspection & pip wheel install never run setup.py.
    let chosen = payload
        .urls
        .iter()
        .find(|u| u.packagetype == "bdist_wheel" || u.filename.ends_with(".whl"))
        .or_else(|| {
            payload
                .urls
                .iter()
                .find(|u| u.packagetype == "sdist" || u.filename.ends_with(".tar.gz"))
        })
        .ok_or_else(|| {
            SentinelError::Acquisition(format!(
                "no wheel or sdist archive found for PyPI package '{}'",
                payload.info.name
            ))
        })?;

    let is_wheel = chosen.packagetype == "bdist_wheel" || chosen.filename.ends_with(".whl");
    let archive_format = if is_wheel || chosen.filename.ends_with(".zip") {
        ArchiveFormat::Zip
    } else {
        ArchiveFormat::TarGz
    };

    let deps = parse_requires_dist(payload.info.requires_dist.as_deref().unwrap_or(&[]));

    Ok(PackageMetadata {
        ecosystem: Ecosystem::Pypi,
        name: payload.info.name,
        version: payload.info.version,
        description: payload.info.summary,
        tarball_url: chosen.url.clone(),
        archive_format,
        expected_sha256: chosen.digests.sha256.clone(),
        expected_sha1: None,
        expected_sri: None,
        dependencies: deps,
        optional_dependencies: BTreeMap::new(),
        scripts: BTreeMap::new(),
        published_at: chosen.upload_time_iso_8601.clone(),
        maintainers_count: 1,
        is_wheel,
    })
}

pub fn parse_requires_dist(items: &[String]) -> BTreeMap<String, String> {
    let mut deps = BTreeMap::new();
    for raw in items {
        // Skip optional extras (`; extra == "..."`)
        if raw.contains("extra ==") || raw.contains("extra==") {
            continue;
        }
        let main_part = raw.split(';').next().unwrap_or(raw).trim();
        let name_end = main_part
            .find(['<', '>', '=', '!', '~', '[', ' '])
            .unwrap_or(main_part.len());
        let dep_name = main_part[..name_end].trim();
        let ver_spec = main_part[name_end..].trim();
        if !dep_name.is_empty() {
            deps.insert(
                dep_name.to_string(),
                if ver_spec.is_empty() {
                    "*".to_string()
                } else {
                    ver_spec.to_string()
                },
            );
        }
    }
    deps
}

pub async fn collect_pypi_transitive(
    client: &reqwest::Client,
    registry_url: &str,
    root: &PackageMetadata,
    max_depth: usize,
    max_nodes: usize,
) -> Vec<TransitiveNode> {
    let mut visited = HashSet::new();
    visited.insert(root.name.to_ascii_lowercase());

    let mut queue: VecDeque<(String, String, usize)> = VecDeque::new();
    for (dep, ver) in &root.dependencies {
        queue.push_back((dep.clone(), ver.clone(), 1));
    }

    let mut nodes = Vec::new();
    while let Some((name, req_ver, depth)) = queue.pop_front() {
        if nodes.len() >= max_nodes || depth > max_depth {
            break;
        }
        if !visited.insert(name.to_ascii_lowercase()) {
            continue;
        }

        let spec = PackageSpec {
            ecosystem: Ecosystem::Pypi,
            name: name.clone(),
            version: None,
        };
        match fetch_pypi_metadata(client, registry_url, &spec).await {
            Ok(meta) => {
                let child_names: Vec<String> = meta.dependencies.keys().cloned().collect();
                for (c_name, c_ver) in &meta.dependencies {
                    if !visited.contains(&c_name.to_ascii_lowercase()) && depth < max_depth {
                        queue.push_back((c_name.clone(), c_ver.clone(), depth + 1));
                    }
                }
                nodes.push(TransitiveNode {
                    name: meta.name,
                    version: meta.version,
                    depth,
                    scripts: BTreeMap::new(),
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
