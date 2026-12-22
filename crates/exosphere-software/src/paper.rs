// SPDX-License-Identifier: AGPL-3.0-only
//! Paper, from PaperMC's download service ("Fill", version 3). A project lists its
//! Minecraft versions; each version lists builds, each on a channel (STABLE and
//! so on) with the address, size and SHA-256 of its server jar.

use std::collections::HashMap;

use serde::Deserialize;
use serde_json::Value;

use crate::catalog::{
    is_release, plausible_version, version_order, Catalog, Kind, Resolved, Software, Version,
    MAX_JSON,
};
use crate::{Error, Expect, Sum};

#[derive(Deserialize)]
struct Project {
    /// Version groups, each with its versions.
    versions: HashMap<String, Vec<String>>,
}

#[derive(Deserialize)]
struct Build {
    id: u64,
    channel: String,
    downloads: HashMap<String, Download>,
}

#[derive(Deserialize)]
struct Download {
    name: String,
    url: String,
    checksums: Checksums,
    size: u64,
}

#[derive(Deserialize)]
struct Checksums {
    sha256: String,
}

/// The service answers a request it cannot serve with `{"ok": false, "message": ...}`.
fn refused(value: &Value) -> Option<Error> {
    let object = value.as_object()?;
    if object.get("ok").and_then(Value::as_bool) != Some(false) {
        return None;
    }
    let why = object
        .get("message")
        .and_then(Value::as_str)
        .unwrap_or("no reason given");
    Some(Error::Data(format!("PaperMC: {why}")))
}

impl Catalog {
    pub(crate) async fn paper_versions(&self, snapshots: bool) -> Result<Vec<Version>, Error> {
        let url = format!("{}/v3/projects/paper", self.paper_api);
        let value: Value = self.fetcher.get_json(&url, MAX_JSON).await?;
        if let Some(error) = refused(&value) {
            return Err(error);
        }
        let project: Project = serde_json::from_value(value)
            .map_err(|e| Error::Data(format!("PaperMC's list of versions: {e}")))?;
        let mut all: Vec<String> = project.versions.into_values().flatten().collect();
        all.sort_by(|a, b| version_order(b, a));
        all.dedup();
        Ok(all
            .into_iter()
            .filter(|id| snapshots || is_release(id))
            .map(|id| Version {
                kind: if is_release(&id) {
                    Kind::Release
                } else {
                    Kind::Snapshot
                },
                id,
            })
            .collect())
    }

    pub(crate) async fn paper_resolve(&self, version: &str) -> Result<Resolved, Error> {
        if !plausible_version(version) {
            return Err(Error::Data(format!("{version:?} is not a version")));
        }
        let url = format!(
            "{}/v3/projects/paper/versions/{version}/builds",
            self.paper_api
        );
        let value: Value = self.fetcher.get_json(&url, MAX_JSON).await?;
        if let Some(error) = refused(&value) {
            return Err(error);
        }
        let builds: Vec<Build> = serde_json::from_value(value)
            .map_err(|e| Error::Data(format!("PaperMC's builds of {version}: {e}")))?;
        // Newest first; only STABLE builds are used, as PaperMC asks.
        let (id, download) = builds
            .into_iter()
            .filter(|b| b.channel == "STABLE")
            .find_map(|mut b| Some((b.id, b.downloads.remove("server:default")?)))
            .ok_or_else(|| Error::Data(format!("Paper has no stable build for {version} yet")))?;
        Ok(Resolved {
            software: Software::Paper,
            version: version.to_string(),
            file_name: download.name,
            build: Some(id.to_string()),
            url: download.url,
            expect: Expect {
                size: Some(download.size),
                sum: Sum::Sha256(download.checksums.sha256),
            },
            java_major: None,
        })
    }
}
