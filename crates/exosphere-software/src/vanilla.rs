// SPDX-License-Identifier: AGPL-3.0-only
//! Mojang's server jar. A manifest lists every version with the address of that
//! version's own description, which names the server jar, its size and its SHA-1.

use serde::Deserialize;
use sha1::{Digest, Sha1};

use crate::catalog::{Catalog, Kind, Resolved, Software, Version, MAX_JSON};
use crate::{Error, Expect, Sum};

#[derive(Deserialize)]
struct Manifest {
    versions: Vec<Entry>,
}

#[derive(Deserialize)]
struct Entry {
    id: String,
    #[serde(rename = "type")]
    kind: String,
    url: String,
    /// The SHA-1 of the description at `url`.
    sha1: Option<String>,
}

#[derive(Deserialize)]
struct Description {
    downloads: Option<Downloads>,
    #[serde(rename = "javaVersion")]
    java_version: Option<JavaVersion>,
}

#[derive(Deserialize)]
struct Downloads {
    server: Option<Artifact>,
}

#[derive(Deserialize)]
struct Artifact {
    sha1: String,
    size: u64,
    url: String,
}

#[derive(Deserialize)]
struct JavaVersion {
    #[serde(rename = "majorVersion")]
    major_version: u32,
}

impl Catalog {
    pub(crate) async fn vanilla_versions(&self, snapshots: bool) -> Result<Vec<Version>, Error> {
        let manifest: Manifest = self
            .fetcher
            .get_json(&self.vanilla_manifest, MAX_JSON)
            .await?;
        Ok(manifest
            .versions
            .into_iter()
            .filter_map(|e| match e.kind.as_str() {
                "release" => Some((e.id, Kind::Release)),
                "snapshot" if snapshots => Some((e.id, Kind::Snapshot)),
                _ => None,
            })
            .map(|(id, kind)| Version { id, kind })
            .collect())
    }

    pub(crate) async fn vanilla_resolve(&self, version: &str) -> Result<Resolved, Error> {
        let manifest: Manifest = self
            .fetcher
            .get_json(&self.vanilla_manifest, MAX_JSON)
            .await?;
        let entry = manifest
            .versions
            .into_iter()
            .find(|e| e.id == version)
            .ok_or_else(|| Error::Data(format!("Mojang has no version {version}")))?;
        let raw = self.fetcher.get_bytes(&entry.url, MAX_JSON).await?;
        if let Some(want) = &entry.sha1 {
            let got: String = Sha1::digest(&raw)
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            if !want.eq_ignore_ascii_case(&got) {
                return Err(Error::Checksum);
            }
        }
        let description: Description = serde_json::from_slice(&raw)
            .map_err(|e| Error::Data(format!("Mojang's description of {version}: {e}")))?;
        let server = description
            .downloads
            .and_then(|d| d.server)
            .ok_or_else(|| Error::Data(format!("Mojang publishes no server for {version}")))?;
        Ok(Resolved {
            software: Software::Vanilla,
            version: entry.id,
            file_name: "server.jar".into(),
            build: None,
            url: server.url,
            expect: Expect {
                size: Some(server.size),
                sum: Sum::Sha1(server.sha1),
            },
            java_major: description.java_version.map(|j| j.major_version),
        })
    }
}
