// SPDX-License-Identifier: AGPL-3.0-only
//! Mojang's Bedrock Dedicated Server for Windows: a zip, only the current
//! version, and no published checksum, so HTTPS to Mojang's host is all that
//! vouches for it.

use std::path::Path;

use exosphere_files::{ExtractLimits, FileLimits, FileRoot};
use serde_json::Value;

use crate::{Catalog, Error, Expect, Installed, Resolved, Software, Sum, MAX_JAR};

pub(crate) const LINKS: &str =
    "https://net-secondary.web.minecraft-services.net/api/v1.0/download/links";
const STAGING: &str = ".bedrock.new";
const ARCHIVE: &str = ".bedrock.download";
/// The owner's files: an update never replaces these once they exist.
const KEPT: [&str; 4] = [
    "worlds",
    "server.properties",
    "allowlist.json",
    "permissions.json",
];

/// `bedrock-server-1.2.3.4.zip` to `1.2.3.4`.
fn version_of(url: &str) -> Option<&str> {
    let v = url
        .rsplit('/')
        .next()?
        .strip_prefix("bedrock-server-")?
        .strip_suffix(".zip")?;
    (!v.is_empty() && v.chars().all(|c| c.is_ascii_digit() || c == '.')).then_some(v)
}

impl Catalog {
    /// Another place to ask for the Bedrock download list, for tests.
    pub fn bedrock_links_at(mut self, url: &str) -> Self {
        self.bedrock_links = url.to_string();
        self
    }

    pub(crate) async fn bedrock_current(&self) -> Result<Resolved, Error> {
        let body: Value = self.fetcher.get_json(&self.bedrock_links, 1 << 20).await?;
        let url = body["result"]["links"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|l| l["downloadType"] == "serverBedrockWindows")
            .and_then(|l| l["downloadUrl"].as_str())
            .ok_or_else(|| Error::Data("no Windows Bedrock server is listed".into()))?;
        let version =
            version_of(url).ok_or_else(|| Error::Data("the file name has no version".into()))?;
        Ok(Resolved {
            software: Software::Bedrock,
            version: version.to_string(),
            file_name: format!("bedrock-server-{version}.zip"),
            build: None,
            url: url.to_string(),
            expect: Expect {
                size: None,
                sum: Sum::Unpublished,
            },
            java_major: None,
        })
    }

    /// Downloads and unpacks into `dir`. The server must not be running.
    pub(crate) async fn install_bedrock(
        &self,
        resolved: &Resolved,
        dir: &Path,
    ) -> Result<Installed, Error> {
        let archive = dir.join(ARCHIVE);
        let got = self
            .fetcher
            .download(&resolved.url, &archive, MAX_JAR, &resolved.expect)
            .await?;
        let folder = dir.to_path_buf();
        let done = tokio::task::spawn_blocking(move || unpack(&folder))
            .await
            .map_err(|e| Error::Io(e.to_string()))
            .and_then(|r| r);
        let _ = tokio::fs::remove_file(&archive).await;
        done?;
        Ok(Installed {
            // The program the panel starts; the sum is of the downloaded zip.
            file: dir.join("bedrock_server.exe"),
            sha256: got.sha256,
            size: got.size,
            previous: None,
        })
    }
}

fn unpack(dir: &Path) -> Result<(), Error> {
    let io = |e: std::io::Error| Error::Io(e.to_string());
    let staging = dir.join(STAGING);
    // Neither call follows a link left at this name.
    if std::fs::symlink_metadata(&staging).is_ok() {
        std::fs::remove_dir_all(&staging)
            .or_else(|_| std::fs::remove_file(&staging))
            .map_err(io)?;
    }
    std::fs::create_dir(&staging).map_err(io)?;
    let result = FileRoot::new(dir.to_path_buf(), FileLimits::default())
        .and_then(|root| root.extract_zip(ARCHIVE, STAGING, ExtractLimits::default()))
        .map_err(|e| Error::Data(format!("the download could not be unpacked: {e}")))
        .and_then(|_| merge(&staging, dir, true).map_err(io));
    let _ = std::fs::remove_dir_all(&staging);
    result
}

/// Moves the new files over the old ones without going through any link.
fn merge(from: &Path, to: &Path, top: bool) -> std::io::Result<()> {
    for entry in std::fs::read_dir(from)? {
        let entry = entry?;
        let target = to.join(entry.file_name());
        let there = std::fs::symlink_metadata(&target).ok();
        let name = entry.file_name();
        if top && there.is_some() && KEPT.iter().any(|k| name.eq_ignore_ascii_case(k)) {
            continue;
        }
        let incoming_dir = entry.file_type()?.is_dir();
        match there {
            Some(m) if m.is_dir() && incoming_dir => merge(&entry.path(), &target, false)?,
            Some(m) => {
                if m.is_dir() {
                    std::fs::remove_dir_all(&target)?;
                } else if incoming_dir || m.file_type().is_symlink() {
                    std::fs::remove_file(&target).or_else(|_| std::fs::remove_dir(&target))?;
                }
                std::fs::rename(entry.path(), &target)?;
            }
            None => std::fs::rename(entry.path(), &target)?,
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_version_comes_from_the_file_name() {
        let url =
            "https://www.minecraft.net/bedrockdedicatedserver/bin-win/bedrock-server-1.26.71.1.zip";
        assert_eq!(version_of(url), Some("1.26.71.1"));
        assert_eq!(version_of("https://x/bedrock-server-..%2F.zip"), None);
    }

    #[test]
    fn an_update_keeps_the_owners_files() {
        let tmp = tempfile::tempdir().unwrap();
        let (new, old) = (tmp.path().join("new"), tmp.path().join("old"));
        for (dir, text) in [(&new, "new"), (&old, "old")] {
            std::fs::create_dir_all(dir.join("worlds")).unwrap();
            std::fs::create_dir_all(dir.join("data")).unwrap();
            for file in [
                "server.properties",
                "bedrock_server.exe",
                "data/a",
                "worlds/w",
            ] {
                std::fs::write(dir.join(file), text).unwrap();
            }
        }
        merge(&new, &old, true).unwrap();
        let read = |f: &str| std::fs::read_to_string(old.join(f)).unwrap();
        assert_eq!(read("server.properties"), "old");
        assert_eq!(read("worlds/w"), "old");
        assert_eq!(read("bedrock_server.exe"), "new");
        assert_eq!(read("data/a"), "new");
    }
}
