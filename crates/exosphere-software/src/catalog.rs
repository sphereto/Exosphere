// SPDX-License-Identifier: AGPL-3.0-only
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::{Error, Expect, Fetcher};

const VANILLA_MANIFEST: &str = "https://piston-meta.mojang.com/mc/game/version_manifest_v2.json";
const PAPER_API: &str = "https://fill.papermc.io";
/// How long a list of versions is kept before the publisher is asked again.
const CACHE_FOR: Duration = Duration::from_secs(600);
pub(crate) const MAX_JSON: usize = 16 << 20;
/// The largest server jar that will be downloaded.
pub const MAX_JAR: u64 = 512 << 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Software {
    Vanilla,
    Paper,
    Bedrock,
}

impl Software {
    pub const ALL: [Software; 3] = [Software::Vanilla, Software::Paper, Software::Bedrock];

    pub fn id(self) -> &'static str {
        match self {
            Software::Vanilla => "vanilla",
            Software::Paper => "paper",
            Software::Bedrock => "bedrock",
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Software::Vanilla => "Minecraft (Mojang)",
            Software::Paper => "Paper",
            Software::Bedrock => "Bedrock Dedicated Server",
        }
    }

    pub fn parse(id: &str) -> Option<Software> {
        Software::ALL.into_iter().find(|s| s.id() == id)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Release,
    /// A snapshot or pre-release.
    Snapshot,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Version {
    pub id: String,
    pub kind: Kind,
}

/// A version found, ready to be installed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Resolved {
    pub software: Software,
    pub version: String,
    /// The publisher's own name for the file.
    pub file_name: String,
    /// Paper's build number.
    pub build: Option<String>,
    pub(crate) url: String,
    pub expect: Expect,
    /// The Java the publisher says this version needs, when it says.
    pub java_major: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Installed {
    pub file: PathBuf,
    pub size: u64,
    pub sha256: String,
    /// The file this one replaced, kept beside it.
    pub previous: Option<PathBuf>,
}

/// Version lists, by software and whether snapshots are in them, with when each
/// was fetched.
type Cache = HashMap<(Software, bool), (Instant, Vec<Version>)>;

pub struct Catalog {
    pub(crate) fetcher: Fetcher,
    pub(crate) vanilla_manifest: String,
    pub(crate) paper_api: String,
    pub(crate) bedrock_links: String,
    cache: Mutex<Cache>,
}

impl Catalog {
    /// The real publishers. `user_agent` names this software and says how to
    /// reach its maker: PaperMC refuses requests without one.
    pub fn new(user_agent: &str) -> Self {
        Self::with(
            Fetcher::new(
                user_agent,
                &[
                    ".mojang.com",
                    ".papermc.io",
                    ".minecraft.net",
                    ".minecraft-services.net",
                ],
            ),
            VANILLA_MANIFEST,
            PAPER_API,
        )
    }

    /// Other places to ask, for tests.
    pub fn with(fetcher: Fetcher, vanilla_manifest: &str, paper_api: &str) -> Self {
        Self {
            fetcher,
            vanilla_manifest: vanilla_manifest.to_string(),
            bedrock_links: crate::bedrock::LINKS.to_string(),
            paper_api: paper_api.trim_end_matches('/').to_string(),
            cache: Mutex::new(HashMap::new()),
        }
    }

    /// The versions available, newest first. Snapshots only when asked for.
    pub async fn versions(
        &self,
        software: Software,
        include_snapshots: bool,
    ) -> Result<Vec<Version>, Error> {
        let key = (software, include_snapshots);
        {
            let cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
            if let Some((when, list)) = cache.get(&key) {
                if when.elapsed() < CACHE_FOR {
                    return Ok(list.clone());
                }
            }
        }
        let list = match software {
            Software::Vanilla => self.vanilla_versions(include_snapshots).await?,
            Software::Paper => self.paper_versions(include_snapshots).await?,
            // Mojang lists only the current one.
            Software::Bedrock => vec![Version {
                id: self.bedrock_current().await?.version,
                kind: Kind::Release,
            }],
        };
        let mut cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        cache.insert(key, (Instant::now(), list.clone()));
        Ok(list)
    }

    /// Finds `version`, and the file that is its server.
    pub async fn resolve(&self, software: Software, version: &str) -> Result<Resolved, Error> {
        match software {
            Software::Bedrock => {
                let current = self.bedrock_current().await?;
                if current.version == version {
                    Ok(current)
                } else {
                    Err(Error::Data(format!(
                        "only {} is offered now",
                        current.version
                    )))
                }
            }
            Software::Vanilla => self.vanilla_resolve(version).await,
            Software::Paper => self.paper_resolve(version).await,
        }
    }

    /// Downloads what `resolved` names into `dir` as `file_name`. The download
    /// is checked first; a file already there is kept as `<file_name>.previous`.
    pub async fn install(
        &self,
        resolved: &Resolved,
        dir: &Path,
        file_name: &str,
    ) -> Result<Installed, Error> {
        if file_name.is_empty() || file_name.contains(['/', '\\']) {
            return Err(Error::Io(format!("{file_name:?} is not a file name")));
        }
        if resolved.software == Software::Bedrock {
            return self.install_bedrock(resolved, dir).await;
        }
        let io = |what: &str, e: std::io::Error| Error::Io(format!("{what}: {e}"));
        let (dest, partial) = (
            dir.join(file_name),
            dir.join(format!(".{file_name}.download")),
        );
        let got = self
            .fetcher
            .download(&resolved.url, &partial, MAX_JAR, &resolved.expect)
            .await?;
        let previous = dir.join(format!("{file_name}.previous"));
        let mut kept = None;
        if tokio::fs::try_exists(&dest).await.unwrap_or(false) {
            if let Err(e) = tokio::fs::rename(&dest, &previous).await {
                let _ = tokio::fs::remove_file(&partial).await;
                return Err(io("the old file could not be kept", e));
            }
            kept = Some(previous.clone());
        }
        if let Err(e) = tokio::fs::rename(&partial, &dest).await {
            if kept.is_some() {
                let _ = tokio::fs::rename(&previous, &dest).await;
            }
            let _ = tokio::fs::remove_file(&partial).await;
            return Err(io("the new file could not be put in place", e));
        }
        Ok(Installed {
            file: dest,
            size: got.size,
            sha256: got.sha256,
            previous: kept,
        })
    }
}

/// Orders version names, newest last: `1.21.4` after `1.21.3` and `1.9`, a
/// pre-release (`1.21.5-pre1`) before its release.
pub(crate) fn version_order(a: &str, b: &str) -> std::cmp::Ordering {
    fn key(id: &str) -> (Vec<u64>, bool) {
        let (core, pre) = id
            .split_once('-')
            .map_or((id, false), |(core, _)| (core, true));
        let numbers = core
            .split('.')
            .map(|p| p.parse::<u64>().unwrap_or(0))
            .collect();
        (numbers, !pre)
    }
    let ((mut x, release_x), (mut y, release_y)) = (key(a), key(b));
    let len = x.len().max(y.len());
    x.resize(len, 0);
    y.resize(len, 0);
    x.cmp(&y).then(release_x.cmp(&release_y))
}

/// Whether a version name is a plain release such as `1.21.4`.
pub(crate) fn is_release(id: &str) -> bool {
    !id.is_empty() && id.chars().all(|c| c.is_ascii_digit() || c == '.')
}

/// A version name safe to put in an address.
pub(crate) fn plausible_version(id: &str) -> bool {
    (1..=40).contains(&id.len())
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '+'))
}
