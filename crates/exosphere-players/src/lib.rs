// SPDX-License-Identifier: AGPL-3.0-only
//! Reading and editing Minecraft player-list files.
//!
//! Everything here is a pure function: bytes in, bytes out. There is no file
//! access, no HTTP and no database; the caller reads the file, calls one of
//! these functions and writes the returned bytes back.
//!
//! Java lists: `whitelist.json`, `ops.json`, `banned-players.json`,
//! `banned-ips.json`. Bedrock lists: `allowlist.json`, `permissions.json`.
//!
//! **Out of scope: turning a player name into a Mojang UUID.** That needs the
//! network. Callers pass the UUID themselves, or call [`offline_uuid`] for a
//! server running in offline mode.
//!
//! Input is untrusted: files over 5 MiB or with more than 50,000 entries are
//! [`PlayersError::Malformed`]; hostile input never panics. Strings read from
//! a file are returned as they are stored (they may hold control characters
//! written by other tools), so the UI must escape them when displaying.

mod json;
mod validate;

use json::Json;
use thiserror::Error;

/// Largest file accepted, in bytes (also the largest file produced).
pub const MAX_BYTES: usize = 5 * 1024 * 1024;
/// Largest number of entries accepted (also the largest list produced).
pub const MAX_ENTRIES: usize = 50_000;

/// A Java Edition player-list file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum JavaList {
    Whitelist,
    Ops,
    BannedPlayers,
    BannedIps,
}

/// A Bedrock Edition player-list file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BedrockList {
    Allowlist,
    Permissions,
}

impl JavaList {
    /// The file name inside the server directory.
    pub fn file_name(self) -> &'static str {
        match self {
            JavaList::Whitelist => "whitelist.json",
            JavaList::Ops => "ops.json",
            JavaList::BannedPlayers => "banned-players.json",
            JavaList::BannedIps => "banned-ips.json",
        }
    }
}

impl BedrockList {
    /// The file name inside the server directory.
    pub fn file_name(self) -> &'static str {
        match self {
            BedrockList::Allowlist => "allowlist.json",
            BedrockList::Permissions => "permissions.json",
        }
    }
}

/// One entry of a player list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Player {
    /// Player name. For `banned-ips.json` this is the IP address. For Bedrock
    /// `permissions.json` (which stores no name) see [`parse_bedrock`].
    pub name: String,
    /// Java UUID with dashes, or Bedrock XUID.
    pub id: Option<String>,
    pub detail: PlayerDetail,
}

/// The list-specific part of an entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlayerDetail {
    /// Whitelist and allowlist.
    None,
    /// ops.json; `level` is 1 to 4.
    Op {
        level: u8,
        bypasses_player_limit: bool,
    },
    /// banned-players.json and banned-ips.json.
    Ban {
        created: String,
        source: String,
        expires: String,
        reason: String,
    },
    /// permissions.json: `visitor`, `member` or `operator`.
    BedrockPermission { permission: String },
}

/// Errors. The messages are fixed text and safe to show to a user; they never
/// repeat the input.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PlayersError {
    /// The entry you tried to add or the value you passed is not allowed.
    #[error("{0}")]
    Invalid(String),
    /// The entry is already in the list.
    #[error("that entry is already in the list")]
    Duplicate,
    /// The entry is not in the list.
    #[error("that entry is not in the list")]
    NotFound,
    /// The file is not a valid list (bad JSON, wrong shape, too big).
    #[error("the player list file is not valid")]
    Malformed,
}

fn invalid<T>(msg: &str) -> Result<T, PlayersError> {
    Err(PlayersError::Invalid(msg.to_string()))
}

// ---------------------------------------------------------------- Java ----

/// Reads a Java list file. Empty input is an empty list.
pub fn parse_java(list: JavaList, bytes: &[u8]) -> Result<Vec<Player>, PlayersError> {
    let entries = json::read_entries(bytes)?;
    entries.iter().map(|e| java_player(list, e)).collect()
}

/// Adds an entry and returns the new file content.
pub fn add_java(list: JavaList, bytes: &[u8], p: &Player) -> Result<Vec<u8>, PlayersError> {
    let mut entries = java_entries(list, bytes)?;
    let (entry, key) = java_entry(list, p)?;
    if entries.iter().any(|e| java_same(list, e, &key)) {
        return Err(PlayersError::Duplicate);
    }
    entries.push(entry);
    json::write_entries(&entries)
}

/// Removes the entry with this name (the IP address for `banned-ips.json`;
/// names compare case-insensitively) and returns the new file content.
pub fn remove_java(list: JavaList, bytes: &[u8], name: &str) -> Result<Vec<u8>, PlayersError> {
    let mut entries = java_entries(list, bytes)?;
    let before = entries.len();
    entries.retain(|e| !java_same_name(list, e, name));
    if entries.len() == before {
        return Err(PlayersError::NotFound);
    }
    json::write_entries(&entries)
}

/// Reads the file and checks every entry has the shape this list needs, so
/// edits never run on a file that `parse_java` would reject.
fn java_entries(list: JavaList, bytes: &[u8]) -> Result<Vec<Json>, PlayersError> {
    let entries = json::read_entries(bytes)?;
    for e in &entries {
        java_player(list, e)?;
    }
    Ok(entries)
}

fn bedrock_entries(list: BedrockList, bytes: &[u8]) -> Result<Vec<Json>, PlayersError> {
    let entries = json::read_entries(bytes)?;
    for e in &entries {
        bedrock_player(list, e)?;
    }
    Ok(entries)
}

/// What identifies an entry when looking for duplicates.
struct JavaKey {
    name: String,
    uuid: Option<String>,
}

fn name_key(list: JavaList) -> &'static str {
    match list {
        JavaList::BannedIps => "ip",
        _ => "name",
    }
}

fn java_same_name(list: JavaList, entry: &Json, name: &str) -> bool {
    let Some(existing) = entry.get(name_key(list)).and_then(Json::as_str) else {
        return false;
    };
    if list == JavaList::BannedIps {
        return validate::same_ip(existing, name);
    }
    validate::same_name(existing, name)
}

fn java_same(list: JavaList, entry: &Json, key: &JavaKey) -> bool {
    if java_same_name(list, entry, &key.name) {
        return true;
    }
    match (&key.uuid, entry.get("uuid").and_then(Json::as_str)) {
        (Some(new), Some(old)) => validate::java_uuid(old).is_ok_and(|old| &old == new),
        _ => false,
    }
}

fn str_field(entry: &Json, key: &str) -> Result<String, PlayersError> {
    match entry.get(key) {
        None => Ok(String::new()),
        Some(Json::Str(s)) => Ok(s.clone()),
        Some(_) => Err(PlayersError::Malformed),
    }
}

fn java_player(list: JavaList, e: &Json) -> Result<Player, PlayersError> {
    let name = match e.get(name_key(list)) {
        Some(Json::Str(s)) => s.clone(),
        _ => return Err(PlayersError::Malformed),
    };
    let id = match e.get("uuid") {
        None => None,
        Some(Json::Str(s)) => Some(s.clone()),
        Some(_) => return Err(PlayersError::Malformed),
    };
    let detail = match list {
        JavaList::Whitelist => PlayerDetail::None,
        JavaList::Ops => {
            let level = match e.get("level") {
                Some(Json::Num(n)) => n
                    .as_u64()
                    .and_then(|v| u8::try_from(v).ok())
                    .ok_or(PlayersError::Malformed)?,
                _ => return Err(PlayersError::Malformed),
            };
            let bypasses_player_limit = match e.get("bypassesPlayerLimit") {
                None => false,
                Some(Json::Bool(b)) => *b,
                Some(_) => return Err(PlayersError::Malformed),
            };
            PlayerDetail::Op {
                level,
                bypasses_player_limit,
            }
        }
        JavaList::BannedPlayers | JavaList::BannedIps => PlayerDetail::Ban {
            created: str_field(e, "created")?,
            source: str_field(e, "source")?,
            expires: str_field(e, "expires")?,
            reason: str_field(e, "reason")?,
        },
    };
    Ok(Player { name, id, detail })
}

fn java_entry(list: JavaList, p: &Player) -> Result<(Json, JavaKey), PlayersError> {
    let mut fields: Vec<(String, Json)> = Vec::new();
    let mut uuid = None;
    let name;
    if list == JavaList::BannedIps {
        if p.id.is_some() {
            return invalid("an IP ban has no UUID");
        }
        name = validate::ip_for_file(&p.name)?;
        fields.push(("ip".into(), Json::Str(name.clone())));
    } else {
        validate::java_name(&p.name)?;
        let Some(raw) = &p.id else {
            return invalid("a UUID is required");
        };
        let id = validate::java_uuid(raw)?;
        name = p.name.clone();
        fields.push(("uuid".into(), Json::Str(id.clone())));
        fields.push(("name".into(), Json::Str(name.clone())));
        uuid = Some(id);
    }
    match (list, &p.detail) {
        (JavaList::Whitelist, PlayerDetail::None) => {}
        (
            JavaList::Ops,
            PlayerDetail::Op {
                level,
                bypasses_player_limit,
            },
        ) => {
            if !(1..=4).contains(level) {
                return invalid("the operator level must be 1 to 4");
            }
            fields.push(("level".into(), Json::Num((*level).into())));
            fields.push((
                "bypassesPlayerLimit".into(),
                Json::Bool(*bypasses_player_limit),
            ));
        }
        (
            JavaList::BannedPlayers | JavaList::BannedIps,
            PlayerDetail::Ban {
                created,
                source,
                expires,
                reason,
            },
        ) => {
            validate::ban_fields(created, source, expires, reason)?;
            fields.push(("created".into(), Json::Str(created.clone())));
            fields.push(("source".into(), Json::Str(source.clone())));
            fields.push(("expires".into(), Json::Str(expires.clone())));
            fields.push(("reason".into(), Json::Str(reason.clone())));
        }
        _ => return invalid("the entry details do not fit this list"),
    }
    Ok((Json::Obj(fields), JavaKey { name, uuid }))
}

/// The UUID an offline-mode Java server gives a player: the version-3 MD5
/// UUID of `OfflinePlayer:<name>`, dashed and lowercase. The name is used
/// exactly as given (the server is case-sensitive here).
pub fn offline_uuid(name: &str) -> String {
    let mut b = md5::compute(format!("OfflinePlayer:{name}").as_bytes()).0;
    b[6] = (b[6] & 0x0f) | 0x30;
    b[8] = (b[8] & 0x3f) | 0x80;
    let hex: String = b.iter().map(|x| format!("{x:02x}")).collect();
    format!(
        "{}-{}-{}-{}-{}",
        &hex[0..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..32]
    )
}

// ------------------------------------------------------------- Bedrock ----

/// Reads a Bedrock list file. Empty input is an empty list.
///
/// `permissions.json` stores only a permission and an XUID. For those entries
/// `name` is the entry's `name` key if some other tool wrote one, otherwise
/// the XUID itself.
pub fn parse_bedrock(list: BedrockList, bytes: &[u8]) -> Result<Vec<Player>, PlayersError> {
    let entries = json::read_entries(bytes)?;
    entries.iter().map(|e| bedrock_player(list, e)).collect()
}

/// Adds an entry and returns the new file content.
///
/// Allowlist: `name` is required, `id` (XUID) optional; new entries get
/// `ignoresPlayerLimit: false`. Permissions: `id` (XUID) and a permission are
/// required; `name` is not stored in the file and is only checked for
/// validity when not empty.
pub fn add_bedrock(list: BedrockList, bytes: &[u8], p: &Player) -> Result<Vec<u8>, PlayersError> {
    let mut entries = bedrock_entries(list, bytes)?;
    let mut fields: Vec<(String, Json)> = Vec::new();
    let xuid = match &p.id {
        Some(x) => {
            validate::xuid(x)?;
            Some(x.clone())
        }
        None => None,
    };
    match (list, &p.detail) {
        (BedrockList::Allowlist, PlayerDetail::None) => {
            validate::bedrock_name(&p.name)?;
            if entries.iter().any(|e| {
                bedrock_same_name(list, e, &p.name)
                    || xuid
                        .as_deref()
                        .is_some_and(|x| e.get("xuid").and_then(Json::as_str) == Some(x))
            }) {
                return Err(PlayersError::Duplicate);
            }
            fields.push(("ignoresPlayerLimit".into(), Json::Bool(false)));
            fields.push(("name".into(), Json::Str(p.name.clone())));
            if let Some(x) = xuid {
                fields.push(("xuid".into(), Json::Str(x)));
            }
        }
        (BedrockList::Permissions, PlayerDetail::BedrockPermission { permission }) => {
            validate::permission(permission)?;
            if !p.name.is_empty() {
                validate::bedrock_name(&p.name)?;
            }
            let Some(x) = xuid else {
                return invalid("an XUID is required");
            };
            if entries
                .iter()
                .any(|e| e.get("xuid").and_then(Json::as_str) == Some(x.as_str()))
            {
                return Err(PlayersError::Duplicate);
            }
            fields.push(("permission".into(), Json::Str(permission.clone())));
            fields.push(("xuid".into(), Json::Str(x)));
        }
        _ => return invalid("the entry details do not fit this list"),
    }
    entries.push(Json::Obj(fields));
    json::write_entries(&entries)
}

/// Removes the entry with this name (case-insensitive). For
/// `permissions.json` the name is matched against the XUID, or against a
/// `name` key if the entry has one.
pub fn remove_bedrock(
    list: BedrockList,
    bytes: &[u8],
    name: &str,
) -> Result<Vec<u8>, PlayersError> {
    let mut entries = bedrock_entries(list, bytes)?;
    let before = entries.len();
    entries.retain(|e| !bedrock_same_name(list, e, name));
    if entries.len() == before {
        return Err(PlayersError::NotFound);
    }
    json::write_entries(&entries)
}

fn bedrock_same_name(list: BedrockList, entry: &Json, name: &str) -> bool {
    let by_name = entry
        .get("name")
        .and_then(Json::as_str)
        .is_some_and(|n| validate::same_name(n, name));
    if list == BedrockList::Permissions {
        return by_name || entry.get("xuid").and_then(Json::as_str) == Some(name);
    }
    by_name
}

fn bedrock_player(list: BedrockList, e: &Json) -> Result<Player, PlayersError> {
    let opt = |key: &str| match e.get(key) {
        None => Ok(None),
        Some(Json::Str(s)) => Ok(Some(s.clone())),
        Some(_) => Err(PlayersError::Malformed),
    };
    let name = opt("name")?;
    let xuid = opt("xuid")?;
    match list {
        BedrockList::Allowlist => Ok(Player {
            name: name.ok_or(PlayersError::Malformed)?,
            id: xuid,
            detail: PlayerDetail::None,
        }),
        BedrockList::Permissions => {
            let permission = opt("permission")?.ok_or(PlayersError::Malformed)?;
            let x = xuid.ok_or(PlayersError::Malformed)?;
            Ok(Player {
                name: name.unwrap_or_else(|| x.clone()),
                id: Some(x),
                detail: PlayerDetail::BedrockPermission { permission },
            })
        }
    }
}
