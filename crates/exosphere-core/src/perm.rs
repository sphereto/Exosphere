// SPDX-License-Identifier: AGPL-3.0-only
//! Roles and permissions.
//!
//! Access is deny-by-default. The key names below are the ones stored in the
//! database and shown as checkboxes in the Edit permissions dialog.

use std::collections::BTreeSet;
use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use thiserror::Error;

macro_rules! permissions {
    ($( $variant:ident => $key:literal, high_impact: $hi:literal; )+) => {
        /// One checkbox in the permission editor.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
        pub enum Permission {
            $( #[serde(rename = $key)] $variant, )+
        }

        impl Permission {
            /// Every permission, in the order the dialog shows them.
            pub const ALL: &'static [Permission] = &[ $( Permission::$variant, )+ ];

            /// The stored key, for example `files.write`.
            pub fn key(self) -> &'static str {
                match self { $( Permission::$variant => $key, )+ }
            }

            /// True for permissions that let a user run code as the server's
            /// own account (the dialog marks these "High impact").
            pub fn is_high_impact(self) -> bool {
                match self { $( Permission::$variant => $hi, )+ }
            }
        }

        impl FromStr for Permission {
            type Err = UnknownPermission;
            fn from_str(s: &str) -> Result<Self, Self::Err> {
                match s {
                    $( $key => Ok(Permission::$variant), )+
                    other => Err(UnknownPermission(other.to_string())),
                }
            }
        }
    };
}

permissions! {
    ConsoleView => "console.view", high_impact: false;
    ConsoleSend => "console.send", high_impact: true;
    PowerStart => "power.start", high_impact: false;
    PowerStop => "power.stop", high_impact: false;
    PowerRestart => "power.restart", high_impact: false;
    PowerKill => "power.kill", high_impact: false;
    FilesRead => "files.read", high_impact: false;
    FilesWrite => "files.write", high_impact: true;
    FilesDelete => "files.delete", high_impact: false;
    BackupsRead => "backups.read", high_impact: false;
    BackupsCreate => "backups.create", high_impact: false;
    BackupsRestore => "backups.restore", high_impact: false;
    BackupsDelete => "backups.delete", high_impact: false;
    SchedulesRead => "schedules.read", high_impact: false;
    SchedulesManage => "schedules.manage", high_impact: true;
    PlayersRead => "players.read", high_impact: false;
    PlayersManage => "players.manage", high_impact: false;
    NetworkRead => "network.read", high_impact: false;
    StartupRead => "startup.read", high_impact: false;
    StartupWrite => "startup.write", high_impact: true;
    SettingsRename => "settings.rename", high_impact: false;
    SettingsReinstall => "settings.reinstall", high_impact: false;
    DatabasesRead => "databases.read", high_impact: false;
    DatabasesManage => "databases.manage", high_impact: false;
    ActivityRead => "activity.read", high_impact: false;
    MetricsRead => "metrics.read", high_impact: false;
}

impl fmt::Display for Permission {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.key())
    }
}

#[derive(Debug, Error, PartialEq, Eq)]
#[error("unknown permission key: {0}")]
pub struct UnknownPermission(pub String);

/// Who a user is on one server.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    /// Signs in on the host PC; sees every server and creates servers.
    HostAdmin,
    /// Assigned to the server by the host admin; has every server permission
    /// and manages subusers. Cannot create servers.
    Owner,
    /// Invited by an owner with a chosen set of permissions.
    Subuser,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct PermissionSet(BTreeSet<Permission>);

impl PermissionSet {
    pub fn empty() -> Self {
        Self::default()
    }

    pub fn all() -> Self {
        Self(Permission::ALL.iter().copied().collect())
    }

    pub fn from_keys<'a, I: IntoIterator<Item = &'a str>>(
        keys: I,
    ) -> Result<Self, UnknownPermission> {
        keys.into_iter()
            .map(str::parse)
            .collect::<Result<BTreeSet<_>, _>>()
            .map(Self)
    }

    pub fn contains(&self, p: Permission) -> bool {
        self.0.contains(&p)
    }

    pub fn insert(&mut self, p: Permission) {
        self.0.insert(p);
    }

    pub fn iter(&self) -> impl Iterator<Item = Permission> + '_ {
        self.0.iter().copied()
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Permissions in `requested` that `self` does not have.
    pub fn missing_from(&self, requested: &PermissionSet) -> Vec<Permission> {
        requested.0.difference(&self.0).copied().collect()
    }
}

#[derive(Debug, Error, PartialEq, Eq)]
#[error("permission denied: {0} required")]
pub struct Denied(pub Permission);

#[derive(Debug, Error, PartialEq, Eq)]
pub enum GrantError {
    #[error("only an owner can manage subusers")]
    NotOwner,
    #[error("cannot grant permissions you do not have: {0:?}")]
    ExceedsGranter(Vec<Permission>),
}

/// A user's access to one server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Access {
    pub role: Role,
    pub permissions: PermissionSet,
}

impl Access {
    pub fn host_admin() -> Self {
        Self {
            role: Role::HostAdmin,
            permissions: PermissionSet::all(),
        }
    }

    pub fn owner() -> Self {
        Self {
            role: Role::Owner,
            permissions: PermissionSet::all(),
        }
    }

    pub fn subuser(permissions: PermissionSet) -> Self {
        Self {
            role: Role::Subuser,
            permissions,
        }
    }

    /// The single check every route and every console command goes through.
    pub fn check(&self, p: Permission) -> Result<(), Denied> {
        if self.permissions.contains(p) {
            Ok(())
        } else {
            Err(Denied(p))
        }
    }

    /// May this user give `requested` to a new or edited subuser?
    /// Only owners (and the host admin) manage subusers, and nobody can hand
    /// out a permission they lack.
    pub fn can_grant(&self, requested: &PermissionSet) -> Result<(), GrantError> {
        if self.role == Role::Subuser {
            return Err(GrantError::NotOwner);
        }
        let missing = self.permissions.missing_from(requested);
        if missing.is_empty() {
            Ok(())
        } else {
            Err(GrantError::ExceedsGranter(missing))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_round_trip_and_are_unique() {
        let mut seen = BTreeSet::new();
        for &p in Permission::ALL {
            assert_eq!(p.key().parse::<Permission>().unwrap(), p);
            assert!(seen.insert(p.key()), "duplicate key {}", p.key());
        }
        assert_eq!(Permission::ALL.len(), 26, "the dialog shows 26 checkboxes");
    }

    #[test]
    fn unknown_key_is_rejected() {
        assert_eq!(
            "files.sudo".parse::<Permission>(),
            Err(UnknownPermission("files.sudo".into()))
        );
    }

    #[test]
    fn high_impact_matches_the_dialog() {
        let hi: Vec<_> = Permission::ALL
            .iter()
            .filter(|p| p.is_high_impact())
            .map(|p| p.key())
            .collect();
        assert_eq!(
            hi,
            [
                "console.send",
                "files.write",
                "schedules.manage",
                "startup.write"
            ]
        );
    }

    #[test]
    fn deny_by_default() {
        let sub = Access::subuser(PermissionSet::empty());
        for &p in Permission::ALL {
            assert_eq!(sub.check(p), Err(Denied(p)));
        }
    }

    #[test]
    fn console_view_does_not_allow_commands_or_files() {
        let sub = Access::subuser(PermissionSet::from_keys(["console.view"]).unwrap());
        assert!(sub.check(Permission::ConsoleView).is_ok());
        assert_eq!(
            sub.check(Permission::ConsoleSend),
            Err(Denied(Permission::ConsoleSend))
        );
        assert_eq!(
            sub.check(Permission::FilesRead),
            Err(Denied(Permission::FilesRead))
        );
        assert_eq!(
            sub.check(Permission::PowerStart),
            Err(Denied(Permission::PowerStart))
        );
    }

    #[test]
    fn owner_and_admin_have_everything() {
        for a in [Access::owner(), Access::host_admin()] {
            assert!(Permission::ALL.iter().all(|&p| a.check(p).is_ok()));
        }
    }

    #[test]
    fn subusers_cannot_manage_subusers() {
        let sub = Access::subuser(PermissionSet::all());
        assert_eq!(
            sub.can_grant(&PermissionSet::empty()),
            Err(GrantError::NotOwner)
        );
    }

    #[test]
    fn nobody_grants_more_than_they_have() {
        // An owner always has everything, so model a restricted granter directly.
        let granter = Access {
            role: Role::Owner,
            permissions: PermissionSet::from_keys(["console.view", "files.read"]).unwrap(),
        };
        let ok = PermissionSet::from_keys(["console.view"]).unwrap();
        let too_much = PermissionSet::from_keys(["console.view", "files.write"]).unwrap();
        assert!(granter.can_grant(&ok).is_ok());
        assert_eq!(
            granter.can_grant(&too_much),
            Err(GrantError::ExceedsGranter(vec![Permission::FilesWrite]))
        );
    }

    #[test]
    fn serde_uses_the_stored_keys() {
        let set = PermissionSet::from_keys(["files.write", "console.view"]).unwrap();
        let json = serde_json::to_string(&set).unwrap();
        assert_eq!(json, r#"["console.view","files.write"]"#);
        assert_eq!(serde_json::from_str::<PermissionSet>(&json).unwrap(), set);
        assert!(serde_json::from_str::<PermissionSet>(r#"["nope"]"#).is_err());
    }
}
