// SPDX-License-Identifier: AGPL-3.0-only
use exosphere_core::limits::{BudgetError, HostBudget, ServerLimits};
use exosphere_core::perm::{Permission, PermissionSet, Role};
use exosphere_store::{ServerError, ServerKind, Store};

const T0: u64 = 1_800_000_000;
const PW: &str = "correct horse battery staple";
const BUDGET: HostBudget = HostBudget {
    total_memory_mib: 28 * 1024,
    reserved_memory_mib: 4 * 1024,
    cpu_cores: 12,
    disk_gib: 400,
};

fn lim(mib: u64, cpu: u32, disk: u64) -> ServerLimits {
    ServerLimits {
        memory_mib: mib,
        cpu_cores: cpu,
        disk_gib: disk,
    }
}

fn perms(keys: &[&str]) -> PermissionSet {
    PermissionSet::from_keys(keys.iter().copied()).unwrap()
}

struct Fixture {
    s: Store,
    admin: i64,
    alice: i64,
    bob: i64,
    carol: i64,
}

/// An administrator, alice (will own "survival"), bob and carol (ordinary).
fn fixture() -> Fixture {
    let mut s = Store::open_in_memory().unwrap();
    let admin = s.create_user("boss", PW, true, T0).unwrap();
    let alice = s.create_user("alice", PW, false, T0).unwrap();
    let bob = s.create_user("bob", PW, false, T0).unwrap();
    let carol = s.create_user("carol", PW, false, T0).unwrap();
    s.create_server(
        admin,
        "survival",
        "Survival SMP",
        ServerKind::Java,
        lim(4096, 2, 20),
        Some(alice),
        &BUDGET,
        T0,
    )
    .unwrap();
    Fixture {
        s,
        admin,
        alice,
        bob,
        carol,
    }
}

#[test]
fn only_the_administrator_creates_servers() {
    let mut f = fixture();
    for who in [f.alice, f.bob] {
        let e =
            f.s.create_server(
                who,
                "mine",
                "Mine",
                ServerKind::Java,
                lim(1024, 1, 5),
                None,
                &BUDGET,
                T0,
            )
            .unwrap_err();
        assert!(matches!(e, ServerError::Forbidden(_)), "{e:?}");
    }
    // Even the owner of another server cannot.
    assert!(f
        .s
        .list_servers(f.alice)
        .unwrap()
        .iter()
        .all(|(s, _)| s.id == "survival"));
}

#[test]
fn creation_is_validated() {
    let mut f = fixture();
    let a = f.admin;
    let mut try_create = |id: &str, name: &str, l: ServerLimits, owner| {
        f.s.create_server(a, id, name, ServerKind::Bedrock, l, owner, &BUDGET, T0)
    };
    assert!(matches!(
        try_create("Bad_Id", "x", lim(1024, 1, 5), None),
        Err(ServerError::Invalid(_))
    ));
    assert!(matches!(
        try_create("-lead", "x", lim(1024, 1, 5), None),
        Err(ServerError::Invalid(_))
    ));
    assert!(matches!(
        try_create("a-very-long-server-id", "x", lim(1024, 1, 5), None),
        Err(ServerError::Invalid(_))
    ));
    assert!(matches!(
        try_create("ok", "   ", lim(1024, 1, 5), None),
        Err(ServerError::Invalid(_))
    ));
    assert!(matches!(
        try_create("ok", "bad\nname", lim(1024, 1, 5), None),
        Err(ServerError::Invalid(_))
    ));
    assert!(matches!(
        try_create("survival", "dup", lim(1024, 1, 5), None),
        Err(ServerError::IdTaken)
    ));
    assert!(matches!(
        try_create("ok", "x", lim(64, 1, 5), None),
        Err(ServerError::Budget(BudgetError::MemoryTooSmall { .. }))
    ));
    // 24 GiB usable, 4 GiB already used: 21 GiB does not fit.
    assert!(matches!(
        try_create("ok", "x", lim(21 * 1024, 1, 5), None),
        Err(ServerError::Budget(BudgetError::Memory { .. }))
    ));
    assert!(matches!(
        try_create("ok", "x", lim(1024, 11, 5), None),
        Err(ServerError::Budget(BudgetError::Cpu { .. }))
    ));
    assert!(matches!(
        try_create("ok", "x", lim(1024, 1, 400), None),
        Err(ServerError::Budget(BudgetError::Disk { .. }))
    ));
    assert!(matches!(
        try_create("ok", "x", lim(1024, 1, 5), Some(9999)),
        Err(ServerError::Invalid(_))
    ));
    assert!(
        matches!(
            try_create("ok", "x", lim(1024, 1, 5), Some(a)),
            Err(ServerError::Invalid(_))
        ),
        "administrators cannot be owners"
    );
    assert!(try_create("ok", "  Fine name  ", lim(1024, 1, 5), None).is_ok());
}

#[test]
fn people_only_see_servers_they_have_access_to_and_strangers_get_not_found() {
    let mut f = fixture();
    f.s.create_server(
        f.admin,
        "lobby",
        "Lobby",
        ServerKind::Bedrock,
        lim(1024, 1, 5),
        Some(f.bob),
        &BUDGET,
        T0,
    )
    .unwrap();
    f.s.set_member(
        f.alice,
        "survival",
        "carol",
        perms(&["console.view"]),
        false,
        T0,
    )
    .unwrap();

    let ids = |f: &Fixture, who| -> Vec<(String, Role)> {
        f.s.list_servers(who)
            .unwrap()
            .into_iter()
            .map(|(s, r)| (s.id, r))
            .collect()
    };
    assert_eq!(ids(&f, f.alice), [("survival".to_string(), Role::Owner)]);
    assert_eq!(ids(&f, f.bob), [("lobby".to_string(), Role::Owner)]);
    assert_eq!(ids(&f, f.carol), [("survival".to_string(), Role::Subuser)]);
    assert_eq!(ids(&f, f.admin).len(), 2);

    // Bob has no access to survival: same answer as a server that does not exist.
    assert!(matches!(
        f.s.access(f.bob, "survival"),
        Err(ServerError::NotFound)
    ));
    assert!(matches!(
        f.s.access(f.bob, "nope"),
        Err(ServerError::NotFound)
    ));
    assert!(matches!(
        f.s.require(f.bob, "survival", Permission::ConsoleView),
        Err(ServerError::NotFound)
    ));
    assert!(matches!(
        f.s.list_members(f.bob, "survival"),
        Err(ServerError::NotFound)
    ));
}

#[test]
fn owner_has_everything_and_a_subuser_has_exactly_what_was_ticked() {
    let mut f = fixture();
    let (_, owner) = f.s.access(f.alice, "survival").unwrap();
    assert_eq!(owner.permissions.len(), Permission::ALL.len());

    f.s.set_member(
        f.alice,
        "survival",
        "bob",
        perms(&["console.view", "power.start", "power.stop"]),
        false,
        T0,
    )
    .unwrap();
    assert!(f
        .s
        .require(f.bob, "survival", Permission::ConsoleView)
        .is_ok());
    assert!(f
        .s
        .require(f.bob, "survival", Permission::PowerStop)
        .is_ok());
    for denied in [
        Permission::ConsoleSend,
        Permission::FilesRead,
        Permission::PowerKill,
        Permission::SettingsRename,
        Permission::StartupWrite,
    ] {
        assert!(
            matches!(
                f.s.require(f.bob, "survival", denied),
                Err(ServerError::Forbidden(_))
            ),
            "{denied}"
        );
    }
    // Rename needs its own permission.
    assert!(matches!(
        f.s.rename_server(f.bob, "survival", "Hijacked", T0),
        Err(ServerError::Forbidden(_))
    ));
    f.s.rename_server(f.alice, "survival", "Renamed", T0)
        .unwrap();
    assert_eq!(f.s.access(f.bob, "survival").unwrap().0.name, "Renamed");
}

#[test]
fn subusers_cannot_manage_other_subusers_or_see_who_has_access() {
    let mut f = fixture();
    // Even a subuser holding every single permission is still only a subuser.
    f.s.set_member(f.alice, "survival", "bob", PermissionSet::all(), true, T0)
        .unwrap();
    assert!(matches!(
        f.s.list_members(f.bob, "survival"),
        Err(ServerError::Forbidden(_))
    ));
    assert!(matches!(
        f.s.set_member(
            f.bob,
            "survival",
            "carol",
            perms(&["console.view"]),
            false,
            T0
        ),
        Err(ServerError::Forbidden(_))
    ));
    assert!(matches!(
        f.s.remove_member(f.bob, "survival", f.alice, T0),
        Err(ServerError::Forbidden(_))
    ));
}

#[test]
fn high_impact_permissions_need_explicit_confirmation() {
    let mut f = fixture();
    for key in [
        "console.send",
        "files.write",
        "schedules.manage",
        "startup.write",
    ] {
        let e =
            f.s.set_member(
                f.alice,
                "survival",
                "bob",
                perms(&["console.view", key]),
                false,
                T0,
            )
            .unwrap_err();
        match e {
            ServerError::HighImpactUnconfirmed(list) => {
                assert_eq!(list.iter().map(|p| p.key()).collect::<Vec<_>>(), [key])
            }
            other => panic!("{key}: {other:?}"),
        }
        assert!(
            f.s.list_members(f.alice, "survival").unwrap().is_empty(),
            "nothing was saved"
        );
    }
    f.s.set_member(
        f.alice,
        "survival",
        "bob",
        perms(&["files.write"]),
        true,
        T0,
    )
    .unwrap();
    // Plain permissions never need the confirmation.
    f.s.set_member(
        f.alice,
        "survival",
        "carol",
        perms(&["files.read", "backups.read"]),
        false,
        T0,
    )
    .unwrap();
}

#[test]
fn set_member_rejects_bad_targets_and_empty_sets() {
    let mut f = fixture();
    let a = f.alice;
    let mut try_set =
        |name: &str, p: PermissionSet| f.s.set_member(a, "survival", name, p, true, T0);
    assert!(matches!(
        try_set("nobody", perms(&["console.view"])),
        Err(ServerError::Invalid(_))
    ));
    assert!(
        matches!(
            try_set("boss", perms(&["console.view"])),
            Err(ServerError::Invalid(_))
        ),
        "admin"
    );
    assert!(
        matches!(
            try_set("alice", perms(&["console.view"])),
            Err(ServerError::Invalid(_))
        ),
        "the owner themself"
    );
    assert!(matches!(
        try_set("bob", PermissionSet::empty()),
        Err(ServerError::Invalid(_))
    ));
    assert!(
        try_set("  BOB ", perms(&["console.view"])).is_ok(),
        "lookup ignores case and spaces"
    );
    // Unknown permission keys cannot even be built.
    assert!(PermissionSet::from_keys(["console.view", "root.everything"]).is_err());
}

#[test]
fn disabled_accounts_cannot_be_added_and_lose_all_access() {
    let mut f = fixture();
    f.s.set_member(
        f.alice,
        "survival",
        "bob",
        perms(&["console.view"]),
        false,
        T0,
    )
    .unwrap();
    f.s.conn_for_tests()
        .execute("UPDATE users SET disabled = 1 WHERE id = ?1", [f.bob])
        .unwrap();
    assert!(matches!(
        f.s.access(f.bob, "survival"),
        Err(ServerError::NotFound)
    ));
    assert!(matches!(
        f.s.list_servers(f.bob),
        Err(ServerError::NotFound)
    ));
    assert!(matches!(
        f.s.set_member(
            f.alice,
            "survival",
            "bob",
            perms(&["console.view"]),
            false,
            T0
        ),
        Err(ServerError::Invalid(_))
    ));
}

#[test]
fn changing_and_removing_a_subuser() {
    let mut f = fixture();
    f.s.set_member(
        f.alice,
        "survival",
        "bob",
        perms(&["console.view"]),
        false,
        T0,
    )
    .unwrap();
    f.s.set_member(
        f.alice,
        "survival",
        "bob",
        perms(&["files.read"]),
        false,
        T0 + 5,
    )
    .unwrap();
    let members = f.s.list_members(f.alice, "survival").unwrap();
    assert_eq!(members.len(), 1);
    assert!(
        members[0].permissions.contains(Permission::FilesRead)
            && !members[0].permissions.contains(Permission::ConsoleView)
    );
    assert_eq!(
        members[0].created_at, T0,
        "the original date is kept when edited"
    );

    f.s.remove_member(f.alice, "survival", f.bob, T0).unwrap();
    assert!(matches!(
        f.s.access(f.bob, "survival"),
        Err(ServerError::NotFound)
    ));
    assert!(matches!(
        f.s.remove_member(f.alice, "survival", f.bob, T0),
        Err(ServerError::NotFound)
    ));
}

#[test]
fn administrator_has_full_access_and_can_manage_members_too() {
    let mut f = fixture();
    let (_, a) = f.s.access(f.admin, "survival").unwrap();
    assert_eq!(a.role, Role::HostAdmin);
    f.s.set_member(
        f.admin,
        "survival",
        "bob",
        perms(&["console.view"]),
        false,
        T0,
    )
    .unwrap();
    assert_eq!(f.s.list_members(f.admin, "survival").unwrap().len(), 1);
}

#[test]
fn reassigning_the_owner_moves_all_owner_rights() {
    let mut f = fixture();
    f.s.set_member(
        f.alice,
        "survival",
        "bob",
        perms(&["console.view"]),
        false,
        T0,
    )
    .unwrap();
    f.s.set_member(
        f.alice,
        "survival",
        "carol",
        perms(&["console.view"]),
        false,
        T0,
    )
    .unwrap();

    assert!(
        matches!(
            f.s.assign_owner(f.alice, "survival", f.bob, T0),
            Err(ServerError::Forbidden(_))
        ),
        "owners cannot hand over"
    );
    f.s.assign_owner(f.admin, "survival", f.bob, T0).unwrap();

    assert!(
        matches!(f.s.access(f.alice, "survival"), Err(ServerError::NotFound)),
        "old owner has nothing"
    );
    let (_, bob) = f.s.access(f.bob, "survival").unwrap();
    assert_eq!(bob.role, Role::Owner);
    let members = f.s.list_members(f.bob, "survival").unwrap();
    assert_eq!(
        members
            .iter()
            .map(|m| m.username.as_str())
            .collect::<Vec<_>>(),
        ["carol"],
        "bob is no longer also a member"
    );
}

#[test]
fn limits_changes_respect_the_budget_without_counting_the_server_itself() {
    let mut f = fixture();
    // survival is 4 GiB of 24 usable. Growing it to 20 GiB fits only because it replaces itself.
    f.s.set_limits(f.admin, "survival", lim(20 * 1024, 4, 100), &BUDGET, T0)
        .unwrap();
    assert_eq!(
        f.s.access(f.alice, "survival").unwrap().0.limits.memory_mib,
        20 * 1024
    );
    assert!(matches!(
        f.s.set_limits(f.admin, "survival", lim(25 * 1024, 4, 100), &BUDGET, T0),
        Err(ServerError::Budget(_))
    ));
    assert!(matches!(
        f.s.set_limits(f.alice, "survival", lim(1024, 1, 1), &BUDGET, T0),
        Err(ServerError::Forbidden(_))
    ));
    assert!(matches!(
        f.s.set_limits(f.admin, "nope", lim(1024, 1, 1), &BUDGET, T0),
        Err(ServerError::NotFound)
    ));
}

#[test]
fn deleting_a_server_removes_its_subusers_and_only_the_admin_can() {
    let mut f = fixture();
    f.s.set_member(
        f.alice,
        "survival",
        "bob",
        perms(&["console.view"]),
        false,
        T0,
    )
    .unwrap();
    assert!(matches!(
        f.s.delete_server(f.alice, "survival", T0),
        Err(ServerError::Forbidden(_))
    ));
    f.s.delete_server(f.admin, "survival", T0).unwrap();
    assert!(f.s.list_servers(f.bob).unwrap().is_empty());
    assert!(matches!(
        f.s.delete_server(f.admin, "survival", T0),
        Err(ServerError::NotFound)
    ));
    // The id can be reused without inheriting the old subusers.
    f.s.create_server(
        f.admin,
        "survival",
        "Again",
        ServerKind::Java,
        lim(1024, 1, 5),
        Some(f.alice),
        &BUDGET,
        T0,
    )
    .unwrap();
    assert!(f.s.list_members(f.alice, "survival").unwrap().is_empty());
}

#[test]
fn unknown_permission_keys_in_the_database_mean_less_access_not_more() {
    let mut f = fixture();
    f.s.set_member(
        f.alice,
        "survival",
        "bob",
        perms(&["console.view"]),
        false,
        T0,
    )
    .unwrap();
    f.s.conn_for_tests()
        .execute("UPDATE server_members SET permissions = 'console.view,from.the.future,files.read' WHERE user_id = ?1", [f.bob])
        .unwrap();
    let (_, a) = f.s.access(f.bob, "survival").unwrap();
    assert_eq!(a.permissions.len(), 2);
}

#[test]
fn the_audit_log_records_ownership_and_permission_changes() {
    let mut f = fixture();
    f.s.set_member(
        f.alice,
        "survival",
        "bob",
        perms(&["files.write"]),
        true,
        T0,
    )
    .unwrap();
    f.s.remove_member(f.alice, "survival", f.bob, T0).unwrap();
    let log = f.s.recent_audit(10).unwrap();
    let actions: Vec<_> = log.iter().map(|e| e.action.as_str()).collect();
    assert_eq!(actions[..2], ["member_removed", "member_set"]);
    assert!(log[1].detail.contains("bob") && log[1].detail.contains("files.write"));
    assert!(actions.contains(&"server_created"));
}

#[test]
fn settings_change_name_and_description_together_or_not_at_all() {
    let mut f = fixture();
    assert_eq!(f.s.access(f.alice, "survival").unwrap().0.description, "");

    // The description is trimmed; the name is changed in the same call.
    f.s.update_server_settings(
        f.alice,
        "survival",
        "Renamed",
        Some("  Our survival world  "),
        T0,
    )
    .unwrap();
    let (s, _) = f.s.access(f.alice, "survival").unwrap();
    assert_eq!(
        (s.name.as_str(), s.description.as_str()),
        ("Renamed", "Our survival world")
    );

    // No description given: it stays. The plain rename keeps working too.
    f.s.rename_server(f.alice, "survival", "Again", T0).unwrap();
    let (s, _) = f.s.access(f.alice, "survival").unwrap();
    assert_eq!(
        (s.name.as_str(), s.description.as_str()),
        ("Again", "Our survival world")
    );

    // An empty description clears it.
    f.s.update_server_settings(f.alice, "survival", "Again", Some(""), T0)
        .unwrap();
    assert_eq!(f.s.access(f.alice, "survival").unwrap().0.description, "");

    // A bad description refuses the whole save: the new name is not applied either.
    f.s.update_server_settings(f.alice, "survival", "Again", Some("keep me"), T0)
        .unwrap();
    for bad in [
        "x".repeat(201),
        "two\nlines".to_string(),
        "bell\u{7}".to_string(),
    ] {
        assert!(matches!(
            f.s.update_server_settings(f.alice, "survival", "Changed", Some(&bad), T0),
            Err(ServerError::Invalid(_))
        ));
    }
    let (s, _) = f.s.access(f.alice, "survival").unwrap();
    assert_eq!(
        (s.name.as_str(), s.description.as_str()),
        ("Again", "keep me")
    );
    // Exactly 200 characters is fine.
    f.s.update_server_settings(f.alice, "survival", "Again", Some(&"é".repeat(200)), T0)
        .unwrap();

    // Changes are audited, and the description is not copied into the log.
    let log = f.s.recent_audit(50).unwrap();
    assert!(log.iter().any(|e| e.action == "server_description"));
    assert!(log.iter().all(|e| !e.detail.contains("keep me")));
}

#[test]
fn changing_the_description_needs_the_rename_permission() {
    let mut f = fixture();
    f.s.set_member(
        f.alice,
        "survival",
        "bob",
        perms(&["console.view"]),
        false,
        T0,
    )
    .unwrap();
    // Without settings.rename: refused, and nothing changed.
    assert!(matches!(
        f.s.update_server_settings(f.bob, "survival", "Hijacked", Some("mine now"), T0),
        Err(ServerError::Forbidden(_))
    ));
    // No access at all: the server does not exist as far as carol can tell.
    assert!(matches!(
        f.s.update_server_settings(f.carol, "survival", "Hijacked", Some("mine now"), T0),
        Err(ServerError::NotFound)
    ));
    let (s, _) = f.s.access(f.alice, "survival").unwrap();
    assert_eq!(
        (s.name.as_str(), s.description.as_str()),
        ("Survival SMP", "")
    );
    // With the permission it works.
    f.s.set_member(
        f.alice,
        "survival",
        "bob",
        perms(&["console.view", "settings.rename"]),
        false,
        T0,
    )
    .unwrap();
    f.s.update_server_settings(f.bob, "survival", "Bob's", Some("hi"), T0)
        .unwrap();
    assert_eq!(f.s.access(f.alice, "survival").unwrap().0.description, "hi");
}
