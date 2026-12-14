// SPDX-License-Identifier: AGPL-3.0-only
use exosphere_core::limits::{HostBudget, ServerLimits};
use exosphere_core::perm::PermissionSet;
use exosphere_store::{
    activity_categories, activity_category, ActivityFilter, ServerError, ServerKind, Store,
    ACTIVITY_MAX_PAGE,
};

const T0: u64 = 1_800_000_000;
const PW: &str = "correct horse battery staple";
const BUDGET: HostBudget = HostBudget {
    total_memory_mib: 28 * 1024,
    reserved_memory_mib: 4 * 1024,
    cpu_cores: 12,
    disk_gib: 400,
};

struct F {
    s: Store,
    admin: i64,
    alice: i64,
    bob: i64,
    carol: i64,
}

fn perms(keys: &[&str]) -> PermissionSet {
    PermissionSet::from_keys(keys.iter().copied()).unwrap()
}

/// alice owns "survival"; bob is a subuser with `activity.read`; carol is a
/// subuser with only `console.view`; "other" is a second server.
fn fixture() -> F {
    let mut s = Store::open_in_memory().unwrap();
    let admin = s.create_user("boss", PW, true, T0).unwrap();
    let alice = s.create_user("alice", PW, false, T0).unwrap();
    let bob = s.create_user("bob", PW, false, T0).unwrap();
    let carol = s.create_user("carol", PW, false, T0).unwrap();
    let lim = ServerLimits {
        memory_mib: 1024,
        cpu_cores: 1,
        disk_gib: 5,
    };
    for (id, owner) in [("survival", Some(alice)), ("other", None)] {
        s.create_server(admin, id, id, ServerKind::Java, lim, owner, &BUDGET, T0)
            .unwrap();
    }
    s.set_member(
        alice,
        "survival",
        "bob",
        perms(&["activity.read"]),
        false,
        T0,
    )
    .unwrap();
    s.set_member(
        alice,
        "survival",
        "carol",
        perms(&["console.view"]),
        false,
        T0,
    )
    .unwrap();
    F {
        s,
        admin,
        alice,
        bob,
        carol,
    }
}

fn none() -> ActivityFilter {
    ActivityFilter::default()
}

#[test]
fn needs_activity_read() {
    let f = fixture();
    assert!(matches!(
        f.s.server_activity(f.carol, "survival", &none()),
        Err(ServerError::Forbidden(_))
    ));
    assert!(f.s.server_activity(f.bob, "survival", &none()).is_ok());
    assert!(f.s.server_activity(f.alice, "survival", &none()).is_ok());
    assert!(f.s.server_activity(f.admin, "survival", &none()).is_ok());
}

#[test]
fn no_access_reads_as_not_found() {
    let mut f = fixture();
    let dave = f.s.create_user("dave", PW, false, T0).unwrap();
    assert!(matches!(
        f.s.server_activity(dave, "survival", &none()),
        Err(ServerError::NotFound)
    ));
    assert!(matches!(
        f.s.server_activity(f.admin, "nope", &none()),
        Err(ServerError::NotFound)
    ));
}

#[test]
fn only_this_servers_entries() {
    let f = fixture();
    f.s.audit_server(
        Some(f.alice),
        "survival",
        "power_start",
        "",
        "1.2.3.4",
        T0 + 1,
    )
    .unwrap();
    f.s.audit_server(Some(f.admin), "other", "power_stop", "", "9.9.9.9", T0 + 2)
        .unwrap();
    f.s.audit(Some(f.admin), "login", "", "9.9.9.9", T0 + 3)
        .unwrap();
    let page = f.s.server_activity(f.alice, "survival", &none()).unwrap();
    assert!(page.entries.iter().all(|e| e.action != "power_stop"));
    assert!(page.entries.iter().all(|e| e.action != "login"));
    assert!(page.entries.iter().any(|e| e.action == "power_start"));
    // Creating the server and adding the members are recorded on it.
    assert!(page.entries.iter().any(|e| e.action == "member_set"));
    assert!(page.entries.iter().any(|e| e.action == "server_created"));
}

#[test]
fn newest_first_and_names_the_user() {
    let f = fixture();
    f.s.audit_server(Some(f.alice), "survival", "power_start", "", "", T0 + 10)
        .unwrap();
    f.s.audit_server(Some(f.admin), "survival", "power_stop", "", "", T0 + 20)
        .unwrap();
    let page = f.s.server_activity(f.alice, "survival", &none()).unwrap();
    assert_eq!(page.entries[0].action, "power_stop");
    assert_eq!(page.entries[0].username.as_deref(), Some("boss"));
    assert_eq!(page.entries[1].action, "power_start");
    assert_eq!(page.entries[1].username.as_deref(), Some("alice"));
}

#[test]
fn filters_by_user_type_and_time() {
    let f = fixture();
    f.s.audit_server(Some(f.alice), "survival", "power_start", "", "", T0 + 100)
        .unwrap();
    f.s.audit_server(
        Some(f.alice),
        "survival",
        "console_command",
        "",
        "",
        T0 + 200,
    )
    .unwrap();
    f.s.audit_server(
        Some(f.admin),
        "survival",
        "file_write",
        "a.txt",
        "",
        T0 + 300,
    )
    .unwrap();

    let by_user = ActivityFilter {
        user: Some(f.admin),
        category: Some("files".into()),
        ..none()
    };
    let p = f.s.server_activity(f.alice, "survival", &by_user).unwrap();
    assert_eq!(p.entries.len(), 1);
    assert_eq!(p.entries[0].action, "file_write");

    let only_alice = ActivityFilter {
        user: Some(f.alice),
        category: Some("power".into()),
        ..none()
    };
    let p =
        f.s.server_activity(f.alice, "survival", &only_alice)
            .unwrap();
    assert_eq!(p.entries.len(), 1);
    assert_eq!(p.entries[0].action, "power_start");

    // since is inclusive, until is exclusive.
    let window = ActivityFilter {
        since: Some(T0 + 200),
        until: Some(T0 + 300),
        ..none()
    };
    let p = f.s.server_activity(f.alice, "survival", &window).unwrap();
    assert_eq!(p.entries.len(), 1);
    assert_eq!(p.entries[0].action, "console_command");
}

#[test]
fn unknown_type_is_invalid() {
    let f = fixture();
    let bad = ActivityFilter {
        category: Some("bogus".into()),
        ..none()
    };
    assert!(matches!(
        f.s.server_activity(f.alice, "survival", &bad),
        Err(ServerError::Invalid(_))
    ));
}

#[test]
fn other_catches_the_rest_and_nothing_else() {
    let f = fixture();
    f.s.audit_server(Some(f.alice), "survival", "something_new", "", "", T0 + 5)
        .unwrap();
    f.s.audit_server(Some(f.alice), "survival", "power_start", "", "", T0 + 6)
        .unwrap();
    let other = ActivityFilter {
        category: Some("other".into()),
        ..none()
    };
    let p = f.s.server_activity(f.alice, "survival", &other).unwrap();
    assert_eq!(p.entries.len(), 1);
    assert_eq!(p.entries[0].action, "something_new");
}

#[test]
fn prefix_filter_is_literal() {
    // `_` is a LIKE wildcard; "powerXstart" must not count as power.
    let f = fixture();
    f.s.audit_server(Some(f.alice), "survival", "powerXstart", "", "", T0 + 5)
        .unwrap();
    let power = ActivityFilter {
        category: Some("power".into()),
        ..none()
    };
    assert!(f
        .s
        .server_activity(f.alice, "survival", &power)
        .unwrap()
        .entries
        .is_empty());
}

#[test]
fn every_category_filter_agrees_with_the_category_function() {
    let f = fixture();
    let actions = [
        "power_start",
        "power_restart",
        "console_command",
        "file_write",
        "file_delete",
        "players_ban",
        "member_set",
        "invite_sent",
        "server_owner_assigned",
        "allocation_added",
        "backup_created",
        "schedule_updated",
        "server_renamed",
        "server_reinstall_done",
        "startup_changed",
        "mystery",
    ];
    for (i, a) in actions.iter().enumerate() {
        f.s.audit_server(Some(f.alice), "survival", a, "x", "", T0 + 1000 + i as u64)
            .unwrap();
    }
    for name in activity_categories() {
        let flt = ActivityFilter {
            category: Some(name.to_string()),
            since: Some(T0 + 1000),
            ..none()
        };
        let got: Vec<String> =
            f.s.server_activity(f.alice, "survival", &flt)
                .unwrap()
                .entries
                .into_iter()
                .map(|e| e.action)
                .collect();
        let want: Vec<&str> = actions
            .iter()
            .copied()
            .filter(|a| activity_category(a) == name)
            .collect();
        assert_eq!(got.len(), want.len(), "category {name}");
        for a in want {
            assert!(got.iter().any(|g| g == a), "{a} under {name}");
        }
    }
}

#[test]
fn pages_with_a_cursor() {
    let f = fixture();
    for i in 0..7u64 {
        f.s.audit_server(
            Some(f.alice),
            "survival",
            "power_start",
            &i.to_string(),
            "",
            T0 + 50 + i,
        )
        .unwrap();
    }
    let flt = ActivityFilter {
        category: Some("power".into()),
        limit: Some(3),
        ..none()
    };
    let p1 = f.s.server_activity(f.alice, "survival", &flt).unwrap();
    assert_eq!(p1.entries.len(), 3);
    assert_eq!(p1.entries[0].detail.as_deref(), Some("6"));
    let c1 = p1.next_before.unwrap();
    let p2 =
        f.s.server_activity(
            f.alice,
            "survival",
            &ActivityFilter {
                before: Some(c1),
                ..flt.clone()
            },
        )
        .unwrap();
    assert_eq!(
        p2.entries
            .iter()
            .map(|e| e.detail.clone().unwrap())
            .collect::<Vec<_>>(),
        ["3", "2", "1"]
    );
    let p3 =
        f.s.server_activity(
            f.alice,
            "survival",
            &ActivityFilter {
                before: p2.next_before,
                ..flt
            },
        )
        .unwrap();
    assert_eq!(p3.entries.len(), 1);
    assert_eq!(p3.next_before, None);
}

#[test]
fn page_size_is_clamped() {
    let f = fixture();
    for i in 0..(ACTIVITY_MAX_PAGE as u64 + 5) {
        f.s.audit_server(
            Some(f.alice),
            "survival",
            "power_start",
            "",
            "",
            T0 + 50 + i,
        )
        .unwrap();
    }
    let huge = ActivityFilter {
        limit: Some(1_000_000),
        ..none()
    };
    let p = f.s.server_activity(f.alice, "survival", &huge).unwrap();
    assert_eq!(p.entries.len(), ACTIVITY_MAX_PAGE);
    assert!(p.next_before.is_some());
    let zero = ActivityFilter {
        limit: Some(0),
        ..none()
    };
    assert_eq!(
        f.s.server_activity(f.alice, "survival", &zero)
            .unwrap()
            .entries
            .len(),
        1
    );
}

#[test]
fn subusers_do_not_see_ips_or_membership_detail() {
    let f = fixture();
    f.s.audit_server(
        Some(f.alice),
        "survival",
        "power_start",
        "",
        "203.0.113.7",
        T0 + 5,
    )
    .unwrap();
    f.s.audit_server(
        Some(f.alice),
        "survival",
        "invite_sent",
        "friend@example.com",
        "203.0.113.7",
        T0 + 6,
    )
    .unwrap();

    // The owner and the host admin see everything.
    for who in [f.alice, f.admin] {
        let p = f.s.server_activity(who, "survival", &none()).unwrap();
        let power = p
            .entries
            .iter()
            .find(|e| e.action == "power_start")
            .unwrap();
        assert_eq!(power.ip.as_deref(), Some("203.0.113.7"));
        let inv = p
            .entries
            .iter()
            .find(|e| e.action == "invite_sent")
            .unwrap();
        assert_eq!(inv.detail.as_deref(), Some("friend@example.com"));
    }

    // A subuser sees what happened, not where from, nor who was invited.
    let p = f.s.server_activity(f.bob, "survival", &none()).unwrap();
    let power = p
        .entries
        .iter()
        .find(|e| e.action == "power_start")
        .unwrap();
    assert_eq!(power.ip, None);
    let inv = p
        .entries
        .iter()
        .find(|e| e.action == "invite_sent")
        .unwrap();
    assert_eq!(inv.detail, None);
    assert!(!format!("{p:?}").contains("friend@example.com"));
    assert!(!format!("{p:?}").contains("203.0.113.7"));
    // The member_set entry made by the fixture names permissions: hidden too.
    let ms = p.entries.iter().find(|e| e.action == "member_set").unwrap();
    assert_eq!(ms.detail, None);
}

#[test]
fn the_log_cannot_be_changed() {
    let f = fixture();
    f.s.audit_server(Some(f.alice), "survival", "power_start", "", "", T0 + 5)
        .unwrap();
    let c = f.s.conn_for_tests();
    let up = c.execute("UPDATE audit SET detail = 'x'", []);
    assert!(up.unwrap_err().to_string().contains("append-only"));
    let del = c.execute("DELETE FROM audit", []);
    assert!(del.unwrap_err().to_string().contains("append-only"));
    let still: i64 = c
        .query_row(
            "SELECT COUNT(*) FROM audit WHERE action='power_start'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(still, 1);
}

#[test]
fn deleting_a_server_keeps_its_history() {
    // The log outlives the server; the delete itself is the last entry.
    let mut f = fixture();
    f.s.audit_server(Some(f.alice), "other", "power_start", "", "", T0 + 5)
        .unwrap();
    f.s.delete_server(f.admin, "other", T0 + 9).unwrap();
    let n: i64 =
        f.s.conn_for_tests()
            .query_row(
                "SELECT COUNT(*) FROM audit WHERE server_id='other'",
                [],
                |r| r.get(0),
            )
            .unwrap();
    assert!(n >= 2);
}
