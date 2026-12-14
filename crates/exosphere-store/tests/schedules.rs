// SPDX-License-Identifier: AGPL-3.0-only
use exosphere_core::limits::{HostBudget, ServerLimits};
use exosphere_core::perm::PermissionSet;
use exosphere_schedules::{Action, PowerAction};
use exosphere_store::{ScheduleDraft, ServerError, ServerKind, Store, MAX_SCHEDULES};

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

/// alice owns "survival" and "other" is a second server. bob may manage
/// schedules and send commands but nothing else; carol may only read them.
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
    for (id, owner) in [("survival", Some(alice)), ("other", Some(alice))] {
        s.create_server(admin, id, id, ServerKind::Java, lim, owner, &BUDGET, T0)
            .unwrap();
    }
    s.set_member(
        alice,
        "survival",
        "bob",
        perms(&["schedules.read", "schedules.manage", "console.send"]),
        true,
        T0,
    )
    .unwrap();
    s.set_member(
        alice,
        "survival",
        "carol",
        perms(&["schedules.read"]),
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

fn draft(tasks: Vec<Action>) -> ScheduleDraft {
    ScheduleDraft {
        name: "Nightly".into(),
        cron: "0 4 * * *".into(),
        enabled: true,
        only_when_online: false,
        tasks,
    }
}

fn say(t: &str) -> Action {
    Action::Command(t.into())
}

#[test]
fn reading_needs_read_and_changing_needs_manage() {
    let f = fixture();
    // Only a wait, so the task rules cannot be what refuses carol.
    let d = draft(vec![Action::Wait { seconds: 5 }]);
    assert!(matches!(
        f.s.create_schedule(f.carol, "survival", &d, T0),
        Err(ServerError::Forbidden(_))
    ));
    let made = f.s.create_schedule(f.bob, "survival", &d, T0).unwrap();
    assert_eq!(made.schedule.name, "Nightly");
    assert_eq!(made.last_status, "");
    assert_eq!(f.s.schedules(f.carol, "survival").unwrap().len(), 1);

    let id: i64 = made.schedule.id.parse().unwrap();
    assert!(matches!(
        f.s.update_schedule(f.carol, "survival", id, &d, T0),
        Err(ServerError::Forbidden(_))
    ));
    assert!(matches!(
        f.s.delete_schedule(f.carol, "survival", id),
        Err(ServerError::Forbidden(_))
    ));
    // Bob cannot read another server's schedules; to him it does not exist.
    assert!(matches!(
        f.s.schedules(f.bob, "other"),
        Err(ServerError::NotFound)
    ));
    // Someone with only console.send (no schedules.read) cannot list.
    let mut s = f.s;
    let dave = s.create_user("dave", PW, false, T0).unwrap();
    s.set_member(
        f.alice,
        "survival",
        "dave",
        perms(&["console.send"]),
        true,
        T0,
    )
    .unwrap();
    assert!(matches!(
        s.schedules(dave, "survival"),
        Err(ServerError::Forbidden(_))
    ));
}

#[test]
fn a_task_needs_the_permission_doing_it_by_hand_would() {
    let f = fixture();
    // bob has console.send but not the power or backup permissions.
    for t in [
        Action::Power(PowerAction::Start),
        Action::Power(PowerAction::Stop),
        Action::Power(PowerAction::Restart),
        Action::Power(PowerAction::Kill),
        Action::Backup,
    ] {
        let r =
            f.s.create_schedule(f.bob, "survival", &draft(vec![t.clone()]), T0);
        assert!(matches!(r, Err(ServerError::Forbidden(_))), "{t:?}");
    }
    // A wait needs nothing; the owner may add anything.
    f.s.create_schedule(
        f.bob,
        "survival",
        &draft(vec![Action::Wait { seconds: 5 }, say("hi")]),
        T0,
    )
    .unwrap();
    f.s.create_schedule(
        f.alice,
        "survival",
        &draft(vec![Action::Power(PowerAction::Restart), Action::Backup]),
        T0,
    )
    .unwrap();
    assert!(f.s.schedules(f.alice, "survival").unwrap().len() == 2);
    // A command needs console.send: carol-like manager without it is refused.
    let mut s = f.s;
    let erin = s.create_user("erin", PW, false, T0).unwrap();
    s.set_member(
        f.alice,
        "survival",
        "erin",
        perms(&["schedules.manage"]),
        true,
        T0,
    )
    .unwrap();
    assert!(matches!(
        s.create_schedule(erin, "survival", &draft(vec![say("stop")]), T0),
        Err(ServerError::Forbidden(_))
    ));
}

#[test]
fn editing_checks_only_new_or_changed_tasks() {
    let f = fixture();
    let owner_made =
        f.s.create_schedule(
            f.alice,
            "survival",
            &draft(vec![Action::Power(PowerAction::Restart), say("a")]),
            T0,
        )
        .unwrap();
    let id: i64 = owner_made.schedule.id.parse().unwrap();

    // bob may rename and pause it (tasks unchanged) ...
    let mut d = draft(owner_made.schedule.tasks.clone());
    d.name = "Renamed".into();
    d.enabled = false;
    let u =
        f.s.update_schedule(f.bob, "survival", id, &d, T0 + 5)
            .unwrap();
    assert_eq!(u.schedule.name, "Renamed");
    assert!(!u.schedule.enabled);
    assert_eq!(u.updated_at, T0 + 5);
    assert_eq!(u.created_at, T0);

    // ... and drop the restart, but not add a kill.
    d.tasks = vec![say("a")];
    f.s.update_schedule(f.bob, "survival", id, &d, T0 + 6)
        .unwrap();
    d.tasks = vec![say("a"), Action::Power(PowerAction::Kill)];
    assert!(matches!(
        f.s.update_schedule(f.bob, "survival", id, &d, T0 + 7),
        Err(ServerError::Forbidden(_))
    ));
    // And the refusal changed nothing.
    let now = f.s.schedules(f.alice, "survival").unwrap();
    assert_eq!(now[0].schedule.tasks, [say("a")]);
}

#[test]
fn what_is_invalid_is_refused_with_a_reason() {
    let f = fixture();
    let bad = [
        ScheduleDraft {
            name: "  ".into(),
            ..draft(vec![say("x")])
        },
        ScheduleDraft {
            cron: "@daily".into(),
            ..draft(vec![say("x")])
        },
        ScheduleDraft {
            cron: "61 * * * *".into(),
            ..draft(vec![say("x")])
        },
        draft(vec![]),
        draft(vec![say("two\nlines")]),
        draft(vec![Action::Wait { seconds: 0 }]),
        draft(vec![Action::Wait { seconds: 3000 }]),
        draft((0..11).map(|_| say("x")).collect()),
    ];
    for d in bad {
        let r = f.s.create_schedule(f.alice, "survival", &d, T0);
        assert!(matches!(r, Err(ServerError::Invalid(_))), "{d:?}");
    }
    assert!(f.s.schedules(f.alice, "survival").unwrap().is_empty());
}

#[test]
fn the_text_of_a_command_is_not_in_an_error() {
    let f = fixture();
    let secret = "rcon-password hunter2\nsecond line";
    let err =
        f.s.create_schedule(f.alice, "survival", &draft(vec![say(secret)]), T0)
            .unwrap_err()
            .to_string();
    assert!(!err.contains("hunter2"), "{err}");
}

#[test]
fn names_and_cron_are_trimmed() {
    let f = fixture();
    let d = ScheduleDraft {
        name: "  Nightly  ".into(),
        cron: "  0 4 * * *  ".into(),
        ..draft(vec![say("x")])
    };
    let made = f.s.create_schedule(f.alice, "survival", &d, T0).unwrap();
    assert_eq!(made.schedule.name, "Nightly");
    assert_eq!(made.schedule.cron, "0 4 * * *");
}

#[test]
fn a_server_holds_at_most_twenty() {
    let f = fixture();
    for _ in 0..MAX_SCHEDULES {
        f.s.create_schedule(f.alice, "survival", &draft(vec![say("x")]), T0)
            .unwrap();
    }
    assert!(matches!(
        f.s.create_schedule(f.alice, "survival", &draft(vec![say("x")]), T0),
        Err(ServerError::Conflict(_))
    ));
    // The limit is per server.
    f.s.create_schedule(f.alice, "other", &draft(vec![say("x")]), T0)
        .unwrap();
}

#[test]
fn another_servers_schedule_cannot_be_reached_by_its_id() {
    let f = fixture();
    let mine =
        f.s.create_schedule(f.alice, "other", &draft(vec![say("x")]), T0)
            .unwrap();
    let id: i64 = mine.schedule.id.parse().unwrap();
    let d = draft(vec![say("y")]);
    assert!(matches!(
        f.s.update_schedule(f.admin, "survival", id, &d, T0),
        Err(ServerError::NotFound)
    ));
    assert!(matches!(
        f.s.delete_schedule(f.admin, "survival", id),
        Err(ServerError::NotFound)
    ));
    assert_eq!(f.s.schedules(f.alice, "other").unwrap().len(), 1);
}

#[test]
fn delete_returns_the_name_and_removes_it() {
    let f = fixture();
    let made =
        f.s.create_schedule(f.alice, "survival", &draft(vec![say("x")]), T0)
            .unwrap();
    let id: i64 = made.schedule.id.parse().unwrap();
    assert_eq!(
        f.s.delete_schedule(f.alice, "survival", id).unwrap(),
        "Nightly"
    );
    assert!(f.s.schedules(f.alice, "survival").unwrap().is_empty());
    assert!(matches!(
        f.s.delete_schedule(f.alice, "survival", id),
        Err(ServerError::NotFound)
    ));
}

#[test]
fn deleting_a_server_removes_its_schedules() {
    let mut f = fixture();
    f.s.create_schedule(f.alice, "other", &draft(vec![say("x")]), T0)
        .unwrap();
    f.s.delete_server(f.admin, "other", T0 + 1).unwrap();
    assert!(f.s.runner_schedules().unwrap().is_empty());
}

#[test]
fn the_runner_records_runs_and_restart_marks_them_interrupted() {
    let f = fixture();
    let a =
        f.s.create_schedule(f.alice, "survival", &draft(vec![say("x")]), T0)
            .unwrap();
    let b =
        f.s.create_schedule(f.alice, "survival", &draft(vec![say("x")]), T0)
            .unwrap();
    let (ia, ib): (i64, i64) = (
        a.schedule.id.parse().unwrap(),
        b.schedule.id.parse().unwrap(),
    );

    f.s.schedule_started(ia, T0 + 100).unwrap();
    f.s.schedule_started(ib, T0 + 100).unwrap();
    f.s.schedule_finished(ia, false, &"e".repeat(500)).unwrap();
    let all = f.s.schedules(f.alice, "survival").unwrap();
    assert_eq!(all[0].last_status, "failed");
    assert_eq!(all[0].last_error.chars().count(), 200, "kept short");
    assert_eq!(all[0].last_run, Some(T0 + 100));
    assert_eq!(all[1].last_status, "running");

    assert_eq!(f.s.interrupt_running_schedules().unwrap(), 1);
    let all = f.s.schedules(f.alice, "survival").unwrap();
    assert_eq!(all[0].last_status, "failed", "finished runs are left alone");
    assert_eq!(all[1].last_status, "interrupted");

    f.s.schedule_started(ia, T0 + 200).unwrap();
    f.s.schedule_finished(ia, true, "").unwrap();
    let again = &f.s.schedules(f.alice, "survival").unwrap()[0];
    assert_eq!(
        (again.last_status.as_str(), again.last_error.as_str()),
        ("ok", "")
    );
}

#[test]
fn a_row_with_damaged_tasks_is_skipped_not_run() {
    let f = fixture();
    f.s.create_schedule(f.alice, "survival", &draft(vec![say("x")]), T0)
        .unwrap();
    f.s.conn_for_tests()
        .execute("UPDATE schedules SET tasks = '{not json'", [])
        .unwrap();
    assert!(f.s.runner_schedules().unwrap().is_empty());
    assert!(f.s.schedules(f.alice, "survival").unwrap().is_empty());
}
