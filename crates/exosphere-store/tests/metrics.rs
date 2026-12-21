// SPDX-License-Identifier: AGPL-3.0-only
use exosphere_core::limits::{HostBudget, ServerLimits};
use exosphere_store::{MetricRow, ServerKind, Store};

const T0: u64 = 1_800_000_000;
const BUDGET: HostBudget = HostBudget {
    total_memory_mib: 28 * 1024,
    reserved_memory_mib: 4 * 1024,
    cpu_cores: 12,
    disk_gib: 400,
};

fn row(server: &str, t: u64, cpu: f32, memory: u64) -> MetricRow {
    MetricRow {
        server_id: server.into(),
        t,
        cpu,
        memory,
    }
}

/// A store with an administrator and servers "survival" and "other".
fn store() -> (Store, i64) {
    let mut s = Store::open_in_memory().unwrap();
    let admin = s
        .create_user("boss", "correct horse battery staple", true, T0)
        .unwrap();
    let lim = ServerLimits {
        memory_mib: 1024,
        cpu_cores: 1,
        disk_gib: 5,
    };
    for id in ["survival", "other"] {
        s.create_server(admin, id, id, ServerKind::Java, lim, None, &BUDGET, T0)
            .unwrap();
    }
    (s, admin)
}

#[test]
fn readings_come_back_by_server_and_time() {
    let (mut s, _) = store();
    s.metrics_add(&[
        row("survival", T0 + 20, 150.5, 3_000_000_000),
        row("", T0 + 10, 40.0, 9_000_000_000),
        row("survival", T0 + 10, 100.0, 2_000_000_000),
        row("other", T0 + 10, 1.0, 5),
    ])
    .unwrap();
    assert_eq!(
        s.metrics_since(T0).unwrap(),
        [
            row("", T0 + 10, 40.0, 9_000_000_000),
            row("other", T0 + 10, 1.0, 5),
            row("survival", T0 + 10, 100.0, 2_000_000_000),
            row("survival", T0 + 20, 150.5, 3_000_000_000),
        ]
    );
    // Only what is recent enough.
    let recent = s.metrics_since(T0 + 15).unwrap();
    assert_eq!(recent, [row("survival", T0 + 20, 150.5, 3_000_000_000)]);
}

#[test]
fn a_second_that_is_already_stored_is_replaced() {
    let (mut s, _) = store();
    s.metrics_add(&[row("survival", T0, 10.0, 1)]).unwrap();
    s.metrics_add(&[row("survival", T0, 20.0, 2)]).unwrap();
    assert_eq!(s.metrics_since(0).unwrap(), [row("survival", T0, 20.0, 2)]);
    s.metrics_add(&[]).unwrap();
}

#[test]
fn old_readings_are_pruned() {
    let (mut s, _) = store();
    s.metrics_add(&[
        row("survival", T0, 1.0, 1),
        row("survival", T0 + 100, 2.0, 2),
        row("", T0, 3.0, 3),
    ])
    .unwrap();
    assert_eq!(s.metrics_prune(T0 + 50).unwrap(), 2);
    assert_eq!(
        s.metrics_since(0).unwrap(),
        [row("survival", T0 + 100, 2.0, 2)]
    );
}

#[test]
fn deleting_a_server_takes_its_history_and_leaves_the_rest() {
    let (mut s, admin) = store();
    s.metrics_add(&[
        row("survival", T0, 1.0, 1),
        row("other", T0, 2.0, 2),
        row("", T0, 3.0, 3),
    ])
    .unwrap();
    s.delete_server(admin, "survival", T0 + 1).unwrap();
    assert_eq!(
        s.metrics_since(0).unwrap(),
        [row("", T0, 3.0, 3), row("other", T0, 2.0, 2)]
    );
    // And a new server with that id starts with nothing.
    let lim = ServerLimits {
        memory_mib: 1024,
        cpu_cores: 1,
        disk_gib: 5,
    };
    s.create_server(
        admin,
        "survival",
        "again",
        ServerKind::Java,
        lim,
        None,
        &BUDGET,
        T0 + 2,
    )
    .unwrap();
    assert!(s
        .metrics_since(0)
        .unwrap()
        .iter()
        .all(|r| r.server_id != "survival"));
}

#[test]
fn rows_of_a_server_that_is_gone_are_never_read_and_are_pruned() {
    let (mut s, _) = store();
    // Saved after the server was deleted, by a save that was already under way.
    s.metrics_add(&[row("ghost", T0, 9.0, 9), row("other", T0, 1.0, 1)])
        .unwrap();
    assert_eq!(s.metrics_since(0).unwrap(), [row("other", T0, 1.0, 1)]);
    assert_eq!(s.metrics_prune(0).unwrap(), 1);
    let left: i64 = s
        .conn_for_tests()
        .query_row("SELECT COUNT(*) FROM metrics", [], |r| r.get(0))
        .unwrap();
    assert_eq!(left, 1);
}
