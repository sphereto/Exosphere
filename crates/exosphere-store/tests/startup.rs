// SPDX-License-Identifier: AGPL-3.0-only
use exosphere_core::limits::{HostBudget, ServerLimits};
use exosphere_core::perm::PermissionSet;
use exosphere_store::{RuntimeKind, ServerError, ServerKind, Store};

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

/// "survival" (Java) and "bot" (custom) owned by alice; bob and carol ordinary.
fn fixture() -> F {
    let mut s = Store::open_in_memory().unwrap();
    let admin = s.create_user("boss", PW, true, T0).unwrap();
    let alice = s.create_user("alice", PW, false, T0).unwrap();
    let bob = s.create_user("bob", PW, false, T0).unwrap();
    let carol = s.create_user("carol", PW, false, T0).unwrap();
    for (id, kind) in [
        ("survival", ServerKind::Java),
        ("bot", ServerKind::Custom),
        ("bedrock", ServerKind::Bedrock),
    ] {
        s.create_server(
            admin,
            id,
            id,
            kind,
            ServerLimits {
                memory_mib: 1024,
                cpu_cores: 1,
                disk_gib: 5,
            },
            Some(alice),
            &BUDGET,
            T0,
        )
        .unwrap();
    }
    s.add_runtime(
        admin,
        "java-21",
        "C:/rt/java21/bin/java.exe",
        RuntimeKind::Java,
        T0,
    )
    .unwrap();
    s.add_runtime(
        admin,
        "node-22",
        "C:/rt/node/node.exe",
        RuntimeKind::Node,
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

fn perms(keys: &[&str]) -> PermissionSet {
    PermissionSet::from_keys(keys.iter().copied()).unwrap()
}

fn invalid(e: ServerError) -> String {
    match e {
        ServerError::Invalid(m) => m,
        other => panic!("expected Invalid, got {other:?}"),
    }
}

#[test]
fn only_the_administrator_manages_runtimes() {
    let mut f = fixture();
    for who in [f.alice, f.bob] {
        let e =
            f.s.add_runtime(who, "py", "C:/py/python.exe", RuntimeKind::Python, T0)
                .unwrap_err();
        assert!(matches!(e, ServerError::Forbidden(_)), "{e:?}");
        let e = f.s.remove_runtime(who, "node-22", T0).unwrap_err();
        assert!(matches!(e, ServerError::Forbidden(_)), "{e:?}");
    }
    assert_eq!(f.s.list_runtimes().unwrap().len(), 2);
}

#[test]
fn runtime_names_and_paths_are_checked() {
    let mut f = fixture();
    for bad in ["", "Java", "has space", "a/b", &"x".repeat(33)] {
        assert!(
            f.s.add_runtime(f.admin, bad, "C:/x.exe", RuntimeKind::Other, T0)
                .is_err(),
            "{bad:?}"
        );
    }
    assert!(f
        .s
        .add_runtime(f.admin, "ok", "", RuntimeKind::Other, T0)
        .is_err());
    assert!(f
        .s
        .add_runtime(f.admin, "ok", "C:/a\nb", RuntimeKind::Other, T0)
        .is_err());
    // Duplicate names are refused.
    assert!(f
        .s
        .add_runtime(f.admin, "node-22", "C:/other.exe", RuntimeKind::Node, T0)
        .is_err());
}

#[test]
fn reading_and_writing_need_their_own_permissions() {
    let mut f = fixture();
    // No access at all: not found, as everywhere.
    assert!(matches!(
        f.s.startup(f.carol, "survival").unwrap_err(),
        ServerError::NotFound
    ));
    assert!(matches!(
        f.s.set_startup(f.carol, "survival", Some("java-21"), "-jar server.jar")
            .unwrap_err(),
        ServerError::NotFound
    ));
    // A member with startup.read only can read but not write.
    f.s.set_member(
        f.alice,
        "survival",
        "bob",
        perms(&["startup.read"]),
        false,
        T0,
    )
    .unwrap();
    assert!(f.s.startup(f.bob, "survival").unwrap().command.is_empty());
    assert!(matches!(
        f.s.set_startup(f.bob, "survival", Some("java-21"), "-jar server.jar")
            .unwrap_err(),
        ServerError::Forbidden(_)
    ));
    // Console access alone reads nothing here either.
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
        f.s.startup(f.bob, "survival").unwrap_err(),
        ServerError::Forbidden(_)
    ));
    // An owner can write.
    f.s.set_startup(
        f.alice,
        "survival",
        Some("java-21"),
        "-Xmx2G -jar paper.jar nogui",
    )
    .unwrap();
    let st = f.s.startup(f.alice, "survival").unwrap();
    assert_eq!(st.runtime.as_deref(), Some("java-21"));
    assert_eq!(st.command, "-Xmx2G -jar paper.jar nogui");
}

#[test]
fn what_a_server_may_be_set_to() {
    let mut f = fixture();
    // Java: needs a Java runtime and a command.
    assert_eq!(
        invalid(
            f.s.set_startup(f.alice, "survival", Some("node-22"), "x.js")
                .unwrap_err()
        ),
        "a Java server needs a Java runtime"
    );
    assert_eq!(
        invalid(
            f.s.set_startup(f.alice, "survival", None, "-jar a.jar")
                .unwrap_err()
        ),
        "choose a runtime"
    );
    assert_eq!(
        invalid(
            f.s.set_startup(f.alice, "survival", Some("java-21"), "  ")
                .unwrap_err()
        ),
        "the start command is empty"
    );
    assert_eq!(
        invalid(
            f.s.set_startup(f.alice, "survival", Some("nope"), "-jar a.jar")
                .unwrap_err()
        ),
        "that runtime is not registered on this host"
    );
    // Custom: any runtime.
    f.s.set_startup(f.alice, "bot", Some("node-22"), "bot.js")
        .unwrap();
    // Bedrock: nothing to set.
    assert!(invalid(
        f.s.set_startup(f.alice, "bedrock", Some("java-21"), "x")
            .unwrap_err()
    )
    .contains("Bedrock"));
    // Hostile commands are refused and nothing is stored.
    for bad in ["bot.js\nrm", "bot.js \"open", &"x ".repeat(100)] {
        assert!(f
            .s
            .set_startup(f.alice, "bot", Some("node-22"), bad)
            .is_err());
    }
    assert_eq!(f.s.startup(f.alice, "bot").unwrap().command, "bot.js");
}

#[test]
fn launch_config_resolves_the_registered_path() {
    let mut f = fixture();
    assert_eq!(f.s.launch_config("bot").unwrap(), None);
    f.s.set_startup(f.alice, "bot", Some("node-22"), "bot.js --prod")
        .unwrap();
    let c = f.s.launch_config("bot").unwrap().unwrap();
    assert_eq!(c.program, "C:/rt/node/node.exe");
    assert_eq!(c.command, "bot.js --prod");
}

#[test]
fn a_runtime_in_use_cannot_be_removed_and_deleting_a_server_frees_it() {
    let mut f = fixture();
    f.s.set_startup(f.alice, "bot", Some("node-22"), "bot.js")
        .unwrap();
    assert!(f.s.remove_runtime(f.admin, "node-22", T0).is_err());
    f.s.delete_server(f.admin, "bot", T0).unwrap();
    f.s.remove_runtime(f.admin, "node-22", T0).unwrap();
    assert_eq!(f.s.list_runtimes().unwrap().len(), 1);
    assert!(matches!(
        f.s.remove_runtime(f.admin, "node-22", T0).unwrap_err(),
        ServerError::NotFound
    ));
}
