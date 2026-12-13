// SPDX-License-Identifier: AGPL-3.0-only
use exosphere_core::agent::{PortPolicy, Proto};
use exosphere_core::limits::{HostBudget, ServerLimits};
use exosphere_core::perm::PermissionSet;
use exosphere_store::{ServerError, ServerKind, Store, MAX_ALLOCATIONS};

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
    ports: PortPolicy,
}

fn perms(keys: &[&str]) -> PermissionSet {
    PermissionSet::from_keys(keys.iter().copied()).unwrap()
}

/// alice owns "survival"; bob is a subuser who can only view the console;
/// carol has no access; "other" belongs to nobody in particular.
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
        ports: PortPolicy::parse("25565-25599, 19132, 24454").unwrap(),
    }
}

impl F {
    fn add(&mut self, server: &str, port: u16, proto: Proto) -> Result<(), ServerError> {
        let (admin, ports) = (self.admin, self.ports.clone());
        self.s
            .add_allocation(admin, server, port, proto, "", "", &ports, T0)
            .map(|_| ())
    }
}

#[test]
fn the_first_port_is_primary_and_the_list_puts_it_first() {
    let mut f = fixture();
    f.add("survival", 25566, Proto::Tcp).unwrap();
    f.add("survival", 25565, Proto::Tcp).unwrap();
    f.add("survival", 24454, Proto::Udp).unwrap();
    let list = f.s.allocations(f.alice, "survival").unwrap();
    let got: Vec<_> = list.iter().map(|a| (a.port, a.proto, a.primary)).collect();
    assert_eq!(
        got,
        [
            (25566, Proto::Tcp, true),
            (24454, Proto::Udp, false),
            (25565, Proto::Tcp, false)
        ]
    );
}

#[test]
fn alias_and_notes_are_trimmed_and_bounded() {
    let mut f = fixture();
    let (admin, ports) = (f.admin, f.ports.clone());
    let a =
        f.s.add_allocation(
            admin,
            "survival",
            25565,
            Proto::Tcp,
            "  play.example.net ",
            " main ",
            &ports,
            T0,
        )
        .unwrap();
    assert_eq!(
        (a.alias.as_str(), a.notes.as_str()),
        ("play.example.net", "main")
    );
    for (alias, notes) in [
        ("x".repeat(65), "".to_string()),
        ("".into(), "x".repeat(101)),
        ("a\nb".into(), "".into()),
        ("".into(), "tab\there".into()),
    ] {
        assert!(matches!(
            f.s.add_allocation(
                admin,
                "survival",
                25566,
                Proto::Tcp,
                &alias,
                &notes,
                &ports,
                T0
            ),
            Err(ServerError::Invalid(_))
        ));
    }
    assert_eq!(
        f.s.allocations(f.alice, "survival").unwrap().len(),
        1,
        "nothing half-added"
    );
}

#[test]
fn only_ports_in_the_host_list_and_each_port_once() {
    let mut f = fixture();
    for port in [22, 80, 3389, 25564, 25600] {
        assert!(
            matches!(
                f.add("survival", port, Proto::Tcp),
                Err(ServerError::Invalid(_))
            ),
            "{port}"
        );
    }
    f.add("survival", 25565, Proto::Tcp).unwrap();
    // The same pair is taken, by anyone: same server or another.
    for server in ["survival", "other"] {
        let err = f.add(server, 25565, Proto::Tcp).unwrap_err();
        assert!(matches!(err, ServerError::Conflict(_)), "{server}: {err:?}");
        // The message does not say who holds it.
        assert!(!err.to_string().contains("survival"));
    }
    // The other protocol on the same port is a different pair.
    f.add("other", 25565, Proto::Udp).unwrap();
    assert!(matches!(
        f.add("nosuch", 25570, Proto::Tcp),
        Err(ServerError::NotFound)
    ));
}

#[test]
fn a_server_holds_at_most_five() {
    let mut f = fixture();
    for p in 25565..25565 + MAX_ALLOCATIONS as u16 {
        f.add("survival", p, Proto::Tcp).unwrap();
    }
    assert!(matches!(
        f.add("survival", 25590, Proto::Tcp),
        Err(ServerError::Conflict(_))
    ));
    // Another server is not affected, and removing one makes room.
    f.add("other", 25590, Proto::Tcp).unwrap();
    let admin = f.admin;
    f.s.remove_allocation(admin, "survival", 25566, Proto::Tcp, T0)
        .unwrap();
    f.add("survival", 25591, Proto::Tcp).unwrap();
}

#[test]
fn reading_needs_network_read_and_changing_is_the_host_admins_alone() {
    let mut f = fixture();
    f.add("survival", 25565, Proto::Tcp).unwrap();
    // bob has console.view only; carol has nothing.
    assert!(matches!(
        f.s.allocations(f.bob, "survival"),
        Err(ServerError::Forbidden(_))
    ));
    assert!(matches!(
        f.s.allocations(f.carol, "survival"),
        Err(ServerError::NotFound)
    ));
    f.s.set_member(
        f.alice,
        "survival",
        "bob",
        perms(&["network.read"]),
        false,
        T0,
    )
    .unwrap();
    assert_eq!(f.s.allocations(f.bob, "survival").unwrap().len(), 1);
    assert_eq!(f.s.allocations(f.admin, "survival").unwrap().len(), 1);

    // Even the server's owner, who has every permission on it, cannot change ports.
    let ports = f.ports.clone();
    for who in [f.alice, f.bob, f.carol] {
        assert!(matches!(
            f.s.add_allocation(who, "survival", 25570, Proto::Tcp, "", "", &ports, T0),
            Err(ServerError::Forbidden(_))
        ));
        assert!(matches!(
            f.s.set_primary_allocation(who, "survival", 25565, Proto::Tcp, T0),
            Err(ServerError::Forbidden(_))
        ));
        assert!(matches!(
            f.s.check_allocation_removable(who, "survival", 25565, Proto::Tcp),
            Err(ServerError::Forbidden(_))
        ));
        assert!(matches!(
            f.s.remove_allocation(who, "survival", 25565, Proto::Tcp, T0),
            Err(ServerError::Forbidden(_))
        ));
    }
    assert_eq!(f.s.allocations(f.admin, "survival").unwrap().len(), 1);
}

#[test]
fn primary_moves_and_cannot_be_removed_while_others_remain() {
    let mut f = fixture();
    let admin = f.admin;
    f.add("survival", 25565, Proto::Tcp).unwrap();
    f.add("survival", 25566, Proto::Tcp).unwrap();
    f.s.set_primary_allocation(admin, "survival", 25566, Proto::Tcp, T0)
        .unwrap();
    let list = f.s.allocations(admin, "survival").unwrap();
    assert_eq!(list.iter().filter(|a| a.primary).count(), 1);
    assert!(list[0].primary && list[0].port == 25566);
    // Removing the primary is refused, and nothing changes.
    assert!(matches!(
        f.s.remove_allocation(admin, "survival", 25566, Proto::Tcp, T0),
        Err(ServerError::Conflict(_))
    ));
    assert_eq!(f.s.allocations(admin, "survival").unwrap().len(), 2);
    // A port that is not there.
    assert!(matches!(
        f.s.set_primary_allocation(admin, "survival", 25570, Proto::Tcp, T0),
        Err(ServerError::NotFound)
    ));
    // The one that is not primary goes; then the last one may go too.
    f.s.remove_allocation(admin, "survival", 25565, Proto::Tcp, T0)
        .unwrap();
    f.s.remove_allocation(admin, "survival", 25566, Proto::Tcp, T0)
        .unwrap();
    assert!(f.s.allocations(admin, "survival").unwrap().is_empty());
    // A port does not belong to another server's record.
    f.add("other", 25565, Proto::Tcp).unwrap();
    assert!(matches!(
        f.s.remove_allocation(admin, "survival", 25565, Proto::Tcp, T0),
        Err(ServerError::NotFound)
    ));
    assert_eq!(f.s.allocations(admin, "other").unwrap().len(), 1);
}

#[test]
fn deleting_a_server_frees_its_ports_and_changes_are_audited() {
    let mut f = fixture();
    let admin = f.admin;
    f.add("survival", 25565, Proto::Tcp).unwrap();
    f.s.delete_server(admin, "survival", T0).unwrap();
    f.add("other", 25565, Proto::Tcp).unwrap();
    f.s.set_primary_allocation(admin, "other", 25565, Proto::Tcp, T0)
        .unwrap();
    f.s.remove_allocation(admin, "other", 25565, Proto::Tcp, T0)
        .unwrap();
    let log = f.s.recent_audit(50).unwrap();
    for action in [
        "allocation_added",
        "allocation_primary",
        "allocation_removed",
    ] {
        assert!(log.iter().any(|e| e.action == action), "{action}");
    }
    let added = log.iter().find(|e| e.action == "allocation_added").unwrap();
    assert_eq!(
        (added.detail.as_str(), added.server_id.as_deref()),
        ("25565/tcp", Some("other"))
    );
    assert_eq!(added.user_id, Some(admin));
}
