// SPDX-License-Identifier: AGPL-3.0-only
//! The Network screen's routes: listing ports, and the host administrator
//! adding, removing and choosing them with the firewall following along.

mod common;

use std::path::Path;
use std::sync::Arc;

use axum::http::StatusCode;
use common::*;
use exosphere_agent::{AgentError, MemoryAgent};
use exosphere_core::agent::{AgentCommand, PortPolicy, Proto, ServerId};
use exosphere_web::{RuntimeConfig, WebConfig};
use serde_json::{json, Value};

const ALLOC: &str = "/api/admin/servers/survival/allocations";
const LIST: &str = "/api/servers/survival/allocations";

fn world(dir: &Path) -> (World, Arc<MemoryAgent>) {
    let agent = Arc::new(MemoryAgent::new());
    let w = World::with_agent_and_file_db(
        dir,
        WebConfig {
            public_hosts: vec![PUBLIC_HOST.into()],
            secure_cookies: true,
            budget: Some(BUDGET),
            runtime: Some(RuntimeConfig::new(dir.join("servers"))),
            ports: PortPolicy::parse("25565-25599, 19132, 24454").unwrap(),
            ..Default::default()
        },
        agent.clone(),
    );
    (w, agent)
}

fn open(server: &str, port: u16, proto: Proto) -> AgentCommand {
    AgentCommand::OpenFirewallPort {
        server_id: ServerId::new(server).unwrap(),
        port,
        proto,
    }
}

fn close(server: &str, port: u16, proto: Proto) -> AgentCommand {
    AgentCommand::CloseFirewallPort {
        server_id: ServerId::new(server).unwrap(),
        port,
        proto,
    }
}

fn ports(body: &Value) -> Vec<(u64, String, bool)> {
    body["allocations"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| {
            (
                a["port"].as_u64().unwrap(),
                a["proto"].as_str().unwrap().to_string(),
                a["primary"].as_bool().unwrap(),
            )
        })
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn adding_opens_the_firewall_and_records_the_port() {
    let tmp = tempfile::tempdir().unwrap();
    let (w, agent) = world(tmp.path());
    let mut admin = with_server(&w);

    let r = admin.post_csrf(
        ALLOC,
        json!({"port": 25565, "alias": "play.example.net", "notes": "main"}),
    );
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);
    assert_eq!(r.body["proto"], "tcp", "a Java server defaults to TCP");
    assert_eq!(r.body["primary"], true);
    assert_eq!(
        agent.sent().last().unwrap(),
        &open("survival", 25565, Proto::Tcp)
    );

    // An explicit protocol, and a Bedrock server defaulting to UDP.
    let r = admin.post_csrf(ALLOC, json!({"port": 24454, "proto": "udp"}));
    assert_eq!(r.status, StatusCode::CREATED);
    assert_eq!(r.body["primary"], false);
    assert_eq!(
        agent.sent().last().unwrap(),
        &open("survival", 24454, Proto::Udp)
    );
    let r = admin.post_csrf(
        "/api/admin/servers",
        json!({"id": "pocket", "name": "Pocket", "kind": "bedrock", "memory_mib": 1024, "cpu_cores": 1, "disk_gib": 5, "owner": "alice"}),
    );
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);
    let r = admin.post_csrf(
        "/api/admin/servers/pocket/allocations",
        json!({"port": 19132}),
    );
    assert_eq!(r.body["proto"], "udp");
    assert_eq!(
        agent.sent().last().unwrap(),
        &open("pocket", 19132, Proto::Udp)
    );

    let l = admin.get(LIST).body;
    assert_eq!(
        ports(&l),
        [(25565, "tcp".into(), true), (24454, "udp".into(), false)]
    );
    assert_eq!(l["limit"], 5);
    assert_eq!(l["allocations"][0]["alias"], "play.example.net");
    assert_eq!(l["allocations"][0]["notes"], "main");
}

#[tokio::test(flavor = "multi_thread")]
async fn bad_requests_never_reach_the_firewall() {
    let tmp = tempfile::tempdir().unwrap();
    let (w, agent) = world(tmp.path());
    let mut admin = with_server(&w);
    let before = agent.sent().len();

    for port in [22, 80, 3389, 25564, 25600] {
        let r = admin.post_csrf(ALLOC, json!({"port": port}));
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{port}: {:?}", r.body);
    }
    for body in [
        json!({"port": 25565, "proto": "icmp"}),
        json!({"port": 0}),
        json!({"port": 70000}),
        json!({"port": 25565, "alias": "two\nlines"}),
        json!({"port": 25565, "notes": "x".repeat(101)}),
        json!({}),
    ] {
        assert_eq!(
            admin.post_csrf(ALLOC, body.clone()).status,
            StatusCode::BAD_REQUEST,
            "{body}"
        );
    }
    assert_eq!(
        admin.post_csrf(ALLOC, json!({"port": 25565})).status,
        StatusCode::CREATED
    );
    // Taken: by this server, and by another.
    assert_eq!(
        admin.post_csrf(ALLOC, json!({"port": 25565})).status,
        StatusCode::CONFLICT
    );
    admin.post_csrf("/api/admin/servers", json!({"id": "other", "name": "Other", "kind": "java", "memory_mib": 1024, "cpu_cores": 1, "disk_gib": 5, "owner": null}));
    let before_other = agent.sent().len();
    let r = admin.post_csrf(
        "/api/admin/servers/other/allocations",
        json!({"port": 25565}),
    );
    assert_eq!(r.status, StatusCode::CONFLICT);
    assert_eq!(agent.sent().len(), before_other, "nothing sent for a clash");
    // No such server, no CSRF token.
    assert_eq!(
        admin
            .post_csrf(
                "/api/admin/servers/ghost/allocations",
                json!({"port": 25566})
            )
            .status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        admin.post(ALLOC, json!({"port": 25566})).status,
        StatusCode::FORBIDDEN
    );
    // Only the one good request, plus the "other" server's folder, reached the agent.
    assert_eq!(agent.sent().len(), before + 1 + 1);
    assert_eq!(ports(&admin.get(LIST).body).len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn only_the_host_admin_on_the_admin_door_can_change_ports() {
    let tmp = tempfile::tempdir().unwrap();
    let (w, agent) = world(tmp.path());
    let mut admin = with_server(&w);
    admin.post_csrf(ALLOC, json!({"port": 25565}));
    admin.post_csrf(ALLOC, json!({"port": 25566}));
    let sent = agent.sent().len();

    // alice owns the server, with every permission on it.
    let mut alice = login_user(&w, "alice");
    for (path, body) in [
        (ALLOC, json!({"port": 25570})),
        (
            "/api/admin/servers/survival/allocations/primary",
            json!({"port": 25566, "proto": "tcp"}),
        ),
        (
            "/api/admin/servers/survival/allocations/remove",
            json!({"port": 25566, "proto": "tcp"}),
        ),
    ] {
        // The public door does not have the admin routes at all.
        assert_eq!(
            alice.post_csrf(path, body.clone()).status,
            StatusCode::NOT_FOUND,
            "{path}"
        );
    }
    assert_eq!(agent.sent().len(), sent);
    assert_eq!(
        ports(&alice.get(LIST).body).len(),
        2,
        "she can still read them"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn reading_needs_network_read() {
    let tmp = tempfile::tempdir().unwrap();
    let (w, _) = world(tmp.path());
    let mut admin = with_server(&w);
    admin.post_csrf(ALLOC, json!({"port": 25565}));
    let mut alice = login_user(&w, "alice");
    grant(&mut alice, "bob", &["console.view"]);
    let mut bob = login_user(&w, "bob");
    let mut carol = login_user(&w, "carol");
    assert_eq!(bob.get(LIST).status, StatusCode::FORBIDDEN);
    assert_eq!(carol.get(LIST).status, StatusCode::NOT_FOUND);
    grant(&mut alice, "bob", &["network.read"]);
    let r = bob.get(LIST);
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(ports(&r.body).len(), 1);
    // Revoked, and it is refused on the very next call.
    grant(&mut alice, "bob", &["console.view"]);
    assert_eq!(bob.get(LIST).status, StatusCode::FORBIDDEN);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_failed_firewall_leaves_no_record_and_leaks_nothing() {
    let tmp = tempfile::tempdir().unwrap();
    let (w, agent) = world(tmp.path());
    let mut admin = with_server(&w);

    agent.fail_next(AgentError::Failed(
        "netsh: access denied at C:\\secret".into(),
    ));
    let r = admin.post_csrf(ALLOC, json!({"port": 25565}));
    assert_eq!(r.status, StatusCode::INTERNAL_SERVER_ERROR);
    assert!(!r.body.to_string().contains("secret"), "{:?}", r.body);
    assert!(
        ports(&admin.get(LIST).body).is_empty(),
        "the record was undone"
    );
    assert!(audit_actions(tmp.path()).contains(&"allocation_open_failed".to_string()));

    // A host with no firewall backend says so, and still records nothing.
    agent.fail_next(AgentError::Unsupported("no firewall"));
    let r = admin.post_csrf(ALLOC, json!({"port": 25565}));
    assert_eq!(r.status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(ports(&admin.get(LIST).body).is_empty());

    // The port is free again, and the first one that works is primary.
    let r = admin.post_csrf(ALLOC, json!({"port": 25565}));
    assert_eq!(r.status, StatusCode::CREATED);
    assert_eq!(r.body["primary"], true);
}

#[tokio::test(flavor = "multi_thread")]
async fn removing_closes_the_firewall_first_and_the_primary_stays_until_moved() {
    let tmp = tempfile::tempdir().unwrap();
    let (w, agent) = world(tmp.path());
    let mut admin = with_server(&w);
    admin.post_csrf(ALLOC, json!({"port": 25565}));
    admin.post_csrf(ALLOC, json!({"port": 25566}));
    let rm = |s: &mut Site, port: u16| {
        s.post_csrf(
            "/api/admin/servers/survival/allocations/remove",
            json!({"port": port, "proto": "tcp"}),
        )
    };

    // The primary cannot go while another exists, and the firewall is not touched.
    let n = agent.sent().len();
    assert_eq!(rm(&mut admin, 25565).status, StatusCode::CONFLICT);
    assert_eq!(agent.sent().len(), n);

    // A close that fails keeps the record.
    agent.fail_next(AgentError::Failed("denied".into()));
    assert_eq!(
        rm(&mut admin, 25566).status,
        StatusCode::INTERNAL_SERVER_ERROR
    );
    assert_eq!(ports(&admin.get(LIST).body).len(), 2);

    assert_eq!(rm(&mut admin, 25566).status, StatusCode::OK);
    assert_eq!(
        agent.sent().last().unwrap(),
        &close("survival", 25566, Proto::Tcp)
    );
    assert_eq!(ports(&admin.get(LIST).body), [(25565, "tcp".into(), true)]);

    // Move the primary, then the old one can go.
    admin.post_csrf(ALLOC, json!({"port": 25567}));
    let r = admin.post_csrf(
        "/api/admin/servers/survival/allocations/primary",
        json!({"port": 25567, "proto": "tcp"}),
    );
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    assert_eq!(rm(&mut admin, 25565).status, StatusCode::OK);
    assert_eq!(ports(&admin.get(LIST).body), [(25567, "tcp".into(), true)]);
    // The last port may go; one that is not there is 404.
    assert_eq!(rm(&mut admin, 25567).status, StatusCode::OK);
    assert_eq!(rm(&mut admin, 25567).status, StatusCode::NOT_FOUND);
    let bad = admin.post_csrf(
        "/api/admin/servers/survival/allocations/remove",
        json!({"port": 25567, "proto": "sctp"}),
    );
    assert_eq!(bad.status, StatusCode::BAD_REQUEST);
}

#[tokio::test(flavor = "multi_thread")]
async fn deleting_a_server_closes_every_one_of_its_rules_or_does_not_delete() {
    let tmp = tempfile::tempdir().unwrap();
    let (w, agent) = world(tmp.path());
    let mut admin = with_server(&w);
    admin.post_csrf(ALLOC, json!({"port": 25565}));
    admin.post_csrf(ALLOC, json!({"port": 24454, "proto": "udp"}));
    let del = |s: &mut Site| s.post_csrf("/api/admin/servers/survival/delete", json!({}));

    // A rule that cannot be closed: the server stays, with its ports.
    agent.fail_next(AgentError::Failed("denied".into()));
    assert_eq!(del(&mut admin).status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(admin.get("/api/servers/survival").status, StatusCode::OK);
    assert_eq!(ports(&admin.get(LIST).body).len(), 2);

    let n = agent.sent().len();
    assert_eq!(del(&mut admin).status, StatusCode::OK);
    let sent = agent.sent();
    let closes: Vec<_> = sent[n..].to_vec();
    assert_eq!(closes.len(), 2, "{closes:?}");
    assert!(closes.contains(&close("survival", 25565, Proto::Tcp)));
    assert!(closes.contains(&close("survival", 24454, Proto::Udp)));
    assert_eq!(
        admin.get("/api/servers/survival").status,
        StatusCode::NOT_FOUND
    );

    // The ports are free for another server now.
    admin.post_csrf("/api/admin/servers", json!({"id": "next", "name": "Next", "kind": "java", "memory_mib": 1024, "cpu_cores": 1, "disk_gib": 5, "owner": null}));
    let r = admin.post_csrf(
        "/api/admin/servers/next/allocations",
        json!({"port": 25565}),
    );
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_server_with_no_ports_deletes_without_touching_the_firewall() {
    let tmp = tempfile::tempdir().unwrap();
    let (w, agent) = world(tmp.path());
    let mut admin = with_server(&w);
    let n = agent.sent().len();
    assert_eq!(
        admin
            .post_csrf("/api/admin/servers/survival/delete", json!({}))
            .status,
        StatusCode::OK
    );
    assert_eq!(agent.sent().len(), n);
}

#[tokio::test(flavor = "multi_thread")]
async fn without_an_agent_nothing_is_recorded() {
    let w = World::default();
    let mut admin = with_server(&w);
    let r = admin.post_csrf(ALLOC, json!({"port": 25565}));
    assert_eq!(r.status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(ports(&admin.get(LIST).body).is_empty());
}

fn service_world(dir: &Path) -> (World, Arc<MemoryAgent>) {
    let agent = Arc::new(MemoryAgent::new());
    let w = World::with_service_and_file_db(
        dir,
        WebConfig {
            public_hosts: vec![PUBLIC_HOST.into()],
            secure_cookies: true,
            budget: Some(BUDGET),
            runtime: Some(RuntimeConfig::new(dir.join("servers"))),
            ports: PortPolicy::parse("25565-25599, 19132, 24454").unwrap(),
            ..Default::default()
        },
        agent.clone(),
    );
    (w, agent)
}

fn remove_account(server: &str) -> AgentCommand {
    AgentCommand::RemoveServerAccount {
        server_id: ServerId::new(server).unwrap(),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn deleting_a_server_run_by_the_service_removes_its_account() {
    let tmp = tempfile::tempdir().unwrap();
    let (w, agent) = service_world(tmp.path());
    let mut admin = with_server(&w);
    let r = admin.post_csrf("/api/admin/servers/survival/delete", json!({}));
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.body["status"], "deleted");
    assert!(r.body.get("warning").is_none(), "{:?}", r.body);
    assert_eq!(agent.sent().last().unwrap(), &remove_account("survival"));
    assert_eq!(
        admin.get("/api/servers/survival").status,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn an_account_that_cannot_be_removed_is_reported_not_a_reason_to_keep_the_server() {
    let tmp = tempfile::tempdir().unwrap();
    let (w, agent) = service_world(tmp.path());
    let mut admin = with_server(&w);
    agent.fail_next(AgentError::Failed(
        "an account with this name exists that the panel did not make".into(),
    ));
    let r = admin.post_csrf("/api/admin/servers/survival/delete", json!({}));
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.body["status"], "deleted");
    let warning = r.body["warning"].as_str().unwrap();
    assert!(warning.contains("exo-survival") && warning.contains("net user exo-survival /delete"));
    assert!(warning.contains("did not make"));
    assert_eq!(
        admin.get("/api/servers/survival").status,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn without_the_service_no_account_is_touched_on_delete() {
    let tmp = tempfile::tempdir().unwrap();
    let (w, agent) = world(tmp.path());
    let mut admin = with_server(&w);
    admin.post_csrf("/api/admin/servers/survival/delete", json!({}));
    assert!(!agent.sent().contains(&remove_account("survival")));
}

fn remove_folder(server: &str) -> AgentCommand {
    AgentCommand::RemoveServerFolder {
        server_id: ServerId::new(server).unwrap(),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_agent_deletes_the_folder_only_when_asked_to() {
    let tmp = tempfile::tempdir().unwrap();
    let (w, agent) = service_world(tmp.path());
    let mut admin = with_server(&w);
    // The default keeps the files.
    let r = admin.post_csrf("/api/admin/servers/survival/delete", json!({}));
    assert_eq!(r.body["files_deleted"], false);
    assert!(!agent.sent().contains(&remove_folder("survival")));
    // Asked to, the agent is told, after the account.
    new_server(&mut admin, "again", None);
    let r = admin.post_csrf(
        "/api/admin/servers/again/delete",
        json!({"delete_files": true}),
    );
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.body["files_deleted"], true);
    assert!(r.body.get("warning").is_none(), "{:?}", r.body);
    let sent = agent.sent();
    let account = sent
        .iter()
        .position(|c| c == &remove_account("again"))
        .unwrap();
    let folder = sent
        .iter()
        .position(|c| c == &remove_folder("again"))
        .unwrap();
    assert!(account < folder);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_folder_that_cannot_be_deleted_is_reported_not_a_reason_to_keep_the_server() {
    let tmp = tempfile::tempdir().unwrap();
    let (w, agent) = service_world(tmp.path());
    let mut admin = with_server(&w);
    // The first command after the delete is the account's; fail the folder's.
    agent.fail_next(AgentError::Failed("nothing to remove".into()));
    let r = admin.post_csrf(
        "/api/admin/servers/survival/delete",
        json!({"delete_files": true}),
    );
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.body["status"], "deleted");
    let warning = r.body["warning"].as_str().unwrap();
    assert!(warning.contains("exo-survival"), "{warning}");
    assert_eq!(
        admin.get("/api/servers/survival").status,
        StatusCode::NOT_FOUND
    );
}
