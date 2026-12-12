// SPDX-License-Identifier: AGPL-3.0-only
use exosphere_core::limits::{HostBudget, ServerLimits};
use exosphere_core::perm::{Permission, PermissionSet};
use exosphere_store::{
    AcceptError, Auth, AuthConfig, InviteOutcome, LoginError, LoginOutcome, ResetError,
    ServerError, ServerKind, Store, StoreError, INVITE_TTL, RESET_TTL,
};

const T0: u64 = 1_800_000_000;
const PW: &str = "correct horse battery staple";
const PW2: &str = "a completely different passphrase";
const IP: &str = "203.0.113.9";
const BUDGET: HostBudget = HostBudget {
    total_memory_mib: 28 * 1024,
    reserved_memory_mib: 4 * 1024,
    cpu_cores: 12,
    disk_gib: 400,
};

fn lim() -> ServerLimits {
    ServerLimits {
        memory_mib: 1024,
        cpu_cores: 1,
        disk_gib: 5,
    }
}

fn perms(keys: &[&str]) -> PermissionSet {
    PermissionSet::from_keys(keys.iter().copied()).unwrap()
}

struct F {
    s: Store,
    admin: i64,
    alice: i64,
    bob: i64,
}

/// boss (admin), alice (owner of "survival"), bob (subuser on "survival"),
/// and "bare", a server with no owner yet.
fn fixture() -> F {
    let mut s = Store::open_in_memory().unwrap();
    let admin = s.create_user("boss", PW, true, T0).unwrap();
    let alice = s.create_user("alice", PW, false, T0).unwrap();
    let bob = s.create_user("bob", PW, false, T0).unwrap();
    for (id, owner) in [("survival", Some(alice)), ("bare", None)] {
        s.create_server(admin, id, id, ServerKind::Java, lim(), owner, &BUDGET, T0)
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
    }
}

fn invited(o: InviteOutcome) -> exosphere_store::InviteCreated {
    match o {
        InviteOutcome::Invited(c) => c,
        other => panic!("expected an invite, got {other:?}"),
    }
}

#[test]
fn an_invite_creates_an_account_with_exactly_the_chosen_access() {
    let mut f = fixture();
    let c = invited(
        f.s.invite_to_server(
            f.alice,
            "survival",
            " Dana@Example.com ",
            perms(&["console.view", "files.read"]),
            false,
            T0,
        )
        .unwrap(),
    );
    assert_eq!(c.email, "dana@example.com");
    assert_eq!(c.expires_at, T0 + INVITE_TTL);
    assert_eq!(c.token.len(), 64);

    let p = f.s.invite_preview(&c.token, T0 + 5).unwrap().unwrap();
    assert_eq!(p.email, "dana@example.com");
    assert_eq!(p.server_name, "survival");
    assert_eq!(p.inviter, "alice");

    let done = f.s.accept_invite(&c.token, "dana", PW2, T0 + 10).unwrap();
    assert_eq!(done.user.email.as_deref(), Some("dana@example.com"));
    assert!(!done.user.is_admin);
    let (_, access) = f.s.access(done.user.id, "survival").unwrap();
    assert_eq!(access.permissions, perms(&["console.view", "files.read"]));

    // Single use.
    assert!(f.s.invite_preview(&c.token, T0 + 11).unwrap().is_none());
    assert!(matches!(
        f.s.accept_invite(&c.token, "dana2", PW2, T0 + 12),
        Err(AcceptError::InvalidLink)
    ));
    // Nothing else was created.
    assert!(f.s.find_user("dana2").unwrap().is_none());
    // And the token is not stored.
    let raw: String =
        f.s.conn_for_tests()
            .query_row("SELECT token_hash FROM invites", [], |r| r.get(0))
            .unwrap();
    assert_ne!(raw, c.token);
}

#[test]
fn only_owners_and_admins_can_invite_and_only_what_they_hold() {
    let mut f = fixture();
    // bob is a subuser.
    let e =
        f.s.invite_to_server(
            f.bob,
            "survival",
            "x@example.com",
            perms(&["console.view"]),
            false,
            T0,
        )
        .unwrap_err();
    assert!(matches!(e, ServerError::Forbidden(_)), "{e:?}");
    // carol has no access at all: the server does not exist for her.
    let carol = f.s.create_user("carol", PW, false, T0).unwrap();
    assert!(matches!(
        f.s.invite_to_server(
            carol,
            "survival",
            "x@example.com",
            perms(&["console.view"]),
            false,
            T0
        ),
        Err(ServerError::NotFound)
    ));
    // The owner of one server cannot invite to another.
    assert!(matches!(
        f.s.invite_to_server(
            f.alice,
            "bare",
            "x@example.com",
            perms(&["console.view"]),
            false,
            T0
        ),
        Err(ServerError::NotFound)
    ));
    // Input checks.
    for (email, p, confirm) in [
        ("not-an-email", perms(&["console.view"]), false),
        ("x@example.com", PermissionSet::empty(), false),
        (
            "x@example.com\r\nBcc: y@example.com",
            perms(&["console.view"]),
            false,
        ),
    ] {
        assert!(
            matches!(
                f.s.invite_to_server(f.alice, "survival", email, p, confirm, T0),
                Err(ServerError::Invalid(_))
            ),
            "{email:?}"
        );
    }
    // High-impact permissions need confirmation, like adding by username.
    assert!(matches!(
        f.s.invite_to_server(
            f.alice,
            "survival",
            "x@example.com",
            perms(&["files.write"]),
            false,
            T0
        ),
        Err(ServerError::HighImpactUnconfirmed(_))
    ));
    assert!(f
        .s
        .invite_to_server(
            f.alice,
            "survival",
            "x@example.com",
            perms(&["files.write"]),
            true,
            T0
        )
        .is_ok());
    // The admin can invite too.
    assert!(f
        .s
        .invite_to_server(
            f.admin,
            "survival",
            "y@example.com",
            perms(&["console.view"]),
            false,
            T0
        )
        .is_ok());
}

#[test]
fn an_address_that_already_has_an_account_is_added_directly() {
    let mut f = fixture();
    let carol =
        f.s.create_user_with_email("carol", PW, false, Some("carol@example.com"), T0)
            .unwrap();
    let out =
        f.s.invite_to_server(
            f.alice,
            "survival",
            "CAROL@example.com",
            perms(&["files.read"]),
            false,
            T0,
        )
        .unwrap();
    assert!(matches!(out, InviteOutcome::Added { ref user, .. } if user.id == carol));
    let (_, access) = f.s.access(carol, "survival").unwrap();
    assert!(access.check(Permission::FilesRead).is_ok());
    assert!(f
        .s
        .list_invites(f.alice, "survival", T0)
        .unwrap()
        .is_empty());

    // Admins and owners cannot be "invited".
    f.s.set_email(f.admin, Some("boss@example.com")).unwrap();
    f.s.set_email(f.alice, Some("alice@example.com")).unwrap();
    for e in ["boss@example.com", "alice@example.com"] {
        assert!(matches!(
            f.s.invite_to_server(f.alice, "survival", e, perms(&["console.view"]), false, T0),
            Err(ServerError::Invalid(_))
        ));
    }
}

#[test]
fn an_invite_dies_when_the_inviter_no_longer_may_send_it() {
    // Inviter disabled.
    let mut f = fixture();
    let c = invited(
        f.s.invite_to_server(
            f.alice,
            "survival",
            "d@example.com",
            perms(&["console.view"]),
            false,
            T0,
        )
        .unwrap(),
    );
    let mut auth = Auth::new(f.s, AuthConfig::default());
    auth.admin_set_disabled(f.admin, f.alice, true, T0 + 1)
        .unwrap();
    assert!(auth
        .store()
        .invite_preview(&c.token, T0 + 2)
        .unwrap()
        .is_none());
    assert!(matches!(
        auth.store_mut()
            .accept_invite(&c.token, "dana", PW2, T0 + 2),
        Err(AcceptError::InvalidLink)
    ));
    // Re-enabling brings it back: nothing was destroyed.
    auth.admin_set_disabled(f.admin, f.alice, false, T0 + 3)
        .unwrap();
    assert!(auth
        .store()
        .invite_preview(&c.token, T0 + 4)
        .unwrap()
        .is_some());

    // Inviter loses the server to another owner.
    let mut f = fixture();
    let c = invited(
        f.s.invite_to_server(
            f.alice,
            "survival",
            "d@example.com",
            perms(&["console.view"]),
            false,
            T0,
        )
        .unwrap(),
    );
    f.s.assign_owner(f.admin, "survival", f.bob, T0 + 1)
        .unwrap();
    assert!(f.s.invite_preview(&c.token, T0 + 2).unwrap().is_none());

    // Server deleted.
    let mut f = fixture();
    let c = invited(
        f.s.invite_to_server(
            f.alice,
            "survival",
            "d@example.com",
            perms(&["console.view"]),
            false,
            T0,
        )
        .unwrap(),
    );
    f.s.delete_server(f.admin, "survival", T0 + 1).unwrap();
    assert!(f.s.invite_preview(&c.token, T0 + 2).unwrap().is_none());
}

#[test]
fn invites_expire_and_can_be_revoked_and_replaced() {
    let mut f = fixture();
    let c = invited(
        f.s.invite_to_server(
            f.alice,
            "survival",
            "d@example.com",
            perms(&["console.view"]),
            false,
            T0,
        )
        .unwrap(),
    );
    assert!(f
        .s
        .invite_preview(&c.token, T0 + INVITE_TTL - 1)
        .unwrap()
        .is_some());
    assert!(f
        .s
        .invite_preview(&c.token, T0 + INVITE_TTL)
        .unwrap()
        .is_none());

    // Listing shows pending ones to owners only.
    let list = f.s.list_invites(f.alice, "survival", T0 + 1).unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].email, "d@example.com");
    assert_eq!(list[0].invited_by, "alice");
    assert!(f.s.list_invites(f.bob, "survival", T0 + 1).is_err());

    // A second invite to the same address replaces the first.
    let c2 = invited(
        f.s.invite_to_server(
            f.alice,
            "survival",
            "d@example.com",
            perms(&["files.read"]),
            false,
            T0 + 2,
        )
        .unwrap(),
    );
    assert!(f.s.invite_preview(&c.token, T0 + 3).unwrap().is_none());
    assert!(f.s.invite_preview(&c2.token, T0 + 3).unwrap().is_some());
    assert_eq!(
        f.s.list_invites(f.alice, "survival", T0 + 3).unwrap().len(),
        1
    );

    // Revoking: not by a subuser, not across servers, works for owner.
    assert!(f.s.revoke_invite(f.bob, "survival", c2.id, T0 + 4).is_err());
    assert!(matches!(
        f.s.revoke_invite(f.admin, "bare", c2.id, T0 + 4),
        Err(ServerError::NotFound)
    ));
    f.s.revoke_invite(f.alice, "survival", c2.id, T0 + 4)
        .unwrap();
    assert!(f.s.invite_preview(&c2.token, T0 + 5).unwrap().is_none());
    assert!(matches!(
        f.s.revoke_invite(f.alice, "survival", c2.id, T0 + 6),
        Err(ServerError::NotFound)
    ));
}

#[test]
fn a_mistake_while_accepting_does_not_burn_the_invite() {
    let mut f = fixture();
    let c = invited(
        f.s.invite_to_server(
            f.alice,
            "survival",
            "d@example.com",
            perms(&["console.view"]),
            false,
            T0,
        )
        .unwrap(),
    );
    // Weak password, bad username, taken username.
    assert!(matches!(
        f.s.accept_invite(&c.token, "dana", "short", T0 + 1),
        Err(AcceptError::Store(StoreError::Password(_)))
    ));
    assert!(matches!(
        f.s.accept_invite(&c.token, "d!", PW2, T0 + 1),
        Err(AcceptError::Store(StoreError::InvalidUsername))
    ));
    assert!(matches!(
        f.s.accept_invite(&c.token, "BOB", PW2, T0 + 1),
        Err(AcceptError::Store(StoreError::UsernameTaken))
    ));
    assert!(f.s.invite_preview(&c.token, T0 + 2).unwrap().is_some());
    assert!(f.s.accept_invite(&c.token, "dana", PW2, T0 + 3).is_ok());

    // If the address got an account some other way meanwhile, accepting fails
    // cleanly and creates nothing.
    let c = invited(
        f.s.invite_to_server(
            f.alice,
            "survival",
            "e@example.com",
            perms(&["console.view"]),
            false,
            T0 + 4,
        )
        .unwrap(),
    );
    f.s.create_user_with_email("eve", PW, false, Some("e@example.com"), T0 + 5)
        .unwrap();
    assert!(matches!(
        f.s.accept_invite(&c.token, "eve2", PW2, T0 + 6),
        Err(AcceptError::Store(StoreError::EmailTaken))
    ));
    assert!(f.s.find_user("eve2").unwrap().is_none());
}

#[test]
fn unknown_tokens_are_just_invalid() {
    let mut f = fixture();
    for t in ["", "x", &"0".repeat(64), "' OR 1=1 --"] {
        assert!(f.s.invite_preview(t, T0).unwrap().is_none());
        assert!(matches!(
            f.s.accept_invite(t, "dana", PW2, T0),
            Err(AcceptError::InvalidLink)
        ));
    }
}

#[test]
fn invitations_are_rate_limited_and_revoking_does_not_reset_the_count() {
    let mut f = fixture();
    // Per inviter per hour: 10.
    for i in 0..10 {
        f.s.invite_to_server(
            f.alice,
            "survival",
            &format!("u{i}@example.com"),
            perms(&["console.view"]),
            false,
            T0 + i,
        )
        .unwrap();
    }
    let e =
        f.s.invite_to_server(
            f.alice,
            "survival",
            "u10@example.com",
            perms(&["console.view"]),
            false,
            T0 + 11,
        )
        .unwrap_err();
    assert!(matches!(e, ServerError::RateLimited(_)), "{e:?}");
    // Revoking everything does not free the budget.
    for p in f.s.list_invites(f.alice, "survival", T0 + 12).unwrap() {
        f.s.revoke_invite(f.alice, "survival", p.id, T0 + 12)
            .unwrap();
    }
    assert!(matches!(
        f.s.invite_to_server(
            f.alice,
            "survival",
            "u11@example.com",
            perms(&["console.view"]),
            false,
            T0 + 13
        ),
        Err(ServerError::RateLimited(_))
    ));
    // An hour later there is room again.
    assert!(f
        .s
        .invite_to_server(
            f.alice,
            "survival",
            "u11@example.com",
            perms(&["console.view"]),
            false,
            T0 + 3700
        )
        .is_ok());

    // Per recipient per day: 3, however many different inviters.
    let mut f = fixture();
    for i in 0..3 {
        f.s.invite_to_server(
            f.alice,
            "survival",
            "same@example.com",
            perms(&["console.view"]),
            false,
            T0 + i,
        )
        .unwrap();
    }
    assert!(matches!(
        f.s.invite_to_server(
            f.admin,
            "survival",
            "same@example.com",
            perms(&["console.view"]),
            false,
            T0 + 5
        ),
        Err(ServerError::RateLimited(_))
    ));
}

#[test]
fn the_host_admin_can_invite_a_first_owner() {
    let mut f = fixture();
    // Not for servers that already have an owner, and not by non-admins.
    assert!(matches!(
        f.s.invite_owner(f.admin, "survival", "o@example.com", T0),
        Err(ServerError::Invalid(_))
    ));
    assert!(matches!(
        f.s.invite_owner(f.alice, "bare", "o@example.com", T0),
        Err(ServerError::Forbidden(_))
    ));
    let c1 = invited(
        f.s.invite_owner(f.admin, "bare", "o@example.com", T0)
            .unwrap(),
    );
    assert!(c1.as_owner);
    // A newer owner invite replaces the older one.
    let c2 = invited(
        f.s.invite_owner(f.admin, "bare", "p@example.com", T0 + 1)
            .unwrap(),
    );
    assert!(f.s.invite_preview(&c1.token, T0 + 2).unwrap().is_none());
    let p = f.s.invite_preview(&c2.token, T0 + 2).unwrap().unwrap();
    assert!(p.as_owner);

    let done = f.s.accept_invite(&c2.token, "pat", PW2, T0 + 3).unwrap();
    let (server, access) = f.s.access(done.user.id, "bare").unwrap();
    assert_eq!(server.owner_id, Some(done.user.id));
    assert!(access.check(Permission::FilesWrite).is_ok());
    // Owners still cannot create servers.
    assert!(f
        .s
        .create_server(
            done.user.id,
            "mine",
            "Mine",
            ServerKind::Java,
            lim(),
            None,
            &BUDGET,
            T0 + 4
        )
        .is_err());

    // An existing account is assigned directly.
    f.s.create_server(
        f.admin,
        "bare2",
        "Bare 2",
        ServerKind::Java,
        lim(),
        None,
        &BUDGET,
        T0 + 5,
    )
    .unwrap();
    f.s.set_email(f.bob, Some("bob@example.com")).unwrap();
    assert!(matches!(
        f.s.invite_owner(f.admin, "bare2", "bob@example.com", T0 + 6)
            .unwrap(),
        InviteOutcome::Assigned { .. }
    ));
    assert_eq!(f.s.access(f.bob, "bare2").unwrap().0.owner_id, Some(f.bob));
}

#[test]
fn an_owner_invite_is_void_if_the_server_got_an_owner_meanwhile() {
    let mut f = fixture();
    let c = invited(
        f.s.invite_owner(f.admin, "bare", "o@example.com", T0)
            .unwrap(),
    );
    f.s.assign_owner(f.admin, "bare", f.bob, T0 + 1).unwrap();
    assert!(matches!(
        f.s.accept_invite(&c.token, "olly", PW2, T0 + 2),
        Err(AcceptError::InvalidLink)
    ));
    assert!(f.s.find_user("olly").unwrap().is_none());
}

// ---- password reset ----

fn auth_with_users() -> (Auth, i64, i64) {
    let mut s = Store::open_in_memory().unwrap();
    let admin = s
        .create_user_with_email("boss", PW, true, Some("boss@example.com"), T0)
        .unwrap();
    let alice = s
        .create_user_with_email("alice", PW, false, Some("alice@example.com"), T0)
        .unwrap();
    (Auth::new(s, AuthConfig::default()), admin, alice)
}

#[test]
fn password_reset_flow() {
    let (mut a, _, alice) = auth_with_users();
    // A session that must not survive.
    let LoginOutcome::SignedIn(old) = a.login_password("alice", PW, IP, "ua", T0).unwrap() else {
        panic!()
    };

    let r = a
        .request_password_reset(" Alice@Example.com ", IP, T0 + 10)
        .unwrap()
        .unwrap();
    assert_eq!(r.user.id, alice);
    assert_eq!(r.email, "alice@example.com");

    assert!(a.store().reset_is_valid(&r.token, T0 + 11).unwrap());
    // Weak password: refused, link still good.
    assert!(matches!(
        a.reset_password(&r.token, "short", IP, T0 + 12),
        Err(ResetError::Password(_))
    ));
    let user = a.reset_password(&r.token, PW2, IP, T0 + 13).unwrap();
    assert_eq!(user.id, alice);

    // Old session gone, old password dead, new password works, link used up.
    assert!(a.check_session(&old.token, T0 + 14).is_err());
    assert!(matches!(
        a.login_password("alice", PW, IP, "ua", T0 + 15),
        Err(LoginError::InvalidCredentials)
    ));
    assert!(a.login_password("alice", PW2, IP, "ua", T0 + 16).is_ok());
    assert!(matches!(
        a.reset_password(&r.token, PW, IP, T0 + 17),
        Err(ResetError::InvalidLink)
    ));
}

#[test]
fn password_reset_links_expire_and_only_the_newest_works() {
    let (mut a, _, _) = auth_with_users();
    let r1 = a
        .request_password_reset("alice@example.com", IP, T0)
        .unwrap()
        .unwrap();
    let r2 = a
        .request_password_reset("alice@example.com", IP, T0 + 5)
        .unwrap()
        .unwrap();
    assert!(matches!(
        a.reset_password(&r1.token, PW2, IP, T0 + 6),
        Err(ResetError::InvalidLink)
    ));
    assert!(matches!(
        a.reset_password(&r2.token, PW2, IP, T0 + 5 + RESET_TTL),
        Err(ResetError::InvalidLink)
    ));
    assert!(a
        .reset_password(&r2.token, PW2, IP, T0 + 5 + RESET_TTL - 1)
        .is_ok());
}

#[test]
fn password_reset_is_not_available_to_admins_disabled_or_unknown_addresses() {
    let (mut a, admin, alice) = auth_with_users();
    assert!(a
        .request_password_reset("boss@example.com", IP, T0)
        .unwrap()
        .is_none());
    assert!(a
        .request_password_reset("nobody@example.com", IP, T0)
        .unwrap()
        .is_none());
    assert!(a
        .request_password_reset("garbage", IP, T0)
        .unwrap()
        .is_none());
    a.admin_set_disabled(admin, alice, true, T0).unwrap();
    assert!(a
        .request_password_reset("alice@example.com", IP, T0 + 1)
        .unwrap()
        .is_none());
    // Nothing was written for any of those.
    let n: i64 = a
        .store()
        .conn_for_tests()
        .query_row("SELECT COUNT(*) FROM password_resets", [], |r| r.get(0))
        .unwrap();
    assert_eq!(n, 0);
}

#[test]
fn a_link_for_an_account_disabled_afterwards_does_not_work() {
    let (mut a, admin, alice) = auth_with_users();
    let r = a
        .request_password_reset("alice@example.com", IP, T0)
        .unwrap()
        .unwrap();
    a.admin_set_disabled(admin, alice, true, T0 + 1).unwrap();
    assert!(matches!(
        a.reset_password(&r.token, PW2, IP, T0 + 2),
        Err(ResetError::InvalidLink)
    ));
}

#[test]
fn password_reset_requests_are_limited_per_account_and_per_address() {
    let (mut a, _, _) = auth_with_users();
    // 3 per account per hour, from varying addresses.
    for i in 0..3u64 {
        assert!(a
            .request_password_reset("alice@example.com", &format!("198.51.100.{i}"), T0 + i)
            .unwrap()
            .is_some());
    }
    assert!(a
        .request_password_reset("alice@example.com", "198.51.100.9", T0 + 4)
        .unwrap()
        .is_none());
    assert!(a
        .request_password_reset("alice@example.com", "198.51.100.9", T0 + 3700)
        .unwrap()
        .is_some());

    // One address asking for many accounts gets locked out.
    let mut locked = false;
    for i in 0..20u64 {
        match a.request_password_reset(&format!("x{i}@example.com"), "192.0.2.1", T0 + 10_000 + i) {
            Err(ResetError::Locked(_)) => {
                locked = true;
                break;
            }
            Ok(None) => {}
            other => panic!("unexpected {other:?}"),
        }
    }
    assert!(locked, "no lockout after 20 requests from one address");
}

#[test]
fn guessing_reset_tokens_locks_the_address_out() {
    let (mut a, _, _) = auth_with_users();
    let mut locked = false;
    for i in 0..20u64 {
        match a.reset_password(&format!("{i:064}"), PW2, "192.0.2.77", T0 + i) {
            Err(ResetError::InvalidLink) => {}
            Err(ResetError::Locked(_)) => {
                locked = true;
                break;
            }
            other => panic!("unexpected {other:?}"),
        }
    }
    assert!(locked);
}

#[test]
fn a_reset_does_not_bypass_two_factor() {
    use exosphere_auth::totp::Secret;
    let (mut a, _, alice) = auth_with_users();
    let secret = Secret::generate();
    a.store_mut()
        .conn_for_tests()
        .execute(
            "UPDATE users SET totp_secret = ?2, totp_enabled = 1 WHERE id = ?1",
            rusqlite::params![alice, secret.to_base32()],
        )
        .unwrap();
    let r = a
        .request_password_reset("alice@example.com", IP, T0)
        .unwrap()
        .unwrap();
    a.reset_password(&r.token, PW2, IP, T0 + 1).unwrap();
    // The new password gets only as far as the code prompt.
    match a.login_password("alice", PW2, IP, "ua", T0 + 2).unwrap() {
        LoginOutcome::NeedsCode { .. } => {}
        other => panic!("expected a code prompt, got {other:?}"),
    }
}
