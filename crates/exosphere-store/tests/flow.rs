// SPDX-License-Identifier: AGPL-3.0-only
use exosphere_auth::totp::{self, Secret};
use exosphere_store::{
    AdminError, Auth, AuthConfig, LoginError, LoginOutcome, SessionError, Store, StoreError,
    PENDING_SECONDS,
};

const T0: u64 = 1_800_000_000; // a multiple of 30, so steps are easy to reason about
const PW: &str = "correct horse battery staple";
const IP: &str = "203.0.113.9";
const UA: &str = "test-agent";

/// Opens a file database with its key file next to it, as the panel does.
fn open_at(path: &std::path::Path) -> Store {
    let key = exosphere_store::load_or_create_key(&path.with_extension("key")).unwrap();
    Store::open(path, key).unwrap()
}

fn auth() -> Auth {
    Auth::new(Store::open_in_memory().unwrap(), AuthConfig::default())
}

fn code_at(secret_b32: &str, now: u64) -> String {
    let s = Secret::from_base32(secret_b32).unwrap();
    format!("{:06}", totp::hotp(&s, totp::step_at(now), 6))
}

/// Creates an admin who has finished 2FA enrolment. Returns (user id, secret, recovery codes, session token).
fn enrolled_admin(a: &mut Auth, name: &str, now: u64) -> (i64, String, Vec<String>, String) {
    let id = a.store_mut().create_user(name, PW, true, now).unwrap();
    let LoginOutcome::MustEnroll { pending } = a.login_password(name, PW, IP, UA, now).unwrap()
    else {
        panic!("admin must be asked to enrol")
    };
    let start = a.enroll_start(&pending.token, now).unwrap();
    let (codes, session) = a
        .enroll_confirm(
            &pending.token,
            &code_at(&start.secret_base32, now),
            IP,
            UA,
            now,
        )
        .unwrap();
    (
        id,
        start.secret_base32,
        codes,
        session.expect("enrolment signs in").token,
    )
}

#[test]
fn admin_must_enrol_then_signs_in_with_a_code() {
    let mut a = auth();
    let (id, secret, codes, token) = enrolled_admin(&mut a, "boss", T0);
    assert_eq!(codes.len(), 10);
    let info = a.check_session(&token, T0 + 1).unwrap();
    assert_eq!(info.user.id, id);
    assert!(info.user.is_admin && info.user.totp_enabled);

    // Next sign-in needs the code.
    let now = T0 + 100;
    let LoginOutcome::NeedsCode { pending } = a.login_password("boss", PW, IP, UA, now).unwrap()
    else {
        panic!()
    };
    assert!(
        matches!(
            a.check_session(&pending.token, now),
            Err(SessionError::NotSignedIn)
        ),
        "pending is not a session"
    );
    let full = a
        .login_code(&pending.token, &code_at(&secret, now), IP, UA, now)
        .unwrap();
    assert!(a.check_session(&full.token, now).is_ok());
    // The pending token is spent.
    assert!(matches!(
        a.login_code(&pending.token, &code_at(&secret, now), IP, UA, now),
        Err(LoginError::PendingExpired)
    ));
}

#[test]
fn a_used_code_cannot_be_replayed_even_on_a_new_sign_in() {
    let mut a = auth();
    let (_, secret, _, _) = enrolled_admin(&mut a, "boss", T0);
    let now = T0 + 60;
    let code = code_at(&secret, now);

    let LoginOutcome::NeedsCode { pending } = a.login_password("boss", PW, IP, UA, now).unwrap()
    else {
        panic!()
    };
    a.login_code(&pending.token, &code, IP, UA, now).unwrap();

    let LoginOutcome::NeedsCode { pending } = a.login_password("boss", PW, IP, UA, now).unwrap()
    else {
        panic!()
    };
    assert!(matches!(
        a.login_code(&pending.token, &code, IP, UA, now),
        Err(LoginError::InvalidCode)
    ));
    // The enrolment code (an earlier step) is refused too.
    let old = code_at(&secret, T0);
    assert!(matches!(
        a.login_code(&pending.token, &old, IP, UA, now),
        Err(LoginError::InvalidCode)
    ));
}

#[test]
fn recovery_codes_work_once() {
    let mut a = auth();
    let (_, _, codes, _) = enrolled_admin(&mut a, "boss", T0);
    let now = T0 + 10;
    let LoginOutcome::NeedsCode { pending } = a.login_password("boss", PW, IP, UA, now).unwrap()
    else {
        panic!()
    };
    // Dashes and case do not matter.
    a.login_code(
        &pending.token,
        &codes[3].to_uppercase().replace('-', " "),
        IP,
        UA,
        now,
    )
    .unwrap();

    let LoginOutcome::NeedsCode { pending } = a.login_password("boss", PW, IP, UA, now).unwrap()
    else {
        panic!()
    };
    assert!(matches!(
        a.login_code(&pending.token, &codes[3], IP, UA, now),
        Err(LoginError::InvalidCode)
    ));
    a.login_code(&pending.token, &codes[4], IP, UA, now)
        .unwrap();
}

#[test]
fn wrong_user_and_wrong_password_look_identical_and_get_locked() {
    let mut a = auth();
    a.store_mut().create_user("alice", PW, false, T0).unwrap();
    let e1 = a
        .login_password("alice", "not the password!!", IP, UA, T0)
        .unwrap_err();
    let e2 = a
        .login_password("nobody", "not the password!!", IP, UA, T0)
        .unwrap_err();
    assert_eq!(e1.to_string(), e2.to_string());
    assert!(
        matches!(e1, LoginError::InvalidCredentials)
            && matches!(e2, LoginError::InvalidCredentials)
    );

    // Five free failures for this account name (one so far), each from a
    // different address so only the account-name lock is in play. The sixth
    // wrong answer starts a 30 second lockout.
    for i in 0..4 {
        let ip = format!("192.0.2.{i}");
        assert!(matches!(
            a.login_password("alice", "nope nope nope nope", &ip, UA, T0),
            Err(LoginError::InvalidCredentials)
        ));
    }
    assert!(matches!(
        a.login_password("alice", "nope nope nope nope", "192.0.2.50", UA, T0),
        Err(LoginError::Locked(exosphere_auth::throttle::Locked(30)))
    ));
    // Even the correct password is refused while locked, from any address.
    assert!(matches!(
        a.login_password("alice", PW, "198.51.100.1", UA, T0 + 1),
        Err(LoginError::Locked(_))
    ));
    // Later it works again.
    assert!(a
        .login_password("alice", PW, "198.51.100.1", UA, T0 + 3600)
        .is_ok());
}

#[test]
fn one_address_is_locked_after_many_guesses_across_accounts() {
    let mut a = auth();
    for i in 0..5 {
        let _ = a.login_password(&format!("ghost{i}"), "nope nope nope nope", IP, UA, T0);
    }
    let _ = a.login_password("ghost9", "nope nope nope nope", IP, UA, T0);
    assert!(matches!(
        a.login_password("ghost10", "x", IP, UA, T0 + 1),
        Err(LoginError::Locked(_))
    ));
    // Another address is unaffected.
    assert!(matches!(
        a.login_password("ghost10", "x", "198.51.100.77", UA, T0 + 1),
        Err(LoginError::InvalidCredentials)
    ));
}

#[test]
fn ordinary_user_without_2fa_signs_straight_in() {
    let mut a = auth();
    a.store_mut().create_user("alice", PW, false, T0).unwrap();
    let LoginOutcome::SignedIn(s) = a.login_password("ALICE", PW, IP, UA, T0).unwrap() else {
        panic!("usernames ignore case")
    };
    let info = a.check_session(&s.token, T0).unwrap();
    assert!(!info.user.is_admin);
    assert_eq!(info.csrf, s.csrf);
}

#[test]
fn ordinary_user_can_add_2fa_later_and_other_sessions_are_signed_out() {
    let mut a = auth();
    a.store_mut().create_user("alice", PW, false, T0).unwrap();
    let LoginOutcome::SignedIn(s1) = a.login_password("alice", PW, IP, UA, T0).unwrap() else {
        panic!()
    };
    let LoginOutcome::SignedIn(s2) = a.login_password("alice", PW, IP, UA, T0).unwrap() else {
        panic!()
    };
    let start = a.enroll_start(&s1.token, T0).unwrap();
    assert!(start
        .otpauth_uri
        .starts_with("otpauth://totp/Exosphere%20Panel:alice?secret="));
    assert!(matches!(
        a.enroll_confirm(&s1.token, "000000", IP, UA, T0),
        Err(LoginError::InvalidCode)
    ));
    let (codes, new_session) = a
        .enroll_confirm(&s1.token, &code_at(&start.secret_base32, T0), IP, UA, T0)
        .unwrap();
    assert_eq!(codes.len(), 10);
    assert!(new_session.is_none());
    assert!(a.check_session(&s1.token, T0).is_ok());
    assert!(matches!(
        a.check_session(&s2.token, T0),
        Err(SessionError::NotSignedIn)
    ));
    assert!(matches!(
        a.enroll_start(&s1.token, T0),
        Err(LoginError::AlreadyEnrolled)
    ));
}

#[test]
fn disabled_accounts_cannot_sign_in_and_lose_their_sessions() {
    let mut a = auth();
    let (admin, ..) = enrolled_admin(&mut a, "boss", T0);
    let alice = a.store_mut().create_user("alice", PW, false, T0).unwrap();
    let LoginOutcome::SignedIn(s) = a.login_password("alice", PW, IP, UA, T0).unwrap() else {
        panic!()
    };

    a.admin_set_disabled(admin, alice, true, T0).unwrap();
    assert!(matches!(
        a.check_session(&s.token, T0),
        Err(SessionError::NotSignedIn)
    ));
    // Same answer as a wrong password: no hint that the account exists.
    assert!(matches!(
        a.login_password("alice", PW, IP, UA, T0),
        Err(LoginError::InvalidCredentials)
    ));
    a.admin_set_disabled(admin, alice, false, T0).unwrap();
    assert!(a.login_password("alice", PW, IP, UA, T0 + 1).is_ok());
}

#[test]
fn session_expiry_idle_absolute_and_sliding() {
    let mut a = auth();
    a.store_mut().create_user("alice", PW, false, T0).unwrap();
    let LoginOutcome::SignedIn(s) = a.login_password("alice", PW, IP, UA, T0).unwrap() else {
        panic!()
    };
    // Activity keeps it alive past the idle limit...
    let mut t = T0;
    for _ in 0..6 {
        t += 11 * 3600;
        a.check_session(&s.token, t).unwrap();
    }
    // ...but not past the absolute limit (14 days for users).
    let LoginOutcome::SignedIn(s2) = a.login_password("alice", PW, IP, UA, T0).unwrap() else {
        panic!()
    };
    let mut t = T0;
    let err = loop {
        t += 11 * 3600;
        if let Err(e) = a.check_session(&s2.token, t) {
            break e;
        }
    };
    assert!(
        matches!(
            err,
            SessionError::Expired(exosphere_auth::session::Expired::TooOld)
        ),
        "{err:?}"
    );
    assert!(t - T0 <= 14 * 24 * 3600 + 11 * 3600);
    // Gone for good, not just refused once.
    assert!(matches!(
        a.check_session(&s2.token, T0 + 1),
        Err(SessionError::NotSignedIn)
    ));

    // Idle: nothing for longer than the limit.
    let LoginOutcome::SignedIn(s3) = a.login_password("alice", PW, IP, UA, T0).unwrap() else {
        panic!()
    };
    assert!(matches!(
        a.check_session(&s3.token, T0 + 13 * 3600),
        Err(SessionError::Expired(
            exosphere_auth::session::Expired::Idle
        ))
    ));
}

#[test]
fn admin_sessions_are_short() {
    let mut a = auth();
    let (_, _, _, token) = enrolled_admin(&mut a, "boss", T0);
    assert!(a.check_session(&token, T0 + 29 * 60).is_ok());
    assert!(matches!(
        a.check_session(&token, T0 + 29 * 60 + 31 * 60),
        Err(SessionError::Expired(_))
    ));
}

#[test]
fn half_finished_sign_in_times_out_and_dies_after_too_many_wrong_codes() {
    let mut a = auth();
    let (_, secret, ..) = enrolled_admin(&mut a, "boss", T0);

    let now = T0 + 100;
    let LoginOutcome::NeedsCode { pending } = a.login_password("boss", PW, IP, UA, now).unwrap()
    else {
        panic!()
    };
    let late = now + PENDING_SECONDS;
    assert!(matches!(
        a.login_code(&pending.token, &code_at(&secret, late), IP, UA, late),
        Err(LoginError::PendingExpired)
    ));

    // Guessing codes: the sign-in is thrown away once the lockout begins.
    let LoginOutcome::NeedsCode { pending } = a
        .login_password("boss", PW, "198.51.100.5", UA, now)
        .unwrap()
    else {
        panic!()
    };
    let mut result = None;
    for _ in 0..8 {
        match a.login_code(&pending.token, "000000", "198.51.100.5", UA, now) {
            Err(LoginError::InvalidCode) => continue,
            other => {
                result = Some(other);
                break;
            }
        }
    }
    assert!(
        matches!(result, Some(Err(LoginError::Locked(_)))),
        "{result:?}"
    );
    // Even the right code no longer works on that pending sign-in.
    assert!(matches!(
        a.login_code(
            &pending.token,
            &code_at(&secret, now),
            "198.51.100.5",
            UA,
            now
        ),
        Err(LoginError::PendingExpired)
    ));
}

#[test]
fn tokens_are_not_stored_in_the_database() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("panel.db");
    let mut a = Auth::new(open_at(&path), AuthConfig::default());
    a.store_mut().create_user("alice", PW, false, T0).unwrap();
    let LoginOutcome::SignedIn(s) = a.login_password("alice", PW, IP, UA, T0).unwrap() else {
        panic!()
    };
    drop(a);

    // Checkpoint is automatic on close; read the raw bytes of db and wal.
    for name in ["panel.db", "panel.db-wal"] {
        if let Ok(bytes) = std::fs::read(dir.path().join(name)) {
            let text = String::from_utf8_lossy(&bytes);
            assert!(
                !text.contains(&s.token),
                "raw session token found in {name}"
            );
            assert!(!text.contains(PW), "password found in {name}");
        }
    }
    // And the database survives a restart.
    let mut a = Auth::new(open_at(&path), AuthConfig::default());
    assert!(a.check_session(&s.token, T0 + 5).is_ok());
}

#[test]
fn change_password_checks_old_one_and_signs_out_other_devices() {
    let mut a = auth();
    a.store_mut().create_user("alice", PW, false, T0).unwrap();
    let LoginOutcome::SignedIn(s1) = a.login_password("alice", PW, IP, UA, T0).unwrap() else {
        panic!()
    };
    let LoginOutcome::SignedIn(s2) = a.login_password("alice", PW, IP, UA, T0).unwrap() else {
        panic!()
    };

    assert!(matches!(
        a.change_password(
            &s1.token,
            "wrong wrong wrong",
            "a brand new passphrase",
            IP,
            T0
        ),
        Err(LoginError::InvalidCredentials)
    ));
    assert!(matches!(
        a.change_password(&s1.token, PW, "short", IP, T0),
        Err(LoginError::Password(_))
    ));
    a.change_password(&s1.token, PW, "a brand new passphrase", IP, T0)
        .unwrap();

    assert!(a.check_session(&s1.token, T0).is_ok());
    assert!(matches!(
        a.check_session(&s2.token, T0),
        Err(SessionError::NotSignedIn)
    ));
    assert!(matches!(
        a.login_password("alice", PW, IP, UA, T0 + 1),
        Err(LoginError::InvalidCredentials)
    ));
    assert!(a
        .login_password("alice", "a brand new passphrase", IP, UA, T0 + 2)
        .is_ok());
}

#[test]
fn admin_actions_need_an_admin_and_have_guard_rails() {
    let mut a = auth();
    let (admin, ..) = enrolled_admin(&mut a, "boss", T0);
    let alice = a.store_mut().create_user("alice", PW, false, T0).unwrap();
    let bob = a.store_mut().create_user("bob", PW, false, T0).unwrap();

    assert!(matches!(
        a.admin_set_disabled(alice, bob, true, T0),
        Err(AdminError::NotAdmin)
    ));
    assert!(matches!(
        a.admin_reset_password(alice, bob, "another long passphrase", T0),
        Err(AdminError::NotAdmin)
    ));
    assert!(matches!(
        a.admin_reset_2fa(alice, bob, T0),
        Err(AdminError::NotAdmin)
    ));
    assert!(matches!(
        a.admin_set_disabled(admin, admin, true, T0),
        Err(AdminError::Refused(_))
    ));
    assert!(matches!(
        a.admin_reset_2fa(admin, admin, T0),
        Err(AdminError::Refused(_))
    ));
    assert!(matches!(
        a.admin_set_disabled(admin, 9999, true, T0),
        Err(AdminError::NotFound)
    ));
    assert!(matches!(
        a.admin_reset_password(admin, bob, "short", T0),
        Err(AdminError::Password(_))
    ));

    let LoginOutcome::SignedIn(s) = a.login_password("bob", PW, IP, UA, T0).unwrap() else {
        panic!()
    };
    a.admin_reset_password(admin, bob, "another long passphrase", T0)
        .unwrap();
    assert!(matches!(
        a.check_session(&s.token, T0),
        Err(SessionError::NotSignedIn)
    ));
    assert!(a
        .login_password("bob", "another long passphrase", IP, UA, T0)
        .is_ok());
}

#[test]
fn admin_can_reset_a_users_lost_2fa() {
    let mut a = auth();
    let (admin, ..) = enrolled_admin(&mut a, "boss", T0);
    let alice = a.store_mut().create_user("alice", PW, false, T0).unwrap();
    let LoginOutcome::SignedIn(s) = a.login_password("alice", PW, IP, UA, T0).unwrap() else {
        panic!()
    };
    let start = a.enroll_start(&s.token, T0).unwrap();
    a.enroll_confirm(&s.token, &code_at(&start.secret_base32, T0), IP, UA, T0)
        .unwrap();
    assert!(matches!(
        a.login_password("alice", PW, IP, UA, T0 + 60),
        Ok(LoginOutcome::NeedsCode { .. })
    ));

    a.admin_reset_2fa(admin, alice, T0 + 61).unwrap();
    assert!(matches!(
        a.login_password("alice", PW, IP, UA, T0 + 62),
        Ok(LoginOutcome::SignedIn(_))
    ));
}

#[test]
fn first_admin_can_only_be_bootstrapped_once() {
    let mut a = auth();
    a.store_mut().bootstrap_admin("boss", PW, T0).unwrap();
    assert!(matches!(
        a.store_mut().bootstrap_admin("second", PW, T0),
        Err(StoreError::AdminExists)
    ));
}

#[test]
fn usernames_and_passwords_are_validated() {
    let mut a = auth();
    let s = a.store_mut();
    assert!(matches!(
        s.create_user("ab", PW, false, T0),
        Err(StoreError::InvalidUsername)
    ));
    assert!(matches!(
        s.create_user("has space", PW, false, T0),
        Err(StoreError::InvalidUsername)
    ));
    assert!(matches!(
        s.create_user("bad'; drop table users;--", PW, false, T0),
        Err(StoreError::InvalidUsername)
    ));
    assert!(matches!(
        s.create_user("alice", "short", false, T0),
        Err(StoreError::Password(_))
    ));
    s.create_user("alice", PW, false, T0).unwrap();
    assert!(matches!(
        s.create_user("ALICE", PW, false, T0),
        Err(StoreError::UsernameTaken)
    ));
}

#[test]
fn audit_log_records_sign_ins_and_failures_without_secrets() {
    let mut a = auth();
    a.store_mut().create_user("alice", PW, false, T0).unwrap();
    let _ = a.login_password("alice", "wrong wrong wrong", IP, UA, T0);
    let LoginOutcome::SignedIn(s) = a.login_password("alice", PW, IP, UA, T0 + 1).unwrap() else {
        panic!()
    };
    a.logout(&s.token, IP, T0 + 2).unwrap();
    let log = a.store().recent_audit(10).unwrap();
    let actions: Vec<_> = log.iter().map(|e| e.action.as_str()).collect();
    assert_eq!(actions, ["logout", "login", "login_failed"]);
    let everything = format!("{log:?}");
    assert!(
        !everything.contains("wrong wrong")
            && !everything.contains(PW)
            && !everything.contains(&s.token)
    );
    assert!(matches!(
        a.check_session(&s.token, T0 + 3),
        Err(SessionError::NotSignedIn)
    ));
}

#[test]
fn a_database_from_a_newer_version_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("panel.db");
    drop(open_at(&path));
    let conn = rusqlite::Connection::open(&path).unwrap();
    conn.execute_batch("PRAGMA user_version = 999").unwrap();
    drop(conn);
    let key = exosphere_store::load_or_create_key(&path.with_extension("key")).unwrap();
    assert!(matches!(Store::open(&path, key), Err(StoreError::TooNew)));
}

#[test]
fn administrators_cannot_sign_in_over_the_internet() {
    let mut a = auth();
    enrolled_admin(&mut a, "boss", T0);
    let now = T0 + 100;
    // Right password, but from the remote door: same answer as a wrong one.
    let e = a
        .login_password_remote("boss", PW, IP, UA, now)
        .unwrap_err();
    assert!(matches!(e, LoginError::InvalidCredentials));
    let log = a.store().recent_audit(1).unwrap();
    assert_eq!(log[0].action, "login_refused_admin_remote");
    // From the host PC it works as normal, and ordinary users work remotely.
    assert!(matches!(
        a.login_password("boss", PW, IP, UA, now),
        Ok(LoginOutcome::NeedsCode { .. })
    ));
    a.store_mut().create_user("alice", PW, false, now).unwrap();
    assert!(matches!(
        a.login_password_remote("alice", PW, IP, UA, now),
        Ok(LoginOutcome::SignedIn(_))
    ));
}

#[test]
fn only_an_admin_can_create_accounts_and_they_are_never_admins() {
    let mut a = auth();
    let (admin, ..) = enrolled_admin(&mut a, "boss", T0);
    let alice = a.admin_create_user(admin, "alice", PW, T0).unwrap();
    assert!(!a.store().get_user(alice).unwrap().unwrap().is_admin);
    assert!(matches!(
        a.admin_create_user(alice, "bob", PW, T0),
        Err(AdminError::NotAdmin)
    ));
    assert!(matches!(
        a.admin_create_user(admin, "alice", PW, T0),
        Err(AdminError::Store(StoreError::UsernameTaken))
    ));
    assert_eq!(a.store().admin_count().unwrap(), 1);
}

#[test]
fn two_factor_secrets_are_encrypted_in_the_database() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("panel.db");
    let mut a = Auth::new(open_at(&path), AuthConfig::default());
    a.store_mut().create_user("alice", PW, false, T0).unwrap();
    let LoginOutcome::SignedIn(s) = a.login_password("alice", PW, IP, UA, T0).unwrap() else {
        panic!()
    };
    let start = a.enroll_start(&s.token, T0).unwrap();
    let (_, _) = a
        .enroll_confirm(&s.token, &code_at(&start.secret_base32, T0), IP, UA, T0)
        .unwrap();
    drop(a);

    let conn = rusqlite::Connection::open(&path).unwrap();
    let stored: String = conn
        .query_row(
            "SELECT totp_secret FROM users WHERE username='alice'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert!(stored.starts_with("enc1:"), "stored as {stored}");
    assert!(!stored.contains(&start.secret_base32));
    drop(conn);

    // Survives a restart with the same key, and still verifies codes.
    let mut a = Auth::new(open_at(&path), AuthConfig::default());
    let LoginOutcome::NeedsCode { pending: p } =
        a.login_password("alice", PW, IP, UA, T0 + 60).unwrap()
    else {
        panic!("expected a code prompt")
    };
    assert!(a
        .login_code(
            &p.token,
            &code_at(&start.secret_base32, T0 + 90),
            IP,
            UA,
            T0 + 90
        )
        .is_ok());
}

#[test]
fn plain_secrets_from_before_encryption_still_work() {
    let mut a = auth();
    let id = a.store_mut().create_user("alice", PW, false, T0).unwrap();
    let secret = Secret::generate();
    a.store_mut()
        .conn_for_tests()
        .execute(
            "UPDATE users SET totp_secret = ?2, totp_enabled = 1 WHERE id = ?1",
            rusqlite::params![id, secret.to_base32()],
        )
        .unwrap();
    let LoginOutcome::NeedsCode { pending: p } = a.login_password("alice", PW, IP, UA, T0).unwrap()
    else {
        panic!()
    };
    assert!(a
        .login_code(&p.token, &code_at(&secret.to_base32(), T0), IP, UA, T0)
        .is_ok());
}

#[test]
fn a_damaged_key_file_is_an_error_not_a_new_key() {
    let dir = tempfile::tempdir().unwrap();
    let key_path = dir.path().join("panel.key");
    let first = exosphere_store::load_or_create_key(&key_path).unwrap();
    let again = exosphere_store::load_or_create_key(&key_path).unwrap();
    assert_eq!(first.to_text(), again.to_text());
    std::fs::write(&key_path, "garbage").unwrap();
    assert!(matches!(
        exosphere_store::load_or_create_key(&key_path),
        Err(StoreError::BadKeyFile)
    ));
    assert_eq!(std::fs::read_to_string(&key_path).unwrap(), "garbage");
}

#[test]
fn email_addresses_are_checked_and_unique() {
    use exosphere_store::normalize_email;
    assert_eq!(
        normalize_email("  Bob@Example.COM "),
        Some("bob@example.com".into())
    );
    for bad in [
        "",
        "bob",
        "bob@",
        "@x.com",
        "bob@x",
        "a b@x.com",
        "bob@x.com\r\nBcc: z@x.com",
        "bob@-x.com",
        "a..b@x.com",
        "<b@x.com>",
    ] {
        assert_eq!(normalize_email(bad), None, "{bad:?}");
    }
    let mut a = auth();
    let s = a.store_mut();
    s.create_user_with_email("alice", PW, false, Some("Alice@Example.com"), T0)
        .unwrap();
    assert!(matches!(
        s.create_user_with_email("alice2", PW, false, Some("alice@example.COM"), T0),
        Err(StoreError::EmailTaken)
    ));
    assert!(matches!(
        s.create_user_with_email("alice", PW, false, Some("other@example.com"), T0),
        Err(StoreError::UsernameTaken)
    ));
    assert_eq!(
        s.find_user_by_email("ALICE@example.com")
            .unwrap()
            .unwrap()
            .username,
        "alice"
    );
}

#[test]
fn stored_passwords_are_encrypted_and_need_the_same_key() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("panel.db");
    let mut s = open_at(&path);
    s.set_settings(&[
        ("smtp.host", Some("smtp.example.com"), false),
        ("smtp.password", Some("hunter2-hunter2"), true),
    ])
    .unwrap();
    assert_eq!(
        s.get_secret_setting("smtp.password").unwrap().as_deref(),
        Some("hunter2-hunter2")
    );
    assert_eq!(
        s.get_setting("smtp.host").unwrap().as_deref(),
        Some("smtp.example.com")
    );
    drop(s);

    // Nothing readable on disk.
    let conn = rusqlite::Connection::open(&path).unwrap();
    let raw: String = conn
        .query_row(
            "SELECT value FROM settings WHERE key = 'smtp.password'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert!(
        raw.starts_with("enc1:") && !raw.contains("hunter2"),
        "{raw}"
    );
    drop(conn);

    // The same key reads it back after a restart; another key cannot.
    let s = open_at(&path);
    assert_eq!(
        s.get_secret_setting("smtp.password").unwrap().as_deref(),
        Some("hunter2-hunter2")
    );
    drop(s);
    let other = Store::open(&path, exosphere_auth::secretbox::SecretKey::generate()).unwrap();
    assert_eq!(other.get_secret_setting("smtp.password").unwrap(), None);

    // A value moved to another setting name does not decrypt there.
    let mut s = open_at(&path);
    let sealed = s.get_setting("smtp.password").unwrap().unwrap();
    s.set_setting("other.secret", &sealed).unwrap();
    assert_eq!(s.get_secret_setting("other.secret").unwrap(), None);

    // Removing, and all-or-nothing changes.
    s.set_settings(&[("smtp.password", None, true)]).unwrap();
    assert_eq!(s.get_setting("smtp.password").unwrap(), None);
    s.conn_for_tests()
        .execute_batch("CREATE TRIGGER boom BEFORE INSERT ON settings WHEN NEW.key = 'b' BEGIN SELECT RAISE(ABORT, 'no'); END;")
        .unwrap();
    assert!(s
        .set_settings(&[("a", Some("1"), false), ("b", Some("2"), false)])
        .is_err());
    assert_eq!(
        s.get_setting("a").unwrap(),
        None,
        "the first change was rolled back"
    );
}
