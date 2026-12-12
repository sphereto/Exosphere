// SPDX-License-Identifier: AGPL-3.0-only
//! Mail settings (kept in the database) and the text of every email.
//!
//! All mail is plain text. Links carry their token after a `#`, so the token
//! is never sent to a web server in a request line, written to an access log,
//! or leaked in a `Referer` header; the page reads it and sends it to the API
//! in a request body.

use exosphere_mail::{Mail, Security, SmtpConfig};
use exosphere_store::{InviteCreated, Server, Store, StoreError, User, RESET_TTL};

const APP: &str = "Exosphere Panel";

/// What the host admin has set up.
#[derive(Debug, Clone, Default)]
pub struct MailSettings {
    pub smtp: Option<SmtpConfig>,
    pub public_url: Option<String>,
}

pub fn load(store: &Store) -> Result<MailSettings, StoreError> {
    let get = |k: &str| store.get_setting(&format!("smtp.{k}"));
    let smtp = match (
        get("host")?,
        get("port")?,
        get("security")?,
        get("from_address")?,
    ) {
        (Some(host), Some(port), Some(security), Some(from_address)) => {
            let cfg = SmtpConfig {
                host,
                port: port.parse().unwrap_or(0),
                security: Security::parse(&security).unwrap_or(Security::Tls),
                username: get("username")?,
                password: store.get_secret_setting("smtp.password")?,
                from_address,
                from_name: get("from_name")?.unwrap_or_default(),
            };
            // A setting that no longer validates (or whose password cannot be
            // decrypted) counts as not configured rather than half working.
            cfg.validate().ok().map(|()| cfg)
        }
        _ => None,
    };
    Ok(MailSettings {
        smtp,
        public_url: store.get_setting("public_url")?,
    })
}

/// Whether a password is stored, without reading it.
pub fn password_is_set(store: &Store) -> Result<bool, StoreError> {
    Ok(store.get_setting("smtp.password")?.is_some())
}

pub fn save_smtp(
    store: &mut Store,
    cfg: &SmtpConfig,
    // `None` keeps the stored password.
    password_change: Option<Option<&str>>,
) -> Result<(), StoreError> {
    let port = cfg.port.to_string();
    let mut items: Vec<(&str, Option<&str>, bool)> = vec![
        ("smtp.host", Some(&cfg.host), false),
        ("smtp.port", Some(&port), false),
        ("smtp.security", Some(cfg.security.as_str()), false),
        ("smtp.username", cfg.username.as_deref(), false),
        ("smtp.from_address", Some(&cfg.from_address), false),
        ("smtp.from_name", Some(&cfg.from_name), false),
    ];
    if let Some(change) = password_change {
        items.push(("smtp.password", change, true));
    }
    store.set_settings(&items)
}

pub fn clear_smtp(store: &mut Store) -> Result<(), StoreError> {
    store.set_settings(&[
        ("smtp.host", None, false),
        ("smtp.port", None, false),
        ("smtp.security", None, false),
        ("smtp.username", None, false),
        ("smtp.password", None, true),
        ("smtp.from_address", None, false),
        ("smtp.from_name", None, false),
    ])
}

/// Checks and tidies the address the panel is reached at, as `scheme://host`
/// or `scheme://host:port`, with no path. `http` is only for this PC.
pub fn normalize_public_url(raw: &str) -> Option<String> {
    let t = raw.trim().trim_end_matches('/');
    let (https, rest) = match (t.strip_prefix("https://"), t.strip_prefix("http://")) {
        (Some(r), _) => (true, r),
        (_, Some(r)) => (false, r),
        _ => return None,
    };
    let (host, port) = match rest.rsplit_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (rest, None),
    };
    if let Some(p) = port {
        if p.is_empty() || p.len() > 5 || !p.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        if p.parse::<u32>().ok()? == 0 || p.parse::<u32>().ok()? > 65535 {
            return None;
        }
    }
    let host_ok = !host.is_empty()
        && host.len() <= 253
        && host.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        });
    if !host_ok {
        return None;
    }
    if !https && !(host.eq_ignore_ascii_case("localhost") || host == "127.0.0.1") {
        return None;
    }
    Some(format!(
        "{}://{}{}",
        if https { "https" } else { "http" },
        host.to_ascii_lowercase(),
        port.map(|p| format!(":{p}")).unwrap_or_default()
    ))
}

// ---- text ----

/// `2026-12-11 14:30 UTC` from Unix seconds.
pub fn format_time(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    // Civil-from-days (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02} UTC",
        rem / 3600,
        (rem % 3600) / 60
    )
}

fn permission_lines(c: &InviteCreated) -> String {
    let keys: Vec<&str> = c.permissions.iter().map(|p| p.key()).collect();
    format!("  {}", keys.join(", "))
}

pub fn invite_mail(c: &InviteCreated, base: &str) -> Mail {
    let what = if c.as_owner {
        format!("as its owner, with full control of \"{}\"", c.server.name)
    } else {
        format!(
            "with these permissions:

{}",
            permission_lines(c)
        )
    };
    Mail {
        to: c.email.clone(),
        subject: format!("You are invited to {} on {APP}", c.server.name),
        body: format!(
            "{inviter} invited you to join the server \"{server}\" on {APP}, {what}\n\n\
             To accept, open this link and choose a username and password:\n\n\
             {base}/invite#{token}\n\n\
             The link works once and expires on {expires}.\n\n\
             If you were not expecting this, ignore this email. Nothing happens unless you open the link.\n",
            inviter = c.inviter.username,
            server = c.server.name,
            token = c.token,
            expires = format_time(c.expires_at),
        ),
    }
}

/// For an address that already has an account.
pub fn added_mail(
    user: &User,
    server: &Server,
    inviter: &User,
    base: Option<&str>,
    owner: bool,
) -> Mail {
    let role = if owner { "as its owner" } else { "as a user" };
    let link = base
        .map(|b| format!("\nSign in at {b}/ to use it.\n"))
        .unwrap_or_default();
    Mail {
        to: user.email.clone().unwrap_or_default(),
        subject: format!("You were given access to {} on {APP}", server.name),
        body: format!(
            "{} gave your account \"{}\" access to the server \"{}\" {role}.\n{link}",
            inviter.username, user.username, server.name
        ),
    }
}

pub fn reset_mail(to: &str, username: &str, token: &str, base: &str) -> Mail {
    Mail {
        to: to.to_string(),
        subject: format!("Reset your {APP} password"),
        body: format!(
            "Someone asked to reset the password for the account \"{username}\" on {APP}.\n\n\
             To choose a new password, open this link:\n\n\
             {base}/reset#{token}\n\n\
             The link works once and expires in {} minutes. Signing in with two-factor, if you use it, is still required afterwards.\n\n\
             If this was not you, ignore this email: your password has not changed.\n",
            RESET_TTL / 60
        ),
    }
}

pub fn password_changed_mail(to: &str, username: &str) -> Mail {
    Mail {
        to: to.to_string(),
        subject: format!("Your {APP} password was changed"),
        body: format!(
            "The password for the account \"{username}\" on {APP} was just changed using a reset link, \
             and every device was signed out.\n\n\
             If this was not you, contact the person who runs this panel right away.\n"
        ),
    }
}

pub fn test_mail(to: &str) -> Mail {
    Mail {
        to: to.to_string(),
        subject: format!("{APP} test email"),
        body: format!("This is a test email from {APP}. If you can read it, sending works.\n"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times_are_formatted_in_utc() {
        assert_eq!(format_time(0), "1970-01-01 00:00 UTC");
        assert_eq!(format_time(951_782_400), "2000-02-29 00:00 UTC");
        assert_eq!(format_time(1_800_000_000), "2027-01-15 08:00 UTC");
        assert_eq!(
            format_time(1_700_000_000 + 59 * 60 + 59),
            "2023-11-14 23:13 UTC"
        );
    }

    #[test]
    fn public_urls() {
        assert_eq!(
            normalize_public_url(" https://Panel.Example.com/ ").as_deref(),
            Some("https://panel.example.com")
        );
        assert_eq!(
            normalize_public_url("https://panel.example.com:8443").as_deref(),
            Some("https://panel.example.com:8443")
        );
        assert_eq!(
            normalize_public_url("http://localhost:8080").as_deref(),
            Some("http://localhost:8080")
        );
        for bad in [
            "",
            "panel.example.com",
            "http://panel.example.com",
            "https://panel.example.com/path",
            "https://panel.example.com?x=1",
            "https://user@panel.example.com",
            "https://panel.example.com:0",
            "https://panel.example.com:99999",
            "https://exa mple.com",
            "https://-bad.example.com",
            "javascript:alert(1)",
            "https://",
        ] {
            assert_eq!(normalize_public_url(bad), None, "{bad:?}");
        }
    }
}
