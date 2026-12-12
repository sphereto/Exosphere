// SPDX-License-Identifier: AGPL-3.0-only
//! Sending email for Exosphere Panel (invitations and password resets).
//!
//! Only plain-text mail is sent. The mailer is a trait so the rest of the
//! panel can be tested without a mail server, and so the SMTP code (and its
//! TLS dependencies) lives in one small crate.

use std::fmt;
use std::net::IpAddr;
use std::str::FromStr;
use std::sync::Mutex;
use std::time::Duration;

use lettre::message::header::ContentType;
use lettre::message::Mailbox;
use lettre::transport::smtp::authentication::Credentials;
use lettre::{Address, Message, SmtpTransport, Transport};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Security {
    /// TLS from the first byte (usually port 465).
    Tls,
    /// Plain connection upgraded with STARTTLS, which is required (usually port 587).
    StartTls,
    /// No encryption. Only accepted for a mail server on this same PC.
    None,
}

impl Security {
    pub fn as_str(self) -> &'static str {
        match self {
            Security::Tls => "tls",
            Security::StartTls => "starttls",
            Security::None => "none",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "tls" => Some(Security::Tls),
            "starttls" => Some(Security::StartTls),
            "none" => Some(Security::None),
            _ => None,
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct SmtpConfig {
    pub host: String,
    pub port: u16,
    pub security: Security,
    pub username: Option<String>,
    pub password: Option<String>,
    pub from_address: String,
    pub from_name: String,
}

impl fmt::Debug for SmtpConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SmtpConfig")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("security", &self.security)
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| "<hidden>"))
            .field("from_address", &self.from_address)
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mail {
    pub to: String,
    pub subject: String,
    pub body: String,
}

#[derive(Debug, thiserror::Error)]
pub enum MailError {
    /// The settings or the message are not acceptable. Safe to show.
    #[error("{0}")]
    Invalid(String),
    /// The server could not be reached or refused the message.
    #[error("could not send mail: {0}")]
    Send(String),
}

/// Checks an email address. Deliberately strict and simple: one `@`, no
/// spaces or control characters, and something lettre accepts.
pub fn valid_address(addr: &str) -> bool {
    addr.len() <= 254
        && addr.chars().all(|c| c.is_ascii_graphic())
        && addr.matches('@').count() == 1
        && Address::from_str(addr).is_ok()
}

fn is_local_host(host: &str) -> bool {
    host.eq_ignore_ascii_case("localhost")
        || host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

impl SmtpConfig {
    pub fn validate(&self) -> Result<(), MailError> {
        let bad = |m: &str| Err(MailError::Invalid(m.into()));
        let h = &self.host;
        if h.is_empty()
            || h.len() > 253
            || !h
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-' || b == b':')
        {
            return bad("the mail server name is not valid");
        }
        if self.port == 0 {
            return bad("the mail server port is not valid");
        }
        if self.security == Security::None && !is_local_host(h) {
            return bad(
                "unencrypted mail is only allowed for a server on this PC; choose TLS or STARTTLS",
            );
        }
        if self.username.is_some() != self.password.is_some() {
            return bad("give both a username and a password, or neither");
        }
        if self
            .username
            .as_deref()
            .is_some_and(|u| u.is_empty() || u.len() > 256 || u.chars().any(char::is_control))
        {
            return bad("the mail username is not valid");
        }
        if !valid_address(&self.from_address) {
            return bad("the From address is not valid");
        }
        if self.from_name.chars().count() > 64 || self.from_name.chars().any(char::is_control) {
            return bad("the From name is not valid");
        }
        Ok(())
    }
}

pub trait Mailer: Send + Sync {
    fn send(&self, config: &SmtpConfig, mail: &Mail) -> Result<(), MailError>;
}

/// Sends through a real SMTP server. Blocking: call it from a blocking thread.
pub struct SmtpMailer;

impl Mailer for SmtpMailer {
    fn send(&self, cfg: &SmtpConfig, mail: &Mail) -> Result<(), MailError> {
        cfg.validate()?;
        if !valid_address(&mail.to) {
            return Err(MailError::Invalid(
                "the recipient address is not valid".into(),
            ));
        }
        let invalid = |e: &dyn fmt::Display| MailError::Invalid(e.to_string());
        let from = Mailbox::new(
            Some(cfg.from_name.trim().to_string()).filter(|n| !n.is_empty()),
            Address::from_str(&cfg.from_address).map_err(|e| invalid(&e))?,
        );
        let to = Mailbox::new(None, Address::from_str(&mail.to).map_err(|e| invalid(&e))?);
        if mail.subject.chars().any(char::is_control) {
            return Err(MailError::Invalid(
                "the subject must be a single line".into(),
            ));
        }
        let message = Message::builder()
            .from(from)
            .to(to)
            .subject(mail.subject.clone())
            .header(ContentType::TEXT_PLAIN)
            .body(mail.body.clone())
            .map_err(|e| invalid(&e))?;

        let send_err = |e: lettre::transport::smtp::Error| MailError::Send(e.to_string());
        let builder = match cfg.security {
            Security::Tls => SmtpTransport::relay(&cfg.host).map_err(send_err)?,
            Security::StartTls => SmtpTransport::starttls_relay(&cfg.host).map_err(send_err)?,
            Security::None => SmtpTransport::builder_dangerous(&cfg.host),
        };
        let mut builder = builder
            .port(cfg.port)
            .timeout(Some(Duration::from_secs(20)));
        if let (Some(u), Some(p)) = (&cfg.username, &cfg.password) {
            builder = builder.credentials(Credentials::new(u.clone(), p.clone()));
        }
        builder.build().send(&message).map(|_| ()).map_err(send_err)
    }
}

/// Collects mail instead of sending it. For tests.
#[derive(Default)]
pub struct MemoryMailer {
    sent: Mutex<Vec<Mail>>,
    pub fail: Mutex<bool>,
}

impl MemoryMailer {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn sent(&self) -> Vec<Mail> {
        self.sent.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }
}

impl Mailer for MemoryMailer {
    fn send(&self, cfg: &SmtpConfig, mail: &Mail) -> Result<(), MailError> {
        cfg.validate()?;
        if *self.fail.lock().unwrap_or_else(|e| e.into_inner()) {
            return Err(MailError::Send("simulated failure".into()));
        }
        self.sent
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(mail.clone());
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg() -> SmtpConfig {
        SmtpConfig {
            host: "smtp.example.com".into(),
            port: 587,
            security: Security::StartTls,
            username: Some("user".into()),
            password: Some("secret".into()),
            from_address: "panel@example.com".into(),
            from_name: "Exosphere Panel".into(),
        }
    }

    #[test]
    fn addresses() {
        for ok in ["a@b.co", "first.last+tag@example.com", "x@sub.example.org"] {
            assert!(valid_address(ok), "{ok}");
        }
        for bad in [
            "",
            "a",
            "a@",
            "@b.co",
            "a b@c.co",
            "a@b@c.co",
            "a@b.co\r\nBcc: x@y.z",
            "a@b.co\n",
            "ünï@b.co",
            "<a@b.co>",
        ] {
            assert!(!valid_address(bad), "{bad:?}");
        }
    }

    #[test]
    fn settings_are_validated() {
        assert!(cfg().validate().is_ok());
        let mut c = cfg();
        c.host = "bad host".into();
        assert!(c.validate().is_err());
        let mut c = cfg();
        c.port = 0;
        assert!(c.validate().is_err());
        let mut c = cfg();
        c.password = None;
        assert!(c.validate().is_err(), "username without password");
        let mut c = cfg();
        c.from_address = "nope".into();
        assert!(c.validate().is_err());
        let mut c = cfg();
        c.from_name = "Evil\r\nBcc: x@y.z".into();
        assert!(c.validate().is_err());
    }

    #[test]
    fn unencrypted_mail_is_only_for_this_pc() {
        let mut c = cfg();
        c.security = Security::None;
        assert!(c.validate().is_err(), "remote host without encryption");
        for host in ["localhost", "127.0.0.1", "::1"] {
            c.host = host.into();
            assert!(c.validate().is_ok(), "{host}");
        }
        c.host = "127.0.0.1.evil.example".into();
        assert!(c.validate().is_err());
    }

    #[test]
    fn debug_output_hides_the_password() {
        let text = format!("{:?}", cfg());
        assert!(!text.contains("secret") && text.contains("<hidden>"));
    }

    #[test]
    fn memory_mailer_collects_and_can_fail() {
        let m = MemoryMailer::new();
        let mail = Mail {
            to: "a@b.co".into(),
            subject: "Hi".into(),
            body: "Body".into(),
        };
        m.send(&cfg(), &mail).unwrap();
        assert_eq!(m.sent(), vec![mail.clone()]);
        *m.fail.lock().unwrap() = true;
        assert!(m.send(&cfg(), &mail).is_err());
    }
}
