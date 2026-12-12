// SPDX-License-Identifier: AGPL-3.0-only
//! Sends real mail with the real SMTP code to a tiny fake server on localhost.
//! This proves the message format, headers and password login; it cannot prove
//! TLS, which needs a real server (see docs/EMAIL.md).

use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::thread;

use exosphere_mail::{Mail, MailError, Mailer, Security, SmtpConfig, SmtpMailer};

struct Captured {
    commands: Vec<String>,
    data: String,
}

/// Accepts one connection and speaks just enough SMTP.
fn fake_server(auth_ok: bool) -> (u16, thread::JoinHandle<Captured>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let mut out = stream.try_clone().unwrap();
        let mut input = BufReader::new(stream);
        let mut cap = Captured {
            commands: vec![],
            data: String::new(),
        };
        out.write_all(b"220 fake ESMTP\r\n").unwrap();
        let mut in_data = false;
        let mut line = String::new();
        loop {
            line.clear();
            if input.read_line(&mut line).unwrap() == 0 {
                break;
            }
            if in_data {
                if line == ".\r\n" {
                    in_data = false;
                    out.write_all(b"250 queued\r\n").unwrap();
                } else {
                    cap.data.push_str(&line);
                }
                continue;
            }
            let cmd = line.trim_end().to_string();
            cap.commands.push(cmd.clone());
            let up = cmd.to_ascii_uppercase();
            let reply: &[u8] = if up.starts_with("EHLO") {
                b"250-fake\r\n250-AUTH PLAIN LOGIN\r\n250 8BITMIME\r\n"
            } else if up.starts_with("AUTH") {
                if auth_ok {
                    b"235 ok\r\n"
                } else {
                    b"535 bad credentials\r\n"
                }
            } else if up.starts_with("MAIL") || up.starts_with("RCPT") {
                b"250 ok\r\n"
            } else if up == "DATA" {
                in_data = true;
                b"354 go\r\n"
            } else if up == "QUIT" {
                out.write_all(b"221 bye\r\n").unwrap();
                break;
            } else {
                b"250 ok\r\n"
            };
            out.write_all(reply).unwrap();
        }
        cap
    });
    (port, handle)
}

fn config(port: u16) -> SmtpConfig {
    SmtpConfig {
        host: "127.0.0.1".into(),
        port,
        security: Security::None,
        username: Some("panel-user".into()),
        password: Some("p@ss word".into()),
        from_address: "panel@example.com".into(),
        from_name: "Exosphere Panel".into(),
    }
}

fn mail() -> Mail {
    Mail {
        to: "friend@example.org".into(),
        subject: "You are invited to Survival SMP".into(),
        body:
            "Open this link:\nhttps://panel.example.com/invite/abc\n\n.A line starting with a dot\n"
                .into(),
    }
}

#[test]
fn sends_a_plain_text_message_with_login() {
    let (port, server) = fake_server(true);
    SmtpMailer.send(&config(port), &mail()).unwrap();
    let cap = server.join().unwrap();

    assert!(
        cap.commands.iter().any(|c| c.starts_with("AUTH")),
        "{:?}",
        cap.commands
    );
    assert!(
        cap.commands
            .contains(&"MAIL FROM:<panel@example.com>".to_string()),
        "{:?}",
        cap.commands
    );
    assert!(cap
        .commands
        .contains(&"RCPT TO:<friend@example.org>".to_string()));
    let d = &cap.data;
    assert!(
        d.contains("From: \"Exosphere Panel\" <panel@example.com>")
            || d.contains("From: Exosphere Panel <panel@example.com>"),
        "{d}"
    );
    assert!(d.contains("To: friend@example.org"), "{d}");
    assert!(
        d.contains("Subject: You are invited to Survival SMP"),
        "{d}"
    );
    assert!(d.contains("Content-Type: text/plain"), "{d}");
    assert!(d.contains("Date: "), "{d}");
    assert!(d.contains("https://panel.example.com/invite/abc"), "{d}");
    // The password is never put in the mail itself.
    assert!(!d.contains("p@ss word"));
}

#[test]
fn a_rejected_login_is_an_error_and_does_not_leak_the_password() {
    let (port, server) = fake_server(false);
    let err = SmtpMailer.send(&config(port), &mail()).unwrap_err();
    let _ = server.join();
    assert!(matches!(err, MailError::Send(_)), "{err:?}");
    assert!(!err.to_string().contains("p@ss word"));
}

#[test]
fn nothing_is_sent_for_bad_input() {
    // Unreachable port: validation must fail before any connection is tried.
    let mut c = config(1);
    c.host = "mail.example.com".into();
    assert!(
        matches!(SmtpMailer.send(&c, &mail()), Err(MailError::Invalid(_))),
        "plain mail to a remote host"
    );

    let c = config(1);
    let mut m = mail();
    m.to = "a@b.co\r\nBcc: someone@else.example".into();
    assert!(matches!(
        SmtpMailer.send(&c, &m),
        Err(MailError::Invalid(_))
    ));
    let mut m = mail();
    m.subject = "Hi\r\nBcc: someone@else.example".into();
    assert!(matches!(
        SmtpMailer.send(&c, &m),
        Err(MailError::Invalid(_))
    ));
}

#[test]
fn an_unreachable_server_is_a_send_error() {
    // Port 1 on localhost is closed.
    let mut c = config(1);
    c.username = None;
    c.password = None;
    assert!(matches!(
        SmtpMailer.send(&c, &mail()),
        Err(MailError::Send(_))
    ));
}
