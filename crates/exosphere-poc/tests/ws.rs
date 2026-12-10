// SPDX-License-Identifier: AGPL-3.0-only
//! Drives the console over a real WebSocket against a real child process.
//! Unix only: the child is a shell script standing in for a game server.
#![cfg(unix)]

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use exosphere_core::launch::{LaunchSpec, StopMethod};
use exosphere_core::limits::ServerLimits;
use exosphere_core::perm::{Access, PermissionSet};
use exosphere_poc::{router, App, Tokens};
use exosphere_supervisor::{ManagedProcess, SupervisorConfig};
use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{connect_async, MaybeTlsStream, WebSocketStream};

type Ws = WebSocketStream<MaybeTlsStream<TcpStream>>;

const ADMIN: &str = "admin-token-0123456789";
const VIEWER: &str = "viewer-token-0123456789";
const SEND_ONLY: &str = "send-only-token-0123456789";

const FAKE_MC: &str = r#"
echo "Starting fake server"
echo "Done (0.1s)! For help, type \"help\""
while IFS= read -r line; do
  case "$line" in
    stop) echo "Stopping the server"; exit 0 ;;
    *) echo "Unknown command: $line" ;;
  esac
done
"#;

struct Harness {
    addr: SocketAddr,
    process: Arc<ManagedProcess>,
    _dir: tempfile::TempDir,
}

async fn start() -> Harness {
    let dir = tempfile::tempdir().unwrap();
    let script = dir.path().join("server.sh");
    std::fs::write(&script, FAKE_MC).unwrap();
    let spec = LaunchSpec {
        program: "/bin/sh".into(),
        args: vec![script.to_string_lossy().into_owned()],
        cwd: dir.path().to_path_buf(),
        env: vec![],
        stop: StopMethod::StdinCommand("stop".into()),
        stop_timeout: Duration::from_secs(5),
    };
    let limits = ServerLimits {
        memory_mib: 512,
        cpu_cores: 1,
        disk_gib: 1,
    };
    let process =
        Arc::new(ManagedProcess::spawn(&spec, &limits, &SupervisorConfig::default()).unwrap());

    let view = PermissionSet::from_keys(["console.view"]).unwrap();
    let send_only = PermissionSet::from_keys(["console.send"]).unwrap();
    let tokens = Tokens::new()
        .with(ADMIN, Access::owner())
        .with(VIEWER, Access::subuser(view))
        .with(SEND_ONLY, Access::subuser(send_only));
    let app = Arc::new(App {
        process: Arc::clone(&process),
        tokens,
    });

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, router(app)).await.unwrap() });
    Harness {
        addr,
        process,
        _dir: dir,
    }
}

async fn connect(h: &Harness, token: &str) -> Ws {
    let url = format!("ws://{}/console?token={token}", h.addr);
    connect_async(url).await.expect("handshake").0
}

async fn next_json(ws: &mut Ws) -> Value {
    loop {
        let msg = tokio::time::timeout(Duration::from_secs(5), ws.next())
            .await
            .expect("timed out waiting for a message")
            .expect("socket closed")
            .expect("socket error");
        if let Message::Text(t) = msg {
            return serde_json::from_str(t.as_str()).unwrap();
        }
    }
}

/// Reads messages until one matches, returning it and everything before it.
async fn read_until(ws: &mut Ws, pred: impl Fn(&Value) -> bool) -> (Value, Vec<Value>) {
    let mut seen = vec![];
    loop {
        let v = next_json(ws).await;
        if pred(&v) {
            return (v, seen);
        }
        seen.push(v);
    }
}

fn is_line(v: &Value, needle: &str) -> bool {
    v["type"] == "line" && v["text"].as_str().is_some_and(|t| t.contains(needle))
}

async fn say(ws: &mut Ws, v: Value) {
    ws.send(Message::text(v.to_string())).await.unwrap();
}

async fn http_status(h: &Harness, path_and_query: &str) -> u16 {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut s = TcpStream::connect(h.addr).await.unwrap();
    let req = format!(
        "GET {path_and_query} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
        h.addr
    );
    s.write_all(req.as_bytes()).await.unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).await.unwrap();
    out.split_whitespace().nth(1).unwrap().parse().unwrap()
}

#[tokio::test]
async fn admin_gets_history_sends_a_command_and_sees_the_reply() {
    let h = start().await;
    let mut ws = connect(&h, ADMIN).await;

    // Depending on timing the connect-time state message arrives before or
    // after the server's ready line; either order is correct.
    let (_, before) = read_until(&mut ws, |v| is_line(v, "Done (0.1s)")).await;
    assert!(before
        .iter()
        .all(|v| v["type"] == "line" || (v["type"] == "state" && v["running"] == true)));

    say(&mut ws, json!({"type": "command", "text": "list"})).await;
    let (ack, _) = read_until(&mut ws, |v| v["type"] == "ack").await;
    assert_eq!(ack["what"], "command");
    read_until(&mut ws, |v| is_line(v, "Unknown command: list")).await;
    h.process.stop().await;
}

#[tokio::test]
async fn late_joiner_sees_history_without_gaps_or_repeats() {
    let h = start().await;
    let mut first = connect(&h, ADMIN).await;
    read_until(&mut first, |v| is_line(v, "Done (0.1s)")).await;
    say(&mut first, json!({"type": "command", "text": "one"})).await;
    read_until(&mut first, |v| is_line(v, "Unknown command: one")).await;

    let mut late = connect(&h, VIEWER).await;
    let mut seqs = vec![];
    loop {
        let v = next_json(&mut late).await;
        if v["type"] == "state" {
            break;
        }
        seqs.push(v["seq"].as_u64().unwrap());
    }
    assert!(
        seqs.windows(2).all(|w| w[1] == w[0] + 1),
        "seqs not contiguous: {seqs:?}"
    );
    assert_eq!(
        seqs.len(),
        3,
        "banner, ready line and the first command's reply"
    );
    h.process.stop().await;
}

#[tokio::test]
async fn viewer_can_watch_but_every_action_is_refused_and_does_nothing() {
    let h = start().await;
    let mut ws = connect(&h, VIEWER).await;
    read_until(&mut ws, |v| is_line(v, "Done (0.1s)")).await;

    say(&mut ws, json!({"type": "command", "text": "op mallory"})).await;
    let (err, _) = read_until(&mut ws, |v| v["type"] == "error").await;
    assert!(
        err["message"].as_str().unwrap().contains("console.send"),
        "{err}"
    );

    for action in ["stop", "kill"] {
        say(&mut ws, json!({"type": "power", "action": action})).await;
        let (err, _) = read_until(&mut ws, |v| v["type"] == "error").await;
        assert!(err["message"].as_str().unwrap().contains("power."), "{err}");
    }

    // The server never saw the command and is still running.
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(h.process.is_running());
    assert!(h
        .process
        .console()
        .snapshot()
        .iter()
        .all(|l| !l.text.contains("mallory")));
    h.process.stop().await;
}

#[tokio::test]
async fn without_view_permission_the_console_shows_nothing() {
    let h = start().await;
    let mut ws = connect(&h, SEND_ONLY).await;
    let first = next_json(&mut ws).await;
    assert_eq!(first["type"], "error");
    assert!(first["message"].as_str().unwrap().contains("console.view"));
    // And the server closes the socket rather than streaming anything.
    let end = tokio::time::timeout(Duration::from_secs(5), ws.next())
        .await
        .unwrap();
    assert!(
        matches!(end, None | Some(Ok(Message::Close(_))) | Some(Err(_))),
        "{end:?}"
    );
    h.process.stop().await;
}

#[tokio::test]
async fn bad_or_missing_token_is_refused_at_the_handshake() {
    let h = start().await;
    for url in [
        format!("ws://{}/console", h.addr),
        format!("ws://{}/console?token=", h.addr),
        format!("ws://{}/console?token=wrong", h.addr),
    ] {
        let err = connect_async(url.clone()).await.expect_err(&url);
        let text = err.to_string();
        assert!(text.contains("401"), "{url}: {text}");
    }
    assert_eq!(http_status(&h, "/status").await, 401);
    assert_eq!(
        http_status(&h, &format!("/status?token={ADMIN}")).await,
        200
    );
    assert_eq!(
        http_status(&h, &format!("/status?token={SEND_ONLY}")).await,
        403
    );
    h.process.stop().await;
}

#[tokio::test]
async fn a_page_on_another_site_cannot_open_the_console() {
    let h = start().await;
    let url = format!("ws://{}/console?token={ADMIN}", h.addr);

    let mut evil = url.clone().into_client_request().unwrap();
    evil.headers_mut()
        .insert("origin", "https://evil.example".parse().unwrap());
    let err = connect_async(evil)
        .await
        .expect_err("cross-origin must be refused");
    assert!(err.to_string().contains("403"), "{err}");

    let mut same = url.into_client_request().unwrap();
    same.headers_mut()
        .insert("origin", format!("http://{}", h.addr).parse().unwrap());
    connect_async(same).await.expect("same-origin page is fine");
    h.process.stop().await;
}

#[tokio::test]
async fn admin_stop_ends_the_server_cleanly_and_clients_are_told() {
    let h = start().await;
    let mut ws = connect(&h, ADMIN).await;
    read_until(&mut ws, |v| v["type"] == "state").await;

    say(&mut ws, json!({"type": "power", "action": "stop"})).await;
    read_until(&mut ws, |v| v["type"] == "ack").await;
    let (state, _) = read_until(&mut ws, |v| v["type"] == "state" && v["running"] == false).await;
    assert_eq!(state["code"], 0);
    assert!(!h.process.is_running());
}

#[tokio::test]
async fn kill_ends_a_server_that_ignores_stop() {
    let dir = tempfile::tempdir().unwrap();
    let script = dir.path().join("stubborn.sh");
    std::fs::write(&script, "trap '' TERM\nwhile true; do sleep 0.1; done\n").unwrap();
    let spec = LaunchSpec {
        program: "/bin/sh".into(),
        args: vec![script.to_string_lossy().into_owned()],
        cwd: dir.path().to_path_buf(),
        env: vec![],
        stop: StopMethod::StdinCommand("stop".into()),
        stop_timeout: Duration::from_secs(30),
    };
    let limits = ServerLimits {
        memory_mib: 512,
        cpu_cores: 1,
        disk_gib: 1,
    };
    let process =
        Arc::new(ManagedProcess::spawn(&spec, &limits, &SupervisorConfig::default()).unwrap());
    let app = Arc::new(App {
        process: Arc::clone(&process),
        tokens: Tokens::new().with(ADMIN, Access::owner()),
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, router(app)).await.unwrap() });

    let (mut ws, _) = connect_async(format!("ws://{addr}/console?token={ADMIN}"))
        .await
        .unwrap();
    read_until(&mut ws, |v| v["type"] == "state").await;
    say(&mut ws, json!({"type": "power", "action": "kill"})).await;
    read_until(&mut ws, |v| v["type"] == "state" && v["running"] == false).await;
    assert!(!process.is_running());
}

#[tokio::test]
async fn garbage_and_multiline_commands_are_rejected_without_closing_the_session() {
    let h = start().await;
    let mut ws = connect(&h, ADMIN).await;
    read_until(&mut ws, |v| v["type"] == "state").await;

    ws.send(Message::text("not json")).await.unwrap();
    read_until(&mut ws, |v| v["type"] == "error").await;
    say(&mut ws, json!({"type": "command", "text": "list\nstop"})).await;
    read_until(&mut ws, |v| v["type"] == "error").await;
    say(&mut ws, json!({"type": "power", "action": "explode"})).await;
    read_until(&mut ws, |v| v["type"] == "error").await;

    // Still usable, and the smuggled `stop` never ran.
    say(&mut ws, json!({"type": "command", "text": "ping"})).await;
    read_until(&mut ws, |v| is_line(v, "Unknown command: ping")).await;
    assert!(h.process.is_running());
    h.process.stop().await;
}
