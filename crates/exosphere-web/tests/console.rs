// SPDX-License-Identifier: AGPL-3.0-only
//! The console WebSocket, over a real local socket. Sign-in happens through
//! the in-process router; the resulting session cookie is then presented to a
//! listener serving the same state, exactly as a browser would.
//! Unix only (a shell script stands in for Java).
#![cfg(unix)]

mod common;

use std::net::SocketAddr;
use std::time::Duration;

use axum::http::StatusCode;
use common::*;
use exosphere_web::public_router;
use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::{self, Message};
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream};

type Ws = WebSocketStream<MaybeTlsStream<TcpStream>>;

async fn serve(w: &World) -> SocketAddr {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let app = public_router(w.shared.clone()).into_make_service_with_connect_info::<SocketAddr>();
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    addr
}

fn cookie(site: &Site) -> String {
    site.jar
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("; ")
}

async fn connect(
    addr: SocketAddr,
    server: &str,
    cookie: Option<&str>,
    origin: Option<&str>,
) -> Result<Ws, tungstenite::Error> {
    let mut req = format!("ws://{addr}/api/servers/{server}/console")
        .into_client_request()
        .unwrap();
    if let Some(c) = cookie {
        req.headers_mut().insert("cookie", c.parse().unwrap());
    }
    if let Some(o) = origin {
        req.headers_mut().insert("origin", o.parse().unwrap());
    }
    tokio_tungstenite::connect_async(req)
        .await
        .map(|(ws, _)| ws)
}

fn refused(r: Result<Ws, tungstenite::Error>) -> StatusCode {
    match r {
        Err(tungstenite::Error::Http(resp)) => resp.status(),
        Err(e) => panic!("expected an HTTP refusal, got {e}"),
        Ok(_) => panic!("the connection was accepted"),
    }
}

/// Next JSON message; `None` when the socket is closed.
async fn next(ws: &mut Ws) -> Option<Value> {
    loop {
        let m = tokio::time::timeout(Duration::from_secs(10), ws.next())
            .await
            .expect("timed out waiting for the socket");
        match m {
            Some(Ok(Message::Text(t))) => return Some(serde_json::from_str(t.as_str()).unwrap()),
            Some(Ok(Message::Close(_))) | None | Some(Err(_)) => return None,
            Some(Ok(_)) => {}
        }
    }
}

/// Reads until a message satisfies `want`, returning every line text seen on
/// the way (so tests can also assert what did NOT arrive).
async fn read_until(ws: &mut Ws, mut want: impl FnMut(&Value) -> bool) -> Vec<String> {
    let mut lines = vec![];
    loop {
        let m = next(ws).await.expect("socket closed early");
        if m["type"] == "line" {
            lines.push(m["text"].as_str().unwrap().to_string());
        }
        if want(&m) {
            return lines;
        }
    }
}

fn is_line(text: &'static str) -> impl Fn(&Value) -> bool {
    move |m| m["type"] == "line" && m["text"] == text
}

async fn send(ws: &mut Ws, v: Value) {
    ws.send(Message::Text(v.to_string().into())).await.unwrap();
}

/// A world with one running server "survival" owned by alice.
async fn running() -> (tempfile::TempDir, World, SocketAddr, Site) {
    let tmp = tempfile::tempdir().unwrap();
    let w = runtime_world(tmp.path(), false, vec![]);
    with_server(&w);
    add_jar(tmp.path(), "survival");
    let mut alice = login_user(&w, "alice");
    let r = alice.post_csrf("/api/servers/survival/power", json!({"action": "start"}));
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    let addr = serve(&w).await;
    (tmp, w, addr, alice)
}

#[tokio::test(flavor = "multi_thread")]
async fn only_a_signed_in_viewer_from_the_right_origin_gets_in() {
    let (_t, w, addr, mut alice) = running().await;
    grant(&mut alice, "bob", &["power.start"]); // no console.view
    let bob = login_user(&w, "bob");
    let carol = login_user(&w, "carol");

    assert_eq!(
        refused(connect(addr, "survival", None, None).await),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        refused(connect(addr, "survival", Some("exo_session=nonsense"), None).await),
        StatusCode::UNAUTHORIZED
    );
    // Signed in but no access at all: the server is not there.
    assert_eq!(
        refused(connect(addr, "survival", Some(&cookie(&carol)), None).await),
        StatusCode::NOT_FOUND
    );
    // Access without console.view.
    assert_eq!(
        refused(connect(addr, "survival", Some(&cookie(&bob)), None).await),
        StatusCode::FORBIDDEN
    );
    // Another website driving the browser.
    assert_eq!(
        refused(
            connect(
                addr,
                "survival",
                Some(&cookie(&alice)),
                Some("http://evil.example")
            )
            .await
        ),
        StatusCode::FORBIDDEN
    );
    // The right origin is accepted.
    let own = format!("http://{addr}");
    assert!(connect(addr, "survival", Some(&cookie(&alice)), Some(&own))
        .await
        .is_ok());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_viewer_sees_history_but_cannot_send() {
    let (_t, w, addr, mut alice) = running().await;
    grant(&mut alice, "bob", &["console.view"]);
    let bob = login_user(&w, "bob");

    let mut b = connect(addr, "survival", Some(&cookie(&bob)), None)
        .await
        .unwrap();
    // History from before the connection, then the current state.
    read_until(&mut b, is_line("started")).await;
    let st = next(&mut b).await.unwrap();
    assert_eq!(st["type"], "state");
    assert_eq!(st["running"], true);

    send(&mut b, json!({"type": "command", "text": "sneak"})).await;
    let m = next(&mut b).await.unwrap();
    assert_eq!(m["type"], "error");
    assert!(m["message"].as_str().unwrap().contains("permission"));

    // The refused command never reached the server: alice's own command is
    // echoed, and "sneak" appears nowhere before it.
    let mut a = connect(addr, "survival", Some(&cookie(&alice)), None)
        .await
        .unwrap();
    send(&mut a, json!({"type": "command", "text": "ping"})).await;
    let seen = read_until(&mut a, is_line("got:ping")).await;
    assert!(!seen.iter().any(|l| l.contains("sneak")), "{seen:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_sender_gets_an_ack_and_the_echo() {
    let (_t, _w, addr, alice) = running().await;
    let mut a = connect(addr, "survival", Some(&cookie(&alice)), None)
        .await
        .unwrap();
    send(&mut a, json!({"type": "command", "text": "hello"})).await;
    let mut acked = false;
    read_until(&mut a, |m| {
        acked |= m["type"] == "ack";
        is_line("got:hello")(m)
    })
    .await;
    assert!(acked);
    // Junk is refused politely and the socket stays usable.
    send(&mut a, json!({"type": "power", "action": "kill"})).await;
    let m = read_until_type(&mut a, "error").await;
    assert_eq!(m["message"], "unrecognised message");
}

async fn read_until_type(ws: &mut Ws, t: &str) -> Value {
    loop {
        let m = next(ws).await.expect("socket closed early");
        if m["type"] == t {
            return m;
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn revoking_takes_effect_on_the_open_socket() {
    let (_t, w, addr, mut alice) = running().await;
    grant(&mut alice, "bob", &["console.view", "console.send"]);
    let bob = login_user(&w, "bob");
    let mut b = connect(addr, "survival", Some(&cookie(&bob)), None)
        .await
        .unwrap();
    send(&mut b, json!({"type": "command", "text": "one"})).await;
    read_until(&mut b, is_line("got:one")).await;

    // Sending is revoked: the very next command is refused, no waiting.
    grant(&mut alice, "bob", &["console.view"]);
    send(&mut b, json!({"type": "command", "text": "two"})).await;
    let m = read_until_type(&mut b, "error").await;
    assert!(m["message"].as_str().unwrap().contains("permission"));

    // Viewing is revoked: the socket is closed on the next re-check.
    let list = alice.get("/api/servers/survival/members").body;
    let uid = list["members"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["username"] == "bob")
        .unwrap()["user_id"]
        .as_i64()
        .unwrap();
    let r = alice.post_csrf(
        &format!("/api/servers/survival/members/{uid}/remove"),
        json!({}),
    );
    assert!(r.status.is_success(), "{:?}", r.body);
    loop {
        match next(&mut b).await {
            None => break,
            Some(m) => assert_ne!(m["text"], "got:two", "the refused command ran"),
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_signed_out_session_is_cut_off() {
    let (_t, w, addr, _alice) = running().await;
    let mut bob_owner = login_user(&w, "alice");
    let mut s = connect(addr, "survival", Some(&cookie(&bob_owner)), None)
        .await
        .unwrap();
    read_until(&mut s, is_line("started")).await;
    let r = bob_owner.post_csrf("/api/logout", json!({}));
    assert!(r.status.is_success(), "{:?}", r.body);
    while next(&mut s).await.is_some() {}
}

#[tokio::test(flavor = "multi_thread")]
async fn the_socket_follows_a_restart() {
    let (_t, _w, addr, mut alice) = running().await;
    let mut a = connect(addr, "survival", Some(&cookie(&alice)), None)
        .await
        .unwrap();
    read_until(&mut a, is_line("started")).await;
    let r = alice.post_csrf("/api/servers/survival/power", json!({"action": "restart"}));
    assert_eq!(r.status, StatusCode::ACCEPTED);
    // The old run ends (state change), then the new run's first line arrives
    // on the same socket.
    let mut saw_stop = false;
    read_until(&mut a, |m| {
        saw_stop |= m["type"] == "state" && m["running"] == false;
        saw_stop && is_line("started")(m)
    })
    .await;
}
