// SPDX-License-Identifier: AGPL-3.0-only
//! Proof of concept: one server process, its console over a WebSocket, and the
//! permission checks applied to every message, not just to the connection.
//!
//! This is not the panel. Sign-in, sessions and the database come in step 2;
//! here a token stands in for "who is this user", mapped to an [`Access`].
//!
//! Messages from the server (JSON text):
//! `{"type":"line","seq":0,"stream":"stdout","text":"..."}`,
//! `{"type":"state","running":true,"code":null}`, `{"type":"ack","what":"..."}`,
//! `{"type":"error","message":"..."}`, `{"type":"notice","message":"..."}`.
//!
//! Messages from the client:
//! `{"type":"command","text":"list"}` and `{"type":"power","action":"stop"|"kill"}`.

use std::sync::Arc;

use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Query, State};
use axum::http::header::{HOST, ORIGIN};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use exosphere_core::perm::{Access, Permission};
use exosphere_supervisor::{ConsoleLine, ManagedProcess, ProcState, Stream};
use serde::{Deserialize, Serialize};
use tokio::sync::broadcast::error::RecvError;

/// Maps a bearer token to what that user may do on the server.
#[derive(Default)]
pub struct Tokens(Vec<(String, Access)>);

impl Tokens {
    pub fn new() -> Self {
        Self::default()
    }

    /// Empty tokens are ignored so a missing setting can never mean "no password".
    pub fn with(mut self, token: &str, access: Access) -> Self {
        if !token.is_empty() {
            self.0.push((token.to_string(), access));
        }
        self
    }

    fn lookup(&self, presented: &str) -> Option<Access> {
        // Compare every token in constant time for its length.
        let mut found = None;
        for (token, access) in &self.0 {
            if ct_eq(token.as_bytes(), presented.as_bytes()) {
                found = Some(access.clone());
            }
        }
        found
    }
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

pub struct App {
    pub process: Arc<ManagedProcess>,
    pub tokens: Tokens,
}

pub fn router(app: Arc<App>) -> Router {
    Router::new()
        .route("/status", get(status))
        .route("/console", get(console))
        .with_state(app)
}

#[derive(Deserialize)]
struct TokenQuery {
    token: Option<String>,
}

/// A browser sends an Origin header on WebSocket connections. If it names a
/// different host than the one it connected to, another website is driving
/// the browser, so refuse. Clients that send no Origin (scripts) pass.
pub fn origin_ok(headers: &HeaderMap) -> bool {
    let Some(origin) = headers.get(ORIGIN) else {
        return true;
    };
    let origin = origin
        .to_str()
        .ok()
        .and_then(|o| o.split_once("://"))
        .map(|(_, rest)| rest.trim_end_matches('/'));
    let host = headers.get(HOST).and_then(|h| h.to_str().ok());
    matches!((origin, host), (Some(o), Some(h)) if o.eq_ignore_ascii_case(h))
}

async fn status(State(app): State<Arc<App>>, Query(q): Query<TokenQuery>) -> Response {
    let Some(access) = app.tokens.lookup(q.token.as_deref().unwrap_or("")) else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    if access.check(Permission::ConsoleView).is_err() {
        return StatusCode::FORBIDDEN.into_response();
    }
    let body = match app.process.state() {
        ProcState::Running { pid } => serde_json::json!({"running": true, "pid": pid}),
        ProcState::Exited { code } => serde_json::json!({"running": false, "code": code}),
    };
    Json(body).into_response()
}

async fn console(
    State(app): State<Arc<App>>,
    Query(q): Query<TokenQuery>,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> Response {
    let Some(access) = app.tokens.lookup(q.token.as_deref().unwrap_or("")) else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    if !origin_ok(&headers) {
        return StatusCode::FORBIDDEN.into_response();
    }
    ws.on_upgrade(move |socket| session(socket, app, access))
}

#[derive(Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum Out<'a> {
    Line {
        seq: u64,
        stream: &'a str,
        text: &'a str,
    },
    State {
        running: bool,
        code: Option<i32>,
    },
    Ack {
        what: &'a str,
    },
    Error {
        message: String,
    },
    Notice {
        message: String,
    },
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum In {
    Command { text: String },
    Power { action: String },
}

async fn send(socket: &mut WebSocket, msg: Out<'_>) -> Result<(), axum::Error> {
    let json = serde_json::to_string(&msg).expect("messages always serialize");
    socket.send(Message::Text(json.into())).await
}

async fn send_line(socket: &mut WebSocket, l: &ConsoleLine) -> Result<(), axum::Error> {
    let stream = match l.stream {
        Stream::Stdout => "stdout",
        Stream::Stderr => "stderr",
        Stream::System => "system",
    };
    send(
        socket,
        Out::Line {
            seq: l.seq,
            stream,
            text: &l.text,
        },
    )
    .await
}

async fn send_state(socket: &mut WebSocket, state: ProcState) -> Result<(), axum::Error> {
    match state {
        ProcState::Running { .. } => {
            send(
                socket,
                Out::State {
                    running: true,
                    code: None,
                },
            )
            .await
        }
        ProcState::Exited { code } => {
            send(
                socket,
                Out::State {
                    running: false,
                    code,
                },
            )
            .await
        }
    }
}

async fn session(mut socket: WebSocket, app: Arc<App>, access: Access) {
    // Viewing is its own permission: without it the connection is refused.
    if let Err(denied) = access.check(Permission::ConsoleView) {
        let _ = send(
            &mut socket,
            Out::Error {
                message: denied.to_string(),
            },
        )
        .await;
        return;
    }
    let (history, mut live) = app.process.subscribe();
    for line in &history {
        if send_line(&mut socket, line).await.is_err() {
            return;
        }
    }
    if send_state(&mut socket, app.process.state()).await.is_err() {
        return;
    }

    let mut state_rx = app.process.state_receiver();
    let mut watching_state = true;
    loop {
        tokio::select! {
            line = live.recv() => match line {
                Ok(l) => if send_line(&mut socket, &l).await.is_err() { return },
                Err(RecvError::Lagged(n)) => {
                    let notice = Out::Notice { message: format!("skipped {n} console lines") };
                    if send(&mut socket, notice).await.is_err() { return }
                }
                Err(RecvError::Closed) => return,
            },
            changed = state_rx.changed(), if watching_state => match changed {
                Ok(()) => {
                    let state = *state_rx.borrow_and_update();
                    if send_state(&mut socket, state).await.is_err() { return }
                }
                // The process task is finished; nothing more will change.
                Err(_) => watching_state = false,
            },
            msg = socket.recv() => match msg {
                Some(Ok(Message::Text(text))) => {
                    let reply = handle(text.as_str(), &access, &app.process).await;
                    if send(&mut socket, reply).await.is_err() { return }
                }
                Some(Ok(Message::Close(_))) | None | Some(Err(_)) => return,
                Some(Ok(_)) => {}
            },
        }
    }
}

/// The permission check runs here, on every message.
async fn handle(text: &str, access: &Access, process: &Arc<ManagedProcess>) -> Out<'static> {
    let msg = match serde_json::from_str::<In>(text) {
        Ok(m) => m,
        Err(_) => {
            return Out::Error {
                message: "unrecognised message".into(),
            }
        }
    };
    match msg {
        In::Command { text } => {
            if let Err(d) = access.check(Permission::ConsoleSend) {
                return Out::Error {
                    message: d.to_string(),
                };
            }
            eprintln!("[activity] console command: {text}");
            match process.send_line(&text).await {
                Ok(()) => Out::Ack { what: "command" },
                Err(e) => Out::Error {
                    message: e.to_string(),
                },
            }
        }
        In::Power { action } => {
            let needed = match action.as_str() {
                "stop" => Permission::PowerStop,
                "kill" => Permission::PowerKill,
                _ => {
                    return Out::Error {
                        message: "unknown power action".into(),
                    }
                }
            };
            if let Err(d) = access.check(needed) {
                return Out::Error {
                    message: d.to_string(),
                };
            }
            eprintln!("[activity] power: {action}");
            let p = Arc::clone(process);
            tokio::spawn(async move {
                if action == "stop" {
                    p.stop().await;
                } else {
                    p.kill().await;
                }
            });
            Out::Ack { what: "power" }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    fn headers(origin: Option<&str>, host: Option<&str>) -> HeaderMap {
        let mut h = HeaderMap::new();
        if let Some(o) = origin {
            h.insert(ORIGIN, HeaderValue::from_str(o).unwrap());
        }
        if let Some(x) = host {
            h.insert(HOST, HeaderValue::from_str(x).unwrap());
        }
        h
    }

    #[test]
    fn origin_must_match_host_when_present() {
        assert!(origin_ok(&headers(None, Some("panel.example.com"))));
        assert!(origin_ok(&headers(
            Some("https://panel.example.com"),
            Some("panel.example.com")
        )));
        assert!(origin_ok(&headers(
            Some("http://127.0.0.1:8750"),
            Some("127.0.0.1:8750")
        )));
        assert!(!origin_ok(&headers(
            Some("https://evil.example"),
            Some("panel.example.com")
        )));
        assert!(!origin_ok(&headers(
            Some("https://panel.example.com.evil.example"),
            Some("panel.example.com")
        )));
        assert!(!origin_ok(&headers(
            Some("null"),
            Some("panel.example.com")
        )));
        assert!(!origin_ok(&headers(
            Some("https://panel.example.com"),
            None
        )));
    }

    #[test]
    fn tokens_map_to_access_and_empty_tokens_never_match() {
        let t = Tokens::new()
            .with("admin-token-123", Access::owner())
            .with("", Access::owner());
        assert!(t.lookup("admin-token-123").is_some());
        assert!(t.lookup("").is_none());
        assert!(t.lookup("admin-token-12").is_none());
        assert!(t.lookup("ADMIN-TOKEN-123").is_none());
    }
}
