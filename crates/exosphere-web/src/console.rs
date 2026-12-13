// SPDX-License-Identifier: AGPL-3.0-only
//! The live console of one server, over a WebSocket.
//!
//! `GET /api/servers/{id}/console` (upgrade). The browser's session cookie
//! signs the connection in, and:
//!
//! * the Origin header, when present, must name the host it connected to;
//! * the user needs `console.view` on this server to connect;
//! * every command is checked against the database again at the moment it is
//!   sent (`console.send`), so a permission removed a second ago already
//!   counts, and a refused command is not written to the server;
//! * every `recheck` interval the session and `console.view` are checked
//!   again, and the socket is closed if either is gone;
//! * the socket follows the server across restarts: when a new process
//!   replaces the old one, its history is sent and the feed continues.
//!
//! Server to client (JSON text): `{"type":"line","seq":0,"stream":"stdout",
//! "text":"..."}`, `{"type":"state","running":true,"code":null}`,
//! `{"type":"ack","what":"command"}`, `{"type":"error","message":"..."}`,
//! `{"type":"notice","message":"..."}`.
//! Client to server: `{"type":"command","text":"list"}`. Power is a REST
//! route, not a socket message.
//!
//! The text of commands is NOT written to the audit log (commands can carry
//! passwords); the fact that a user sent one is.

use std::net::SocketAddr;
use std::sync::Arc;

use axum::extract::ws::{CloseFrame, Message, WebSocket, WebSocketUpgrade};
use axum::extract::{ConnectInfo, Path, State};
use axum::http::header::{HOST, ORIGIN};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use exosphere_core::perm::Permission;
use exosphere_store::UserId;
use exosphere_supervisor::{ConsoleLine, ManagedProcess, ProcState, Stream};
use serde::{Deserialize, Serialize};
use tokio::sync::{broadcast, watch};

use crate::{client_ip, require_session, server_err, with_auth, ApiError, AppState};

/// Longest message the socket accepts from a browser.
const MAX_MESSAGE: usize = 8 * 1024;
/// WebSocket close code for "policy violation".
const CLOSE_POLICY: u16 = 1008;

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
}

/// A browser sends Origin on every WebSocket handshake. If it names another
/// host than the one it connected to, a different website is driving the
/// browser. Clients that send no Origin (scripts) pass: they cannot ride on
/// someone else's browser session.
fn origin_ok(headers: &HeaderMap) -> bool {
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

pub(crate) async fn console(
    State(st): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(id): Path<String>,
    ws: WebSocketUpgrade,
) -> Result<Response, ApiError> {
    if !origin_ok(&headers) {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "cross-site request refused",
        ));
    }
    let (token, info) = require_session(&st, &headers, false).await?;
    let me = info.user.id;
    let sid = id.clone();
    with_auth(&st, move |a, _| {
        a.store().require(me, &sid, Permission::ConsoleView)
    })
    .await?
    .map_err(server_err)?;
    let ip = client_ip(&st, &headers, peer);
    Ok(ws
        .max_message_size(MAX_MESSAGE)
        .max_frame_size(MAX_MESSAGE)
        .on_upgrade(move |socket| session(socket, st, token, me, id, ip)))
}

/// Is this session still valid, and may this user still do `p` here? Asked of
/// the database each time, never remembered from when the socket opened.
async fn allowed(st: &AppState, token: &str, me: UserId, server: &str, p: Permission) -> bool {
    let (t, s) = (token.to_string(), server.to_string());
    with_auth(st, move |a, now| {
        a.check_session(&t, now).is_ok_and(|i| i.user.id == me)
            && a.store().require(me, &s, p).is_ok()
    })
    .await
    .unwrap_or(false)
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

async fn send_state(socket: &mut WebSocket, state: Option<ProcState>) -> Result<(), axum::Error> {
    let (running, code) = match state {
        Some(ProcState::Running { .. }) => (true, None),
        Some(ProcState::Exited { code }) => (false, code),
        None => (false, None),
    };
    send(socket, Out::State { running, code }).await
}

async fn close(socket: &mut WebSocket, reason: &'static str) {
    let _ = socket
        .send(Message::Close(Some(CloseFrame {
            code: CLOSE_POLICY,
            reason: reason.into(),
        })))
        .await;
}

/// What the socket is currently following.
#[derive(Default)]
struct Feed {
    process: Option<Arc<ManagedProcess>>,
    live: Option<broadcast::Receiver<ConsoleLine>>,
    state: Option<watch::Receiver<ProcState>>,
}

impl Feed {
    /// Follows `p`: sends its history and current state, then listens.
    async fn attach(
        &mut self,
        socket: &mut WebSocket,
        p: Option<Arc<ManagedProcess>>,
    ) -> Result<(), axum::Error> {
        let Some(p) = p else {
            *self = Feed::default();
            return send_state(socket, None).await;
        };
        let (history, live) = p.subscribe();
        for line in &history {
            send_line(socket, line).await?;
        }
        send_state(socket, Some(p.state())).await?;
        self.state = Some(p.state_receiver());
        self.live = Some(live);
        self.process = Some(p);
        Ok(())
    }

    fn is_following(&self, p: &Option<Arc<ManagedProcess>>) -> bool {
        match (&self.process, p) {
            (None, None) => true,
            (Some(a), Some(b)) => Arc::ptr_eq(a, b),
            _ => false,
        }
    }
}

async fn next_line(
    rx: &mut Option<broadcast::Receiver<ConsoleLine>>,
) -> Result<ConsoleLine, broadcast::error::RecvError> {
    match rx {
        Some(r) => r.recv().await,
        None => std::future::pending().await,
    }
}

async fn next_state(rx: &mut Option<watch::Receiver<ProcState>>) -> Option<ProcState> {
    match rx {
        Some(r) => match r.changed().await {
            Ok(()) => Some(*r.borrow_and_update()),
            Err(_) => None,
        },
        None => std::future::pending().await,
    }
}

async fn session(
    mut socket: WebSocket,
    st: AppState,
    token: String,
    me: UserId,
    server: String,
    ip: String,
) {
    let Some(rt) = st.shared.cfg.runtime.clone() else {
        // Nothing can run here, so there is nothing to follow.
        let _ = send(
            &mut socket,
            Out::Error {
                message: "this host is not set up to run servers".into(),
            },
        )
        .await;
        return;
    };
    let mut feed = Feed::default();
    if feed
        .attach(&mut socket, st.shared.registry.get(&server))
        .await
        .is_err()
    {
        return;
    }
    let mut tick = tokio::time::interval(rt.recheck);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    tick.tick().await; // the first tick is immediate

    loop {
        tokio::select! {
            line = next_line(&mut feed.live) => match line {
                Ok(l) => if send_line(&mut socket, &l).await.is_err() { return },
                Err(broadcast::error::RecvError::Lagged(n)) => {
                    let notice = Out::Notice { message: format!("skipped {n} console lines") };
                    if send(&mut socket, notice).await.is_err() { return }
                }
                Err(broadcast::error::RecvError::Closed) => feed.live = None,
            },
            state = next_state(&mut feed.state) => match state {
                Some(s) => if send_state(&mut socket, Some(s)).await.is_err() { return },
                // The process task is finished; nothing more will change.
                None => feed.state = None,
            },
            _ = tick.tick() => {
                if !allowed(&st, &token, me, &server, Permission::ConsoleView).await {
                    close(&mut socket, "permission removed").await;
                    return;
                }
                let now = st.shared.registry.get(&server);
                if !feed.is_following(&now) && feed.attach(&mut socket, now).await.is_err() {
                    return;
                }
            },
            msg = socket.recv() => match msg {
                Some(Ok(Message::Text(text))) => {
                    match command(&st, &token, me, &server, &ip, &feed, text.as_str()).await {
                        Reply::Say(out) => if send(&mut socket, out).await.is_err() { return },
                        Reply::Close => { close(&mut socket, "permission removed").await; return }
                    }
                }
                Some(Ok(Message::Close(_))) | None | Some(Err(_)) => return,
                Some(Ok(_)) => {}
            },
        }
    }
}

enum Reply {
    Say(Out<'static>),
    Close,
}

/// Handles one client message. The permission check happens here, per message.
async fn command(
    st: &AppState,
    token: &str,
    me: UserId,
    server: &str,
    ip: &str,
    feed: &Feed,
    text: &str,
) -> Reply {
    let say = |m: &str| {
        Reply::Say(Out::Error {
            message: m.to_string(),
        })
    };
    let Ok(In::Command { text }) = serde_json::from_str::<In>(text) else {
        return say("unrecognised message");
    };
    if !allowed(st, token, me, server, Permission::ConsoleSend).await {
        // Losing the right to send is a refusal; losing the right to watch,
        // or the session itself, ends the connection.
        if !allowed(st, token, me, server, Permission::ConsoleView).await {
            return Reply::Close;
        }
        return say("you do not have permission to send commands");
    }
    let Some(p) = feed.process.as_ref() else {
        return say("the server is not running");
    };
    let (sid, ipc) = (server.to_string(), ip.to_string());
    let _ = with_auth(st, move |a, now| {
        a.store()
            .audit_server(Some(me), &sid, "console_command", "", &ipc, now)
    })
    .await;
    match p.send_line(&text).await {
        Ok(()) => Reply::Say(Out::Ack { what: "command" }),
        Err(e) => say(&e.to_string()),
    }
}
