// SPDX-License-Identifier: AGPL-3.0-only
//! Panel settings, on the admin door only. The domain and certificate are
//! shown here but chosen when the panel is started.

use std::path::PathBuf;
use std::time::Duration;

use axum::body::Bytes;
use axum::extract::{ConnectInfo, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use serde::Deserialize;
use serde_json::json;
use std::net::SocketAddr;

use crate::{ok, parse, require_admin, store_err, with_auth, ApiError, AppState};

pub(crate) const NAME: &str = "network_name";

/// What the public door was started with.
pub struct PublicTls {
    pub domain: Option<String>,
    pub certificate: PathBuf,
}

pub(crate) async fn get(
    State(st): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    require_admin(&st, &headers, false).await?;
    let (name, require_2fa) = with_auth(&st, |a, _| {
        let s = a.store();
        Ok((
            s.get_setting(NAME)?,
            s.get_setting(exosphere_store::REQUIRE_2FA)?,
        ))
    })
    .await?
    .map_err(store_err)?;
    let tls = st.shared.public_tls.get();
    let expires = tls
        .and_then(|t| std::fs::read(&t.certificate).ok())
        .and_then(|pem| crate::acme::validity(&pem))
        .map(|(_, to)| to);
    let left = expires.map(|to| {
        Duration::from_secs(to.max(0) as u64).as_secs() as i64 - (st.shared.now)() as i64
    });
    Ok(ok(
        StatusCode::OK,
        json!({
            "network_name": name.unwrap_or_default(),
            "require_2fa": require_2fa.as_deref() == Some("1"),
            "https": tls.is_some(),
            "domain": tls.and_then(|t| t.domain.clone()),
            "expires": expires,
            "expired": left.is_some_and(|l| l <= 0),
        }),
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Change {
    network_name: String,
    require_2fa: bool,
}

pub(crate) async fn set(
    State(st): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ApiError> {
    let info = require_admin(&st, &headers, true).await?;
    let b: Change = parse(&body)?;
    let name = b.network_name.trim().to_string();
    if name.chars().count() > 40 || name.chars().any(char::is_control) {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "a network name is at most 40 characters",
        ));
    }
    let (user, ip) = (info.user.id, peer.ip().to_string());
    with_auth(&st, move |a, now| {
        let flag = if b.require_2fa { "1" } else { "0" };
        a.store().set_setting(NAME, &name)?;
        a.store().set_setting(exosphere_store::REQUIRE_2FA, flag)?;
        a.store().audit(
            Some(user),
            "panel_settings",
            &format!("require_2fa={flag}"),
            &ip,
            now,
        )
    })
    .await?
    .map_err(store_err)?;
    Ok(ok(StatusCode::OK, json!({ "status": "ok" })))
}
