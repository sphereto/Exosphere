// SPDX-License-Identifier: AGPL-3.0-only
//! A certificate for the public door from Let's Encrypt (or another ACME
//! authority), proved with the HTTP-01 check: the authority fetches a file
//! from port 80 of the domain. That port is opened only while an order runs.

use std::collections::HashMap;
use std::io::Write;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::extract::{Path as UrlPath, State};
use axum::http::StatusCode;
use axum::routing::get;
use axum::Router;
use instant_acme::{
    Account, AccountCredentials, ChallengeType, Identifier, LetsEncrypt, NewAccount, NewOrder,
    OrderStatus, RetryPolicy,
};
use serde::{Deserialize, Serialize};
use tokio::net::TcpListener;

use crate::tls::Certificate;

/// The whole of one order, so a silent authority cannot hang it.
const ORDER_LIMIT: Duration = Duration::from_secs(300);
const HEALTHY_CHECK: Duration = Duration::from_secs(12 * 60 * 60);
/// Let's Encrypt allows few failed checks per hour, so failures back off.
const FIRST_RETRY: Duration = Duration::from_secs(15 * 60);

pub fn production() -> String {
    LetsEncrypt::Production.url().to_string()
}

pub fn staging() -> String {
    LetsEncrypt::Staging.url().to_string()
}

#[derive(Clone, Debug)]
pub struct Settings {
    pub domain: String,
    /// The authority's directory address.
    pub directory: String,
    /// Extra root to trust when talking to the authority (for a private one).
    pub root: Option<PathBuf>,
    /// Where the check is answered, normally port 80.
    pub http: SocketAddr,
    /// Where the account, certificate and key are kept.
    pub folder: PathBuf,
}

impl Settings {
    pub fn certificate_file(&self) -> PathBuf {
        self.folder.join("fullchain.pem")
    }

    pub fn key_file(&self) -> PathBuf {
        self.folder.join("privkey.pem")
    }
}

/// What the stored certificate was ordered for.
#[derive(Serialize, Deserialize, PartialEq)]
struct Ordered {
    domain: String,
    directory: String,
}

#[derive(Serialize, Deserialize)]
struct Stored {
    directory: String,
    credentials: AccountCredentials,
}

type Answers = Arc<Mutex<HashMap<String, String>>>;

/// Writes beside the file and renames, so a half-written one is never read.
/// Only the panel's own account may read it.
fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let mut partial = path.as_os_str().to_owned();
    partial.push(".new");
    let partial = PathBuf::from(partial);
    let _ = std::fs::remove_file(&partial);
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options.open(&partial)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    std::fs::rename(&partial, path)
}

/// Due two thirds of the way through the certificate's own life, whatever its
/// length: Let's Encrypt is shortening it from 90 days.
fn renew_at(not_before: i64, not_after: i64) -> i64 {
    not_before + (not_after - not_before).max(0) / 3 * 2
}

pub(crate) fn validity(pem: &[u8]) -> Option<(i64, i64)> {
    let (_, pem) = x509_parser::pem::parse_x509_pem(pem).ok()?;
    let cert = pem.parse_x509().ok()?;
    let v = cert.validity();
    Some((v.not_before.timestamp(), v.not_after.timestamp()))
}

/// Whether a certificate has to be ordered now.
pub fn due(settings: &Settings, now: SystemTime) -> bool {
    let ordered = std::fs::read(settings.folder.join("ordered.json"))
        .ok()
        .and_then(|b| serde_json::from_slice::<Ordered>(&b).ok());
    let wanted = Ordered {
        domain: settings.domain.clone(),
        directory: settings.directory.clone(),
    };
    if ordered != Some(wanted) {
        return true;
    }
    let (cert, key) = (settings.certificate_file(), settings.key_file());
    if crate::tls::load(&cert, &key).is_err() {
        return true;
    }
    let now = now
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64);
    match std::fs::read(cert).ok().and_then(|pem| validity(&pem)) {
        Some((from, to)) => now >= renew_at(from, to),
        None => true,
    }
}

async fn account(settings: &Settings) -> Result<Account, String> {
    let fail = |e: instant_acme::Error| format!("ACME account: {e}");
    let builder = || match &settings.root {
        Some(root) => Account::builder_with_root(root),
        None => Account::builder(),
    };
    let file = settings.folder.join("account.json");
    if let Some(stored) = std::fs::read(&file)
        .ok()
        .and_then(|b| serde_json::from_slice::<Stored>(&b).ok())
        .filter(|s| s.directory == settings.directory)
    {
        return builder()
            .map_err(fail)?
            .from_credentials(stored.credentials)
            .await
            .map_err(fail);
    }
    let (account, credentials) = builder()
        .map_err(fail)?
        .create(
            &NewAccount {
                contact: &[],
                // The panel refuses to start an order without the owner's yes.
                terms_of_service_agreed: true,
                only_return_existing: false,
            },
            settings.directory.clone(),
            None,
        )
        .await
        .map_err(fail)?;
    let stored = Stored {
        directory: settings.directory.clone(),
        credentials,
    };
    let bytes = serde_json::to_vec(&stored).map_err(|e| e.to_string())?;
    write_private(&file, &bytes).map_err(|e| format!("cannot keep the ACME account: {e}"))?;
    Ok(account)
}

async fn answer(
    State(answers): State<Answers>,
    UrlPath(token): UrlPath<String>,
) -> Result<String, StatusCode> {
    let answers = answers.lock().unwrap_or_else(|e| e.into_inner());
    answers.get(&token).cloned().ok_or(StatusCode::NOT_FOUND)
}

/// Returns the certificate chain and its new private key, both PEM.
async fn order(settings: &Settings, answers: &Answers) -> Result<(String, String), String> {
    let fail = |e: instant_acme::Error| format!("ACME order: {e}");
    let account = account(settings).await?;
    let names = [Identifier::Dns(settings.domain.clone())];
    let mut order = account
        .new_order(&NewOrder::new(&names))
        .await
        .map_err(fail)?;
    let mut authorizations = order.authorizations();
    while let Some(authorization) = authorizations.next().await {
        let mut authorization = authorization.map_err(fail)?;
        if authorization.status == instant_acme::AuthorizationStatus::Valid {
            continue;
        }
        let mut challenge = authorization
            .challenge(ChallengeType::Http01)
            .ok_or("the authority offers no HTTP-01 check")?;
        answers.lock().unwrap_or_else(|e| e.into_inner()).insert(
            challenge.token.clone(),
            challenge.key_authorization().as_str().to_string(),
        );
        challenge.set_ready().await.map_err(fail)?;
    }
    let status = order
        .poll_ready(&RetryPolicy::default())
        .await
        .map_err(fail)?;
    if status != OrderStatus::Ready {
        return Err(format!(
            "the authority could not check {0}. It must reach http://{0}/ on port 80: check the domain's DNS record, the router and the firewall",
            settings.domain
        ));
    }
    let key = order.finalize().await.map_err(fail)?;
    let chain = order
        .poll_certificate(&RetryPolicy::default())
        .await
        .map_err(fail)?;
    Ok((chain, key))
}

/// Keeps the pair only if it can actually be served.
fn keep(settings: &Settings, chain: &str, key: &str) -> Result<(), String> {
    let fail = |e: std::io::Error| format!("cannot keep the certificate: {e}");
    let (cert_new, key_new) = (
        settings.folder.join("next-fullchain.pem"),
        settings.folder.join("next-privkey.pem"),
    );
    write_private(&cert_new, chain.as_bytes()).map_err(fail)?;
    write_private(&key_new, key.as_bytes()).map_err(fail)?;
    crate::tls::load(&cert_new, &key_new)?;
    std::fs::rename(&key_new, settings.key_file()).map_err(fail)?;
    std::fs::rename(&cert_new, settings.certificate_file()).map_err(fail)?;
    let ordered = Ordered {
        domain: settings.domain.clone(),
        directory: settings.directory.clone(),
    };
    let bytes = serde_json::to_vec(&ordered).map_err(|e| e.to_string())?;
    write_private(&settings.folder.join("ordered.json"), &bytes).map_err(fail)
}

/// Orders a certificate if one is due at `now`, and starts serving it.
/// Returns whether it did.
pub async fn ensure(
    settings: &Settings,
    certificate: &Certificate,
    now: SystemTime,
) -> Result<bool, String> {
    if !due(settings, now) {
        return Ok(false);
    }
    std::fs::create_dir_all(&settings.folder)
        .map_err(|e| format!("{}: {e}", settings.folder.display()))?;
    let listener = TcpListener::bind(settings.http).await.map_err(|e| {
        format!(
            "cannot listen on {} for the certificate check ({e}). Another program, such as a web server, may be using it",
            settings.http
        )
    })?;
    let answers = Answers::default();
    let app = Router::new()
        .route("/.well-known/acme-challenge/{token}", get(answer))
        .with_state(answers.clone());
    let server = tokio::spawn(async move { axum::serve(listener, app).await });
    let result = tokio::time::timeout(ORDER_LIMIT, order(settings, &answers)).await;
    server.abort();
    let _ = server.await; // the port is free again
    let (chain, key) = result.map_err(|_| "the authority did not finish in time".to_string())??;
    keep(settings, &chain, &key)?;
    certificate.reload()?;
    Ok(true)
}

fn next_retry(last: Duration) -> Duration {
    (last * 2).clamp(FIRST_RETRY, HEALTHY_CHECK)
}

/// Orders and renews for as long as the program runs.
pub async fn run(settings: Settings, certificate: Arc<Certificate>) {
    let mut retry = Duration::ZERO;
    loop {
        let wait = match ensure(&settings, &certificate, SystemTime::now()).await {
            Ok(made) => {
                if made {
                    eprintln!("exosphere: got a new certificate for {}", settings.domain);
                }
                retry = Duration::ZERO;
                HEALTHY_CHECK
            }
            Err(e) => {
                retry = next_retry(retry);
                eprintln!(
                    "exosphere: no new certificate ({e}). Trying again in {} minutes.",
                    retry.as_secs() / 60
                );
                retry
            }
        };
        tokio::time::sleep(wait).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renewal_follows_the_certificates_own_length() {
        const DAY: i64 = 86_400;
        for days in [90, 64, 45, 6] {
            assert_eq!(renew_at(0, days * DAY), days * DAY / 3 * 2);
        }
    }

    #[test]
    fn failures_back_off_and_stop_growing() {
        let first = next_retry(Duration::ZERO);
        assert_eq!(first, FIRST_RETRY);
        assert_eq!(next_retry(first), FIRST_RETRY * 2);
        assert_eq!(next_retry(HEALTHY_CHECK), HEALTHY_CHECK);
    }
}
