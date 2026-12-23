// SPDX-License-Identifier: AGPL-3.0-only
//! HTTPS for the public door, from a certificate and key in files. The files
//! are read again when they change, so a renewed certificate needs no restart.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, SystemTime};

use axum::Router;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder;
use hyper_util::service::TowerToHyperService;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::ServerConfig;
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tower::Service;

type Stamp = (Option<SystemTime>, Option<SystemTime>);

pub struct Certificate {
    cert: PathBuf,
    key: PathBuf,
    /// `None` until a first certificate exists; connections are dropped till then.
    config: RwLock<Option<Arc<ServerConfig>>>,
    seen: Mutex<Stamp>,
}

pub(crate) fn load(cert: &PathBuf, key: &PathBuf) -> Result<Arc<ServerConfig>, String> {
    let chain: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(cert)
        .map_err(|e| format!("certificate {}: {e}", cert.display()))?
        .collect::<Result<_, _>>()
        .map_err(|e| format!("certificate {}: {e}", cert.display()))?;
    if chain.is_empty() {
        return Err(format!(
            "certificate {} holds no certificate",
            cert.display()
        ));
    }
    let key = PrivateKeyDer::from_pem_file(key)
        .map_err(|e| format!("private key {}: {e}", key.display()))?;
    // ring has no post-quantum key exchange yet; classic X25519 and P-256 still
    // protect traffic today, and ring needs no extra C tools to build on Windows.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_no_client_auth()
        .with_single_cert(chain, key)
        .map_err(|e| format!("certificate and key do not fit together: {e}"))?;
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(Arc::new(config))
}

fn stamp(cert: &PathBuf, key: &PathBuf) -> Stamp {
    let when = |p: &PathBuf| std::fs::metadata(p).and_then(|m| m.modified()).ok();
    (when(cert), when(key))
}

impl Certificate {
    pub fn new(cert: PathBuf, key: PathBuf) -> Result<Arc<Self>, String> {
        let config = load(&cert, &key)?;
        let seen = stamp(&cert, &key);
        Ok(Arc::new(Self {
            cert,
            key,
            config: RwLock::new(Some(config)),
            seen: Mutex::new(seen),
        }))
    }

    /// For files that are still to be made (see `acme`). Whatever usable pair
    /// is already there is served meanwhile.
    pub fn waiting(cert: PathBuf, key: PathBuf) -> Arc<Self> {
        let config = load(&cert, &key).ok();
        let seen = stamp(&cert, &key);
        Arc::new(Self {
            cert,
            key,
            config: RwLock::new(config),
            seen: Mutex::new(seen),
        })
    }

    /// Whether there is a certificate to serve.
    pub fn ready(&self) -> bool {
        self.current().is_some()
    }

    /// Reads the files now, whether or not their times changed.
    pub fn reload(&self) -> Result<(), String> {
        let mut seen = self.seen.lock().unwrap_or_else(|e| e.into_inner());
        *seen = stamp(&self.cert, &self.key);
        let config = load(&self.cert, &self.key)?;
        *self.config.write().unwrap_or_else(|e| e.into_inner()) = Some(config);
        Ok(())
    }

    fn current(&self) -> Option<Arc<ServerConfig>> {
        self.config
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Reads the files again if either changed. A bad pair is an error and
    /// leaves the working one in place.
    pub fn reload_if_changed(&self) -> Result<bool, String> {
        let now = stamp(&self.cert, &self.key);
        let mut seen = self.seen.lock().unwrap_or_else(|e| e.into_inner());
        if *seen == now {
            return Ok(false);
        }
        *seen = now; // a broken pair is not retried until it changes again
        let config = load(&self.cert, &self.key)?;
        *self.config.write().unwrap_or_else(|e| e.into_inner()) = Some(config);
        Ok(true)
    }

    /// Checks for a renewed certificate now and then, for as long as it runs.
    pub async fn watch(self: Arc<Self>, every: Duration) {
        loop {
            tokio::time::sleep(every).await;
            match self.reload_if_changed() {
                Ok(true) => eprintln!("exosphere: loaded the renewed certificate"),
                Ok(false) => {}
                Err(e) => eprintln!("exosphere: keeping the old certificate: {e}"),
            }
        }
    }
}

/// Serves `app` over HTTPS on `listener`, for as long as the program runs.
pub async fn serve(
    listener: TcpListener,
    app: Router,
    certificate: Arc<Certificate>,
) -> std::io::Result<()> {
    // Kept open: a sender that goes away would read as a stop.
    let (_never, stop) = tokio::sync::watch::channel(false);
    serve_until(listener, app, certificate, stop).await
}

/// Serves `app` over HTTPS on `listener` until `stop` turns true. It then takes
/// no new connections and returns once the ones under way are finished: a
/// request in progress is answered, an idle connection is closed. The caller
/// decides how long to wait for that.
pub async fn serve_until(
    listener: TcpListener,
    app: Router,
    certificate: Arc<Certificate>,
    stop: tokio::sync::watch::Receiver<bool>,
) -> std::io::Result<()> {
    let mut make = app.into_make_service_with_connect_info::<SocketAddr>();
    let mut connections = tokio::task::JoinSet::new();
    loop {
        while connections.try_join_next().is_some() {}
        let accepted = tokio::select! {
            () = crate::stopped(stop.clone()) => break,
            accepted = listener.accept() => accepted,
        };
        let Ok((tcp, peer)) = accepted else {
            // Out of file handles and the like: wait rather than spin.
            tokio::time::sleep(Duration::from_millis(100)).await;
            continue;
        };
        let Some(config) = certificate.current() else {
            continue;
        };
        let acceptor = TlsAcceptor::from(config);
        let Ok(service) = make.call(peer).await;
        let stop = stop.clone();
        connections.spawn(async move {
            let handshake = tokio::time::timeout(Duration::from_secs(10), acceptor.accept(tcp));
            let Ok(Ok(stream)) = handshake.await else {
                return;
            };
            let builder = Builder::new(TokioExecutor::new());
            let connection = builder.serve_connection_with_upgrades(
                TokioIo::new(stream),
                TowerToHyperService::new(service),
            );
            tokio::pin!(connection);
            tokio::select! {
                _ = connection.as_mut() => {}
                () = crate::stopped(stop) => {
                    connection.as_mut().graceful_shutdown();
                    let _ = connection.await;
                }
            }
        });
    }
    drop(listener); // refuse new connections from here on
    while connections.join_next().await.is_some() {}
    Ok(())
}
