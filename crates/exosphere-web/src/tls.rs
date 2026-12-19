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
    config: RwLock<Arc<ServerConfig>>,
    seen: Mutex<Stamp>,
}

fn load(cert: &PathBuf, key: &PathBuf) -> Result<Arc<ServerConfig>, String> {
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
            config: RwLock::new(config),
            seen: Mutex::new(seen),
        }))
    }

    fn current(&self) -> Arc<ServerConfig> {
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
        *self.config.write().unwrap_or_else(|e| e.into_inner()) = config;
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

/// Serves `app` over HTTPS on `listener`.
pub async fn serve(
    listener: TcpListener,
    app: Router,
    certificate: Arc<Certificate>,
) -> std::io::Result<()> {
    let mut make = app.into_make_service_with_connect_info::<SocketAddr>();
    loop {
        let Ok((tcp, peer)) = listener.accept().await else {
            // Out of file handles and the like: wait rather than spin.
            tokio::time::sleep(Duration::from_millis(100)).await;
            continue;
        };
        let acceptor = TlsAcceptor::from(certificate.current());
        let Ok(service) = make.call(peer).await;
        tokio::spawn(async move {
            let handshake = tokio::time::timeout(Duration::from_secs(10), acceptor.accept(tcp));
            let Ok(Ok(stream)) = handshake.await else {
                return;
            };
            let _ = Builder::new(TokioExecutor::new())
                .serve_connection_with_upgrades(
                    TokioIo::new(stream),
                    TowerToHyperService::new(service),
                )
                .await;
        });
    }
}
