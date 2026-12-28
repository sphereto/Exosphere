// SPDX-License-Identifier: AGPL-3.0-only
//! A small HTTPS client for the few downloads the panel makes. It talks only to
//! hosts it was given, only over HTTPS and only on port 443, so a URL that
//! turns up in a reply (a download link, a redirect) can never send the panel
//! to another site or into the local network.

use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::{header, Request, Uri};
use http_body_util::{BodyExt, Empty};
use hyper::body::Incoming;
use hyper_util::rt::TokioIo;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;

use crate::Error;

/// What a download must be: its checksum, and its size when that is known.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Expect {
    pub size: Option<u64>,
    pub sum: Sum,
}

/// A checksum in hex, in whichever form the source publishes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Sum {
    Sha1(String),
    Sha256(String),
    /// The publisher gives none.
    Unpublished,
}

/// What was written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Downloaded {
    pub size: u64,
    pub sha256: String,
}

pub struct Fetcher {
    tls: TlsConnector,
    user_agent: String,
    /// Host names that may be contacted: `.example.com` allows `example.com`'s
    /// subdomains, `example.com` allows exactly that host.
    hosts: Vec<String>,
    any_port: bool,
    /// For connecting and for the answer to start.
    request: Duration,
    /// For a body to arrive from start to end.
    total: Duration,
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

impl Fetcher {
    /// Trusts the usual public certificate authorities.
    pub fn new(user_agent: &str, hosts: &[&str]) -> Self {
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        Self::with_roots(user_agent, hosts, roots)
    }

    /// Trusts only `roots`.
    pub fn with_roots(user_agent: &str, hosts: &[&str], roots: RootCertStore) -> Self {
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let config = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("the ring provider supports the default protocol versions")
            .with_root_certificates(roots)
            .with_no_client_auth();
        Self {
            tls: TlsConnector::from(Arc::new(config)),
            user_agent: user_agent.to_string(),
            hosts: hosts.iter().map(|h| h.to_ascii_lowercase()).collect(),
            any_port: false,
            request: Duration::from_secs(20),
            total: Duration::from_secs(15 * 60),
        }
    }

    /// Allows ports other than 443. For tests, which serve from a free port.
    pub fn any_port(mut self) -> Self {
        self.any_port = true;
        self
    }

    pub fn timeouts(mut self, request: Duration, total: Duration) -> Self {
        self.request = request;
        self.total = total;
        self
    }

    fn host_allowed(&self, host: &str) -> bool {
        let host = host.to_ascii_lowercase();
        self.hosts.iter().any(|allowed| {
            if allowed.starts_with('.') {
                host.ends_with(allowed.as_str())
            } else {
                host == *allowed
            }
        })
    }

    /// The host and port of `uri`, if it may be contacted.
    fn check(&self, uri: &Uri) -> Result<(String, u16), Error> {
        let refuse = |why: &str| Error::Url(format!("{uri}: {why}"));
        if uri.scheme_str() != Some("https") {
            return Err(refuse("only https is used"));
        }
        let authority = uri.authority().ok_or_else(|| refuse("no host"))?;
        if authority.as_str().contains('@') {
            return Err(refuse("a user name in the address is not allowed"));
        }
        let host = authority.host();
        if host.parse::<IpAddr>().is_ok() || host.starts_with('[') || !self.host_allowed(host) {
            return Err(refuse("that host is not one this panel downloads from"));
        }
        let port = authority.port_u16().unwrap_or(443);
        if port != 443 && !self.any_port {
            return Err(refuse("only the standard https port is used"));
        }
        Ok((host.to_string(), port))
    }

    /// Opens `url`, following up to four redirects, each checked like the first.
    async fn open(&self, url: &str) -> Result<http::Response<Incoming>, Error> {
        let mut url = url.to_string();
        for _ in 0..=4 {
            let uri: Uri = url
                .parse()
                .map_err(|_| Error::Url(format!("{url}: not an address")))?;
            let (host, port) = self.check(&uri)?;
            let network = |e: &dyn std::fmt::Display| Error::Network(format!("{host}: {e}"));
            let tcp = timeout(self.request, TcpStream::connect((host.as_str(), port)))
                .await
                .map_err(|_| network(&"connecting took too long"))?
                .map_err(|e| network(&e))?;
            let name = ServerName::try_from(host.clone()).map_err(|e| network(&e))?;
            let tls = timeout(self.request, self.tls.connect(name, tcp))
                .await
                .map_err(|_| network(&"the secure connection took too long"))?
                .map_err(|e| network(&e))?;
            let (mut send, connection) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
                .await
                .map_err(|e| network(&e))?;
            tokio::spawn(async move {
                let _ = connection.await;
            });
            let target = uri.path_and_query().map_or("/", |p| p.as_str());
            let authority = uri.authority().map_or("", |a| a.as_str());
            let request = Request::get(target)
                .header(header::HOST, authority)
                .header(header::USER_AGENT, &self.user_agent)
                .header(header::ACCEPT, "*/*")
                .header(header::CONNECTION, "close")
                .body(Empty::<Bytes>::new())
                .map_err(|e| network(&e))?;
            let response = timeout(self.request, send.send_request(request))
                .await
                .map_err(|_| network(&"the answer took too long"))?
                .map_err(|e| network(&e))?;
            let status = response.status();
            if status.is_success() {
                return Ok(response);
            }
            if status.is_redirection() {
                let to = response
                    .headers()
                    .get(header::LOCATION)
                    .and_then(|v| v.to_str().ok())
                    .ok_or_else(|| Error::Network(format!("{host}: a redirect with no place")))?;
                url = if to.starts_with('/') {
                    format!("https://{authority}{to}")
                } else {
                    to.to_string()
                };
                continue;
            }
            return Err(Error::Status(status.as_u16()));
        }
        Err(Error::Network("too many redirects".into()))
    }

    /// The whole answer, as long as it is no longer than `max` bytes.
    pub async fn get_bytes(&self, url: &str, max: usize) -> Result<Vec<u8>, Error> {
        let work = async {
            let response = self.open(url).await?;
            if too_long(&response, max as u64) {
                return Err(Error::TooBig);
            }
            let mut body = response.into_body();
            let mut all = Vec::new();
            while let Some(frame) = next(&mut body, self.request).await? {
                if let Ok(data) = frame.into_data() {
                    if all.len() + data.len() > max {
                        return Err(Error::TooBig);
                    }
                    all.extend_from_slice(&data);
                }
            }
            Ok(all)
        };
        timeout(self.total, work)
            .await
            .map_err(|_| Error::Network("the download took too long".into()))?
    }

    pub async fn get_json<T: serde::de::DeserializeOwned>(
        &self,
        url: &str,
        max: usize,
    ) -> Result<T, Error> {
        let bytes = self.get_bytes(url, max).await?;
        serde_json::from_slice(&bytes)
            .map_err(|e| Error::Data(format!("{url}: not what was expected ({e})")))
    }

    /// Downloads `url` into the file `to` and checks it against `expect`. A file
    /// that does not match, or a download that fails, leaves nothing at `to`.
    pub async fn download(
        &self,
        url: &str,
        to: &Path,
        max: u64,
        expect: &Expect,
    ) -> Result<Downloaded, Error> {
        let done = timeout(self.total, self.download_to(url, to, max, expect))
            .await
            .unwrap_or_else(|_| Err(Error::Network("the download took too long".into())));
        if done.is_err() {
            let _ = tokio::fs::remove_file(to).await;
        }
        done
    }

    async fn download_to(
        &self,
        url: &str,
        to: &Path,
        max: u64,
        expect: &Expect,
    ) -> Result<Downloaded, Error> {
        let response = self.open(url).await?;
        let max = expect.size.map_or(max, |size| size.min(max));
        if too_long(&response, max) {
            return Err(Error::TooBig);
        }
        let io = |e: std::io::Error| Error::Io(format!("{}: {e}", to.display()));
        // The folder may belong to a server that left a link at this name:
        // remove whatever is there (the link, not what it points to) and only
        // ever write to a file made here.
        match tokio::fs::remove_file(to).await {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(io(e)),
            _ => {}
        }
        let mut file = tokio::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(to)
            .await
            .map_err(io)?;
        let (mut sha1, mut sha256) = (Sha1::new(), Sha256::new());
        let mut size = 0u64;
        let mut body = response.into_body();
        while let Some(frame) = next(&mut body, self.request).await? {
            if let Ok(data) = frame.into_data() {
                size += data.len() as u64;
                if size > max {
                    return Err(Error::TooBig);
                }
                sha1.update(&data);
                sha256.update(&data);
                file.write_all(&data).await.map_err(io)?;
            }
        }
        file.flush().await.map_err(io)?;
        drop(file);
        if expect.size.is_some_and(|want| want != size) {
            return Err(Error::Checksum);
        }
        let (sha1, sha256) = (hex(&sha1.finalize()), hex(&sha256.finalize()));
        let good = match &expect.sum {
            Sum::Sha1(want) => want.eq_ignore_ascii_case(&sha1),
            Sum::Sha256(want) => want.eq_ignore_ascii_case(&sha256),
            Sum::Unpublished => true,
        };
        if !good {
            return Err(Error::Checksum);
        }
        Ok(Downloaded { size, sha256 })
    }
}

/// True when the answer says up front that it is longer than `max`.
fn too_long(response: &http::Response<Incoming>, max: u64) -> bool {
    response
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<u64>().ok())
        .is_some_and(|length| length > max)
}

/// The next piece of the body; a body that goes quiet for too long is an error.
async fn next(
    body: &mut Incoming,
    idle: Duration,
) -> Result<Option<hyper::body::Frame<Bytes>>, Error> {
    match timeout(idle, body.frame()).await {
        Err(_) => Err(Error::Network("the download stalled".into())),
        Ok(None) => Ok(None),
        Ok(Some(Ok(frame))) => Ok(Some(frame)),
        Ok(Some(Err(e))) => Err(Error::Network(e.to_string())),
    }
}
