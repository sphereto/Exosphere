// SPDX-License-Identifier: AGPL-3.0-only
//! Agent commands over a byte stream (a named pipe, once the service exists).
//!
//! Both sides prove they hold the same key before anything happens, so a
//! process that takes over the pipe name can neither give orders nor fake a
//! success. Fresh numbers on each side stop replays. One command per stream.
//! Timeouts are the transport's job.

use std::io::{self, BufRead, BufReader, Read, Write};
use std::path::PathBuf;

use exosphere_core::agent::AgentCommand;
use hmac::{Hmac, Mac};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use sha2::Sha256;

use crate::{AgentError, AgentLink, AgentReply};

const MAX_LINE: u64 = 64 * 1024;

pub type Key = [u8; 32];

#[derive(Serialize, Deserialize)]
struct Hello {
    nonce: Key,
    proof: Vec<u8>,
}

#[derive(Serialize, Deserialize)]
struct Signed {
    body: String,
    mac: Vec<u8>,
}

#[derive(Serialize, Deserialize)]
enum Outcome {
    Done,
    Folder {
        path: PathBuf,
        acl_applied: bool,
    },
    Console {
        text: String,
        next: u64,
        running: bool,
        exit: Option<u32>,
    },
    Stats {
        cpu: f32,
        memory: u64,
    },
    Refused(String),
    Unsupported,
    Failed(String),
}

fn mac(key: &Key, label: &str, nc: &Key, ns: &Key, body: &str) -> Hmac<Sha256> {
    let mut m = Hmac::<Sha256>::new_from_slice(key).expect("any key length works");
    for part in [label.as_bytes(), nc, ns, body.as_bytes()] {
        m.update(part);
    }
    m
}

fn bad(why: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, why.to_string())
}

fn nonce() -> io::Result<Key> {
    let mut n = [0; 32];
    getrandom::fill(&mut n).map_err(|_| bad("no random numbers"))?;
    Ok(n)
}

fn send<S: Read + Write>(s: &mut BufReader<S>, value: &impl Serialize) -> io::Result<()> {
    let mut line = serde_json::to_vec(value)?;
    line.push(b'\n');
    s.get_mut().write_all(&line)?;
    s.get_mut().flush()
}

fn receive<S: Read, T: DeserializeOwned>(s: &mut BufReader<S>) -> io::Result<T> {
    let mut line = String::new();
    s.by_ref().take(MAX_LINE).read_line(&mut line)?;
    if !line.ends_with('\n') {
        return Err(bad("the message is cut off or too long"));
    }
    Ok(serde_json::from_str(&line)?)
}

/// Agent side: answers the one command on this stream.
pub fn serve<S: Read + Write>(stream: S, key: &Key, agent: &dyn AgentLink) -> io::Result<()> {
    let mut s = BufReader::new(stream);
    let nc: Key = receive(&mut s)?;
    let ns = nonce()?;
    let proof = mac(key, "agent", &nc, &ns, "").finalize().into_bytes();
    send(
        &mut s,
        &Hello {
            nonce: ns,
            proof: proof.to_vec(),
        },
    )?;

    let request: Signed = receive(&mut s)?;
    mac(key, "panel", &nc, &ns, &request.body)
        .verify_slice(&request.mac)
        .map_err(|_| bad("the caller does not hold the key"))?;
    let command: AgentCommand = serde_json::from_str(&request.body)?;
    let outcome = match agent.send(&command) {
        Ok(AgentReply::Done) => Outcome::Done,
        Ok(AgentReply::FolderReady { path, acl_applied }) => Outcome::Folder { path, acl_applied },
        Ok(AgentReply::Console {
            text,
            next,
            running,
            exit,
        }) => Outcome::Console {
            text,
            next,
            running,
            exit,
        },
        Ok(AgentReply::Stats { cpu, memory }) => Outcome::Stats { cpu, memory },
        Err(AgentError::Refused(why)) => Outcome::Refused(why.to_string()),
        Err(AgentError::Unsupported(_)) => Outcome::Unsupported,
        Err(AgentError::Failed(why)) => Outcome::Failed(why),
    };
    let body = serde_json::to_string(&outcome)?;
    let tag = mac(key, "reply", &nc, &ns, &body).finalize().into_bytes();
    send(
        &mut s,
        &Signed {
            body,
            mac: tag.to_vec(),
        },
    )
}

fn call<S: Read + Write>(stream: S, key: &Key, command: &AgentCommand) -> io::Result<Outcome> {
    let mut s = BufReader::new(stream);
    let nc = nonce()?;
    send(&mut s, &nc)?;
    let hello: Hello = receive(&mut s)?;
    let ns = hello.nonce;
    mac(key, "agent", &nc, &ns, "")
        .verify_slice(&hello.proof)
        .map_err(|_| bad("this is not the agent: it does not hold the key"))?;
    let body = serde_json::to_string(command)?;
    let tag = mac(key, "panel", &nc, &ns, &body).finalize().into_bytes();
    send(
        &mut s,
        &Signed {
            body,
            mac: tag.to_vec(),
        },
    )?;
    let reply: Signed = receive(&mut s)?;
    mac(key, "reply", &nc, &ns, &reply.body)
        .verify_slice(&reply.mac)
        .map_err(|_| bad("the reply was tampered with"))?;
    Ok(serde_json::from_str(&reply.body)?)
}

/// Panel side: an agent reached over a stream that `connect` opens.
pub struct RemoteAgent<F> {
    pub connect: F,
    pub key: Key,
}

impl<S, F> AgentLink for RemoteAgent<F>
where
    S: Read + Write,
    F: Fn() -> io::Result<S> + Send + Sync,
{
    fn send(&self, command: &AgentCommand) -> Result<AgentReply, AgentError> {
        // On its own thread, as a runtime cannot start inside the caller's.
        let outcome = std::thread::scope(|scope| {
            scope
                .spawn(|| (self.connect)().and_then(|s| call(s, &self.key, command)))
                .join()
                .unwrap_or_else(|_| Err(bad("the call failed")))
        })
        .map_err(|e| AgentError::Failed(format!("cannot reach the agent: {e}")))?;
        match outcome {
            Outcome::Done => Ok(AgentReply::Done),
            Outcome::Folder { path, acl_applied } => {
                Ok(AgentReply::FolderReady { path, acl_applied })
            }
            Outcome::Console {
                text,
                next,
                running,
                exit,
            } => Ok(AgentReply::Console {
                text,
                next,
                running,
                exit,
            }),
            Outcome::Stats { cpu, memory } => Ok(AgentReply::Stats { cpu, memory }),
            Outcome::Refused(why) => Err(AgentError::Failed(format!("the agent refused: {why}"))),
            Outcome::Unsupported => Err(AgentError::Unsupported("the agent cannot do this yet")),
            Outcome::Failed(why) => Err(AgentError::Failed(why)),
        }
    }
}
