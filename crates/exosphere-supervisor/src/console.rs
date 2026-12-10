// SPDX-License-Identifier: AGPL-3.0-only
//! The console of one server: a bounded history plus a live feed.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use tokio::io::{AsyncBufReadExt, AsyncRead, BufReader};
use tokio::sync::broadcast;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stream {
    Stdout,
    Stderr,
    /// Written by the panel itself (for example "process exited").
    System,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsoleLine {
    /// Increases by one for every line, so a client can tell if it missed any.
    pub seq: u64,
    pub stream: Stream,
    pub text: String,
}

#[derive(Clone)]
pub struct Console {
    inner: Arc<Inner>,
}

struct Inner {
    state: Mutex<State>,
    tx: broadcast::Sender<ConsoleLine>,
    capacity: usize,
}

struct State {
    lines: VecDeque<ConsoleLine>,
    next_seq: u64,
}

/// Slow listeners that fall this far behind skip lines instead of stalling the server.
const LIVE_BACKLOG: usize = 1024;

impl Console {
    pub fn new(capacity: usize) -> Self {
        let (tx, _) = broadcast::channel(LIVE_BACKLOG);
        Self {
            inner: Arc::new(Inner {
                state: Mutex::new(State {
                    lines: VecDeque::new(),
                    next_seq: 0,
                }),
                tx,
                capacity: capacity.max(1),
            }),
        }
    }

    pub fn push(&self, stream: Stream, text: String) {
        let mut st = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
        let line = ConsoleLine {
            seq: st.next_seq,
            stream,
            text,
        };
        st.next_seq += 1;
        if st.lines.len() == self.inner.capacity {
            st.lines.pop_front();
        }
        st.lines.push_back(line.clone());
        // Sent while the lock is held so `subscribe` sees each line exactly once.
        let _ = self.inner.tx.send(line);
    }

    pub fn snapshot(&self) -> Vec<ConsoleLine> {
        let st = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
        st.lines.iter().cloned().collect()
    }

    /// The history so far and a receiver for everything after it, with no gap
    /// and no repeat between the two.
    pub fn subscribe(&self) -> (Vec<ConsoleLine>, broadcast::Receiver<ConsoleLine>) {
        let st = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
        let rx = self.inner.tx.subscribe();
        (st.lines.iter().cloned().collect(), rx)
    }
}

/// Reads `reader` line by line until it closes. A line longer than `max_line`
/// bytes is split, so a program that never prints a newline cannot grow memory
/// without limit. Output is decoded lossily; a split can cut a multi-byte
/// character, which then shows as a replacement character.
pub(crate) async fn pump_lines<R, F>(reader: R, max_line: usize, mut on_line: F)
where
    R: AsyncRead + Unpin,
    F: FnMut(String),
{
    let max_line = max_line.max(1);
    let mut reader = BufReader::new(reader);
    let mut buf: Vec<u8> = Vec::new();
    loop {
        let (consumed, found_newline) = match reader.fill_buf().await {
            Ok(chunk) if !chunk.is_empty() => match chunk.iter().position(|&b| b == b'\n') {
                Some(i) => {
                    buf.extend_from_slice(&chunk[..i]);
                    (i + 1, true)
                }
                None => {
                    buf.extend_from_slice(chunk);
                    (chunk.len(), false)
                }
            },
            _ => break,
        };
        reader.consume(consumed);
        while buf.len() > max_line {
            let rest = buf.split_off(max_line);
            emit(&mut on_line, std::mem::replace(&mut buf, rest));
        }
        if found_newline {
            emit(&mut on_line, std::mem::take(&mut buf));
        }
    }
    if !buf.is_empty() {
        emit(&mut on_line, buf);
    }
}

fn emit<F: FnMut(String)>(on_line: &mut F, mut bytes: Vec<u8>) {
    if bytes.last() == Some(&b'\r') {
        bytes.pop();
    }
    on_line(String::from_utf8_lossy(&bytes).into_owned());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn history_is_bounded_and_numbered() {
        let c = Console::new(5);
        for i in 0..12 {
            c.push(Stream::Stdout, format!("line {i}"));
        }
        let snap = c.snapshot();
        assert_eq!(snap.len(), 5);
        assert_eq!(snap.first().unwrap().seq, 7);
        assert_eq!(snap.last().unwrap().seq, 11);
        assert_eq!(snap.last().unwrap().text, "line 11");
    }

    #[tokio::test]
    async fn subscribe_has_no_gap_and_no_repeat() {
        let c = Console::new(100);
        c.push(Stream::Stdout, "a".into());
        c.push(Stream::Stdout, "b".into());
        let (history, mut rx) = c.subscribe();
        c.push(Stream::Stdout, "c".into());
        assert_eq!(
            history.iter().map(|l| l.text.as_str()).collect::<Vec<_>>(),
            ["a", "b"]
        );
        assert_eq!(rx.recv().await.unwrap().text, "c");
        assert!(rx.try_recv().is_err());
    }

    async fn lines_of(input: &[u8], max: usize) -> Vec<String> {
        let mut out = Vec::new();
        pump_lines(input, max, |l| out.push(l)).await;
        out
    }

    #[tokio::test]
    async fn splits_on_newlines_and_strips_carriage_returns() {
        assert_eq!(
            lines_of(b"one\r\ntwo\nthree", 100).await,
            ["one", "two", "three"]
        );
        assert_eq!(lines_of(b"a\n\nb\n", 100).await, ["a", "", "b"]);
        assert!(lines_of(b"", 100).await.is_empty());
    }

    #[tokio::test]
    async fn long_lines_are_split_not_buffered_forever() {
        let input = format!("{}\nshort\n", "x".repeat(2500));
        let got = lines_of(input.as_bytes(), 1000).await;
        assert_eq!(
            got.iter().map(String::len).collect::<Vec<_>>(),
            [1000, 1000, 500, 5]
        );
        assert_eq!(got.last().unwrap(), "short");
    }

    #[tokio::test]
    async fn a_line_of_exactly_the_limit_is_one_line() {
        let input = format!("{}\nnext\n", "y".repeat(1000));
        let got = lines_of(input.as_bytes(), 1000).await;
        assert_eq!(got.iter().map(String::len).collect::<Vec<_>>(), [1000, 4]);
    }

    #[tokio::test]
    async fn invalid_utf8_is_shown_not_fatal() {
        let got = lines_of(b"caf\xe9 ok\n", 100).await;
        assert_eq!(got, ["caf\u{fffd} ok"]);
    }
}
