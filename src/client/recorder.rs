//! A server that records every request as it arrived on the wire, for the
//! goldens of what an agent sends (A3 slice 1)
//!
//! It listens on a Unix socket, and the [`Client`] it hands out is
//! [`Client::over_socket`] with [`SITE`] as its URL. The `Host` header is
//! then the same on every run, and so are the signed GETs, which sign the
//! host (httpmock's random port would change both). What reqwest writes on
//! the connection does not depend on how it was connected:
//! `goldens::over_tcp_only_the_host_differs` checks that.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use url::Url;

use super::Client;

/// The site every recorded client names
pub(crate) const SITE: &str = "http://agora.test/";

/// One request as it arrived
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Request {
    pub method: String,
    /// The path and the query, as sent
    pub target: String,
    /// Every header in the order sent, `name: value`, names lowercased
    pub headers: Vec<String>,
    /// The body, when it is UTF-8 (every JSON body)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body: Option<String>,
    /// The body in hex, when it is not
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body_hex: Option<String>,
}

impl Request {
    /// The path, without the query
    pub fn path(&self) -> &str {
        self.target.split('?').next().unwrap_or_default()
    }

    /// The body as JSON, `Null` when there is none or it is not JSON
    pub fn json(&self) -> serde_json::Value {
        self.body
            .as_deref()
            .and_then(|b| serde_json::from_str(b).ok())
            .unwrap_or_default()
    }
}

/// The content type of an [`Answer`] that breaks off
const CUT_OFF: &str = "application/json; cut=off";

/// What the server answers a request with
pub(crate) struct Answer {
    pub status: u16,
    pub content_type: &'static str,
    pub body: Vec<u8>,
    /// Its `Retry-After`, in seconds
    pub retry_after: Option<u64>,
}

impl Answer {
    pub fn json(value: impl Serialize) -> Self {
        Self {
            status: 200,
            content_type: "application/json",
            body: serde_json::to_vec(&value).expect("serializes"),
            retry_after: None,
        }
    }

    /// [`Self::json`], whose connection breaks before all of it was sent
    // Read by the seed tests (feature `seed`)
    #[cfg_attr(not(feature = "seed"), allow(dead_code))]
    pub fn cut_off(value: impl Serialize) -> Self {
        Self {
            content_type: CUT_OFF,
            ..Self::json(value)
        }
    }

    /// A 429 that says when it ends
    #[cfg_attr(not(feature = "seed"), allow(dead_code))]
    pub fn limited(seconds: u64, message: &str) -> Self {
        Self {
            retry_after: Some(seconds),
            ..Self::status(429, message)
        }
    }

    pub fn status(status: u16, message: &str) -> Self {
        Self {
            status,
            content_type: "application/json",
            body: serde_json::to_vec(&serde_json::json!({ "error": message }))
                .expect("serializes"),
            retry_after: None,
        }
    }
}

type Answering = dyn Fn(&Request) -> Answer + Send + Sync;

/// The recording server; stops when dropped
pub(crate) struct Recorder {
    _dir: tempfile::TempDir,
    socket: PathBuf,
    log: Arc<Mutex<Vec<Request>>>,
    task: tokio::task::JoinHandle<()>,
}

impl Recorder {
    /// A server answering each request with `answer`, on the current
    /// runtime
    pub fn start(
        answer: impl Fn(&Request) -> Answer + Send + Sync + 'static,
    ) -> Self {
        let dir = tempfile::tempdir().expect("a temporary directory");
        let socket = dir.path().join("agora.sock");
        let listener =
            tokio::net::UnixListener::bind(&socket).expect("binds the socket");
        let log = Arc::new(Mutex::new(Vec::new()));
        let answer: Arc<Answering> = Arc::new(answer);
        let task = tokio::spawn({
            let log = log.clone();
            async move {
                loop {
                    let Ok((stream, _)) = listener.accept().await else {
                        return;
                    };
                    tokio::spawn(serve(stream, log.clone(), answer.clone()));
                }
            }
        });
        Self {
            _dir: dir,
            socket,
            log,
            task,
        }
    }

    /// A client of this server, as an agent's is built but for the socket
    pub fn client(&self) -> Client {
        Client::over_socket(Url::parse(SITE).expect("a URL"), &self.socket)
            .expect("a client")
    }

    /// [`Self::client`], naming `site` rather than [`SITE`]
    // Read by the poster goldens (feature `p256`)
    #[cfg_attr(not(feature = "p256"), allow(dead_code))]
    pub fn client_at(&self, site: &str) -> Client {
        Client::over_socket(Url::parse(site).expect("a URL"), &self.socket)
            .expect("a client")
    }

    /// The requests since the last call, in the order they arrived
    pub fn take(&self) -> Vec<Request> {
        std::mem::take(&mut *self.log.lock().expect("the log"))
    }
}

impl Drop for Recorder {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Read requests off one connection and answer each, closing after the
/// answer
async fn serve<S>(
    mut stream: S,
    log: Arc<Mutex<Vec<Request>>>,
    answer: Arc<Answering>,
) where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let Some(request) = read_request(&mut stream).await else {
        return;
    };
    let answered = answer(&request);
    log.lock().expect("the log").push(request);
    // More announced than sent: the connection breaks inside the body
    let missing = match answered.content_type {
        CUT_OFF => 100,
        _ => 0,
    };
    let retry_after = answered
        .retry_after
        .map(|s| format!("retry-after: {s}\r\n"))
        .unwrap_or_default();
    let head = format!(
        "HTTP/1.1 {} X\r\n{retry_after}content-type: {}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
        answered.status,
        answered.content_type,
        answered.body.len() + missing
    );
    // A client that went away is the test's to notice, not the server's
    let _ = stream.write_all(head.as_bytes()).await;
    let _ = stream.write_all(&answered.body).await;
    let _ = stream.shutdown().await;
}

/// One HTTP/1.1 request; `None` if the connection closed first
pub(crate) async fn read_request<S>(stream: &mut S) -> Option<Request>
where
    S: tokio::io::AsyncRead + Unpin,
{
    let mut buf = Vec::new();
    let end = loop {
        if let Some(at) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break at;
        }
        let mut chunk = [0u8; 4096];
        let n = stream.read(&mut chunk).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
    };
    let head = String::from_utf8(buf[..end].to_vec()).expect("an ASCII head");
    let mut lines = head.split("\r\n");
    let mut first = lines.next().expect("a request line").split(' ');
    let method = first.next().expect("a method").to_owned();
    let target = first.next().expect("a target").to_owned();
    let pairs: Vec<(String, String)> = lines
        .map(|line| {
            let (name, value) = line.split_once(':').expect("a header");
            (name.to_ascii_lowercase(), value.trim().to_owned())
        })
        .collect();
    assert!(
        !pairs.iter().any(|(n, _)| n == "transfer-encoding"),
        "a chunked body: the recorder reads only a sized one"
    );
    let length = pairs
        .iter()
        .find(|(n, _)| n == "content-length")
        .map_or(0, |(_, v)| v.parse::<usize>().expect("a length"));
    let headers = pairs.iter().map(|(n, v)| format!("{n}: {v}")).collect();
    let mut body = buf[end + 4..].to_vec();
    while body.len() < length {
        let mut chunk = [0u8; 4096];
        let n = stream.read(&mut chunk).await.ok()?;
        if n == 0 {
            return None;
        }
        body.extend_from_slice(&chunk[..n]);
    }
    let (body, body_hex) = match length {
        0 => (None, None),
        _ => match String::from_utf8(body) {
            Ok(text) => (Some(text), None),
            Err(e) => (None, Some(hex::encode(e.into_bytes()))),
        },
    };
    Some(Request {
        method,
        target,
        headers,
        body,
        body_hex,
    })
}

/// Compare `actual` with the golden at `path`, or write it there when
/// `AGENTKIT_WRITE_GOLDENS` is set (`just goldens`). The error says which
pub(crate) fn check_golden(
    path: &Path,
    actual: &impl Serialize,
) -> Result<(), String> {
    check_golden_by(path, actual, "AGENTKIT_WRITE_GOLDENS", "just goldens")
}

/// [`check_golden`], written when `var` is set, by `recipe`
pub(crate) fn check_golden_by(
    path: &Path,
    actual: &impl Serialize,
    var: &str,
    recipe: &str,
) -> Result<(), String> {
    let mut text =
        serde_json::to_string_pretty(actual).expect("serializes golden");
    text.push('\n');
    if std::env::var_os(var).is_some() {
        std::fs::create_dir_all(path.parent().expect("a directory"))
            .expect("creates the goldens' directory");
        std::fs::write(path, &text).expect("writes the golden");
        return Ok(());
    }
    let Ok(golden) = std::fs::read_to_string(path) else {
        return Err(format!(
            "{}: no golden (`{recipe}` writes it, from code whose \
             requests are known to be right)",
            path.display()
        ));
    };
    if golden == text {
        return Ok(());
    }
    let line = golden
        .lines()
        .zip(text.lines())
        .position(|(a, b)| a != b)
        .unwrap_or_else(|| golden.lines().count().min(text.lines().count()));
    Err(format!(
        "{}: differs from line {} (`{recipe}` rewrites it)\n  golden: {}\n  now:    {}",
        path.display(),
        line + 1,
        golden.lines().nth(line).unwrap_or("(end)"),
        text.lines().nth(line).unwrap_or("(end)"),
    ))
}
