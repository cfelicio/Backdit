//! Minimal loopback client for the running daemon's local HTTP API.
//!
//! The CLI (`put`/`get`/`repair`/`file delete` without `--direct`) delegates here so
//! it never opens the redb metadata database, which the daemon holds exclusively.
//! Raw HTTP/1.1 over a loopback `TcpStream` keeps the dependency set unchanged.

use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use uuid::Uuid;

use super::ErrorResponse;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
/// Request/response bound for calls that return immediately (queueing, polling).
const SHORT_CALL_TIMEOUT: Duration = Duration::from_secs(120);
const MAX_RESPONSE_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum DaemonClientError {
    #[error(
        "No Backdit daemon is reachable at 127.0.0.1:{port}. Start it with `backdit daemon`, \
         or pass --direct to run in-process (only works while no daemon is running)."
    )]
    Unreachable { port: u16 },
    #[error(
        "API token not found at {}. Has the node been initialized and the daemon started?",
        path.display()
    )]
    TokenMissing { path: PathBuf },
    #[error("{message}")]
    Api { status: u16, message: String },
    #[error("Malformed HTTP response from local API daemon: {0}")]
    Protocol(String),
    #[error("Local API request timed out after {0:?}")]
    Timeout(Duration),
    #[error("I/O error talking to the local daemon: {0}")]
    Io(#[from] std::io::Error),
}

/// A parsed HTTP response (status + decoded body).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpResponse {
    pub status: u16,
    pub body: Vec<u8>,
}

impl HttpResponse {
    /// Parse a 2xx JSON body (empty -> `Null`), or surface the API's error message.
    pub fn into_json(self) -> Result<Value, DaemonClientError> {
        if !(200..300).contains(&self.status) {
            return Err(api_error(self.status, &self.body));
        }
        if self.body.iter().all(u8::is_ascii_whitespace) {
            return Ok(Value::Null);
        }
        serde_json::from_slice(&self.body)
            .map_err(|e| DaemonClientError::Protocol(format!("invalid JSON body: {e}")))
    }
}

/// Build the API error from a non-2xx response, preferring the stable error envelope.
pub fn api_error(status: u16, body: &[u8]) -> DaemonClientError {
    let message = match serde_json::from_slice::<ErrorResponse>(body) {
        Ok(env) if !env.details.is_empty() && env.details != env.message => {
            format!("{} {} (HTTP {status})", env.message, env.details)
        }
        Ok(env) => format!("{} (HTTP {status})", env.message),
        Err(_) => {
            let text = String::from_utf8_lossy(body);
            let text = text.trim();
            if text.is_empty() {
                format!("Daemon returned HTTP {status}")
            } else {
                format!("Daemon returned HTTP {status}: {}", truncate(text, 300))
            }
        }
    };
    DaemonClientError::Api { status, message }
}

fn unix_now() -> u64 {
    crate::common::time::unix_timestamp().unwrap_or(0)
}

fn truncate(s: &str, max: usize) -> String {
    s.chars().take(max).collect()
}

/// Serialize an authenticated HTTP/1.1 request (`Connection: close`).
pub fn build_request(method: &str, path: &str, token: &str, body: Option<&Value>) -> Vec<u8> {
    let payload = body.map(|b| b.to_string()).unwrap_or_default();
    let mut head = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {token}\r\nAccept: application/json\r\nConnection: close\r\n"
    );
    if body.is_some() {
        head.push_str(&format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n",
            payload.len()
        ));
    }
    head.push_str("\r\n");
    let mut out = head.into_bytes();
    out.extend_from_slice(payload.as_bytes());
    out
}

/// Parse a complete (EOF-terminated) HTTP/1.1 response, handling chunked bodies.
pub fn parse_response(raw: &[u8]) -> Result<HttpResponse, DaemonClientError> {
    let split = find(raw, b"\r\n\r\n")
        .ok_or_else(|| DaemonClientError::Protocol("missing header terminator".into()))?;
    let head = std::str::from_utf8(&raw[..split])
        .map_err(|_| DaemonClientError::Protocol("non-UTF-8 headers".into()))?;
    let mut lines = head.split("\r\n");
    let status = lines
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| DaemonClientError::Protocol("invalid status line".into()))?;
    let (mut chunked, mut content_length) = (false, None);
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            let value = value.trim();
            match name.trim().to_ascii_lowercase().as_str() {
                "transfer-encoding" => chunked = value.to_ascii_lowercase().contains("chunked"),
                "content-length" => content_length = value.parse::<usize>().ok(),
                _ => {}
            }
        }
    }
    let rest = &raw[split + 4..];
    let body = if chunked {
        decode_chunked(rest)?
    } else if let Some(len) = content_length {
        if rest.len() < len {
            return Err(DaemonClientError::Protocol("truncated body".into()));
        }
        rest[..len].to_vec()
    } else {
        rest.to_vec()
    };
    Ok(HttpResponse { status, body })
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn decode_chunked(mut rest: &[u8]) -> Result<Vec<u8>, DaemonClientError> {
    let bad = |m: &str| DaemonClientError::Protocol(format!("invalid chunked body: {m}"));
    let mut out = Vec::new();
    loop {
        let eol = find(rest, b"\r\n").ok_or_else(|| bad("missing chunk size"))?;
        let size_str = std::str::from_utf8(&rest[..eol]).map_err(|_| bad("size"))?;
        let size_str = size_str.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_str, 16).map_err(|_| bad("size"))?;
        rest = &rest[eol + 2..];
        if size == 0 {
            return Ok(out);
        }
        if rest.len() < size + 2 {
            return Err(bad("truncated chunk"));
        }
        out.extend_from_slice(&rest[..size]);
        rest = &rest[size + 2..];
    }
}

/// Which transfer record to follow after queueing a background job.
#[derive(Debug, Clone)]
pub struct TransferQuery {
    /// `"upload"` or `"download"`.
    pub direction: &'static str,
    pub file_id: Option<String>,
    pub file_name: Option<String>,
    /// Ignore records started before this unix timestamp (stale earlier runs).
    pub since: u64,
}

#[derive(Debug, Clone, PartialEq)]
pub enum TransferState {
    InProgress { percent: f64 },
    Paused,
    Completed { file_id: Option<String> },
    Failed { error: String },
}

#[derive(Debug, Clone, PartialEq)]
pub enum TransferOutcome {
    Completed {
        file_id: Option<String>,
    },
    Failed {
        error: String,
    },
    Paused,
    /// The daemon accepted the job but no transfer record appeared in time.
    NotObserved,
}

/// Pick the newest matching transfer record and map it to a state.
pub fn evaluate_transfers(transfers: &[Value], query: &TransferQuery) -> Option<TransferState> {
    let matches = |t: &&Value| {
        t["direction"] == query.direction
            && t["started_at"].as_u64().unwrap_or(0) >= query.since
            && query
                .file_id
                .as_deref()
                .is_none_or(|id| t["file_id"].as_str() == Some(id))
            && query
                .file_name
                .as_deref()
                .is_none_or(|n| t["file_name"].as_str() == Some(n))
    };
    let t = transfers
        .iter()
        .filter(matches)
        .max_by_key(|t| t["started_at"].as_u64().unwrap_or(0))?;
    Some(match t["status"].as_str().unwrap_or("") {
        "completed" => TransferState::Completed {
            file_id: t["file_id"].as_str().map(str::to_owned),
        },
        "failed" => TransferState::Failed {
            error: t["error"].as_str().unwrap_or("unknown error").to_owned(),
        },
        "paused" => TransferState::Paused,
        _ => TransferState::InProgress {
            percent: t["percent_complete"].as_f64().unwrap_or(0.0),
        },
    })
}

/// Authenticated client for `127.0.0.1:<port>`.
#[derive(Clone)]
pub struct DaemonClient {
    addr: SocketAddr,
    token: String,
}

impl std::fmt::Debug for DaemonClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DaemonClient")
            .field("addr", &self.addr)
            .field("token", &"[REDACTED]")
            .finish()
    }
}

impl DaemonClient {
    pub fn new(port: u16, token: impl Into<String>) -> Self {
        Self {
            addr: SocketAddr::from((Ipv4Addr::LOCALHOST, port)),
            token: token.into(),
        }
    }

    /// Resolve port from config (without touching the metadata DB) and read the API token.
    pub fn from_local_config() -> Result<Self, DaemonClientError> {
        let config = crate::config::BackditConfig::load().ok();
        let port = super::configured_api_port_for(config.as_ref());
        let token_path = crate::paths::try_token_path()
            .ok()
            .or_else(|| config.map(|c| c.storage.data_dir.join("api_token")))
            .unwrap_or_else(|| PathBuf::from("api_token"));
        let token = std::fs::read_to_string(&token_path)
            .map(|t| t.trim().to_string())
            .map_err(|_| DaemonClientError::TokenMissing { path: token_path })?;
        Ok(Self::new(port, token))
    }

    pub fn port(&self) -> u16 {
        self.addr.port()
    }

    /// Send one request. `timeout = None` waits indefinitely (long-running repair/delete).
    pub async fn request(
        &self,
        method: &str,
        path: &str,
        body: Option<&Value>,
        timeout: Option<Duration>,
    ) -> Result<HttpResponse, DaemonClientError> {
        let stream =
            match tokio::time::timeout(CONNECT_TIMEOUT, tokio::net::TcpStream::connect(self.addr))
                .await
            {
                Ok(Ok(s)) => s,
                _ => {
                    return Err(DaemonClientError::Unreachable {
                        port: self.addr.port(),
                    });
                }
            };
        let request = build_request(method, path, &self.token, body);
        let exchange = async move {
            let mut stream = stream;
            stream.write_all(&request).await?;
            let mut raw = Vec::new();
            (&mut stream)
                .take(MAX_RESPONSE_BYTES as u64)
                .read_to_end(&mut raw)
                .await?;
            Ok::<_, DaemonClientError>(raw)
        };
        let raw = match timeout {
            Some(limit) => tokio::time::timeout(limit, exchange)
                .await
                .map_err(|_| DaemonClientError::Timeout(limit))??,
            None => exchange.await?,
        };
        parse_response(&raw)
    }

    /// Cheap reachability probe (`GET /api/v1/status`).
    pub async fn ping(&self) -> Result<(), DaemonClientError> {
        self.request("GET", "/api/v1/status", None, Some(Duration::from_secs(10)))
            .await?
            .into_json()
            .map(|_| ())
    }

    /// Queue a local file for upload (`202 Accepted`); the daemon uploads in the background.
    pub async fn upload_local(&self, path: &Path) -> Result<Value, DaemonClientError> {
        let body = json!({ "path": path.to_string_lossy() });
        self.request(
            "POST",
            "/api/v1/files/upload-local",
            Some(&body),
            Some(SHORT_CALL_TIMEOUT),
        )
        .await?
        .into_json()
    }

    /// Queue a restore into `dest_dir/filename` (`202 Accepted`).
    pub async fn download_local(
        &self,
        file_id: Uuid,
        dest_dir: &Path,
        filename: Option<&str>,
        overwrite: bool,
    ) -> Result<Value, DaemonClientError> {
        let body = json!({
            "dest_dir": dest_dir.to_string_lossy(),
            "filename": filename,
            "overwrite": overwrite,
        });
        self.request(
            "POST",
            &format!("/api/v1/files/{file_id}/download-local"),
            Some(&body),
            Some(SHORT_CALL_TIMEOUT),
        )
        .await?
        .into_json()
    }

    /// Synchronous repair; no read timeout because repair can take many minutes.
    pub async fn repair(&self, file_id: Uuid) -> Result<Value, DaemonClientError> {
        self.request(
            "POST",
            &format!("/api/v1/files/{file_id}/repair"),
            Some(&json!({})),
            None,
        )
        .await?
        .into_json()
    }

    /// Synchronous delete incl. remote shard purge; no read timeout.
    pub async fn delete_file(&self, file_id: Uuid) -> Result<Value, DaemonClientError> {
        self.request("DELETE", &format!("/api/v1/files/{file_id}"), None, None)
            .await?
            .into_json()
    }

    pub async fn transfers(&self) -> Result<Vec<Value>, DaemonClientError> {
        let value = self
            .request(
                "GET",
                "/api/v1/transfers",
                None,
                Some(Duration::from_secs(30)),
            )
            .await?
            .into_json()?;
        Ok(value.as_array().cloned().unwrap_or_default())
    }

    /// Upload `file` through the daemon and follow the resulting transfer.
    pub async fn put_file(
        &self,
        file: &Path,
        appear_grace: Duration,
        poll: Duration,
        on_progress: impl FnMut(f64),
    ) -> Result<TransferOutcome, DaemonClientError> {
        // The daemon resolves paths against its own cwd, so always send an absolute path.
        let abs = std::path::absolute(file)?;
        let since = unix_now().saturating_sub(1);
        self.upload_local(&abs).await?;
        let name = abs
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .filter(|n| n.chars().count() <= 150);
        let query = TransferQuery {
            direction: "upload",
            file_id: None,
            file_name: name,
            since,
        };
        self.wait_for_transfer(&query, appear_grace, poll, on_progress)
            .await
    }

    /// Restore `file_id` to `output` through the daemon and follow the transfer.
    pub async fn get_file(
        &self,
        file_id: Uuid,
        output: &Path,
        overwrite: bool,
        appear_grace: Duration,
        poll: Duration,
        on_progress: impl FnMut(f64),
    ) -> Result<TransferOutcome, DaemonClientError> {
        let abs = std::path::absolute(output)?;
        let (dir, name) = match (abs.parent(), abs.file_name()) {
            (Some(d), Some(n)) => (d.to_path_buf(), n.to_string_lossy().into_owned()),
            _ => {
                return Err(DaemonClientError::Protocol(format!(
                    "output path {} has no file name",
                    abs.display()
                )));
            }
        };
        // The API requires an existing destination directory.
        std::fs::create_dir_all(&dir)?;
        let since = unix_now().saturating_sub(1);
        self.download_local(file_id, &dir, Some(&name), overwrite)
            .await?;
        let query = TransferQuery {
            direction: "download",
            file_id: Some(file_id.to_string()),
            file_name: None,
            since,
        };
        self.wait_for_transfer(&query, appear_grace, poll, on_progress)
            .await
    }

    /// Follow a queued background transfer until it ends.
    ///
    /// Waits indefinitely while a matching record is in progress; gives up with
    /// [`TransferOutcome::NotObserved`] if none appears within `appear_grace`.
    pub async fn wait_for_transfer(
        &self,
        query: &TransferQuery,
        appear_grace: Duration,
        poll: Duration,
        mut on_progress: impl FnMut(f64),
    ) -> Result<TransferOutcome, DaemonClientError> {
        let started = Instant::now();
        let mut seen = false;
        loop {
            let transfers = self.transfers().await?;
            match evaluate_transfers(&transfers, query) {
                Some(TransferState::Completed { file_id }) => {
                    return Ok(TransferOutcome::Completed { file_id });
                }
                Some(TransferState::Failed { error }) => {
                    return Ok(TransferOutcome::Failed { error });
                }
                Some(TransferState::Paused) => return Ok(TransferOutcome::Paused),
                Some(TransferState::InProgress { percent }) => {
                    seen = true;
                    on_progress(percent);
                }
                None if !seen && started.elapsed() >= appear_grace => {
                    return Ok(TransferOutcome::NotObserved);
                }
                None => {}
            }
            tokio::time::sleep(poll).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_has_bearer_auth_and_exact_content_length() {
        let body = json!({"path": "C:\\data\\é.bin"});
        let raw = String::from_utf8(build_request(
            "POST",
            "/api/v1/files/upload-local",
            "tok",
            Some(&body),
        ))
        .unwrap();
        assert!(raw.starts_with("POST /api/v1/files/upload-local HTTP/1.1\r\n"));
        assert!(raw.contains("Authorization: Bearer tok\r\n"));
        let (head, payload) = raw.split_once("\r\n\r\n").unwrap();
        assert!(head.contains(&format!("Content-Length: {}", payload.len())));
        assert_eq!(serde_json::from_str::<Value>(payload).unwrap(), body);

        let get = String::from_utf8(build_request("DELETE", "/x", "t", None)).unwrap();
        assert!(!get.contains("Content-Length"));
        assert!(get.ends_with("\r\n\r\n"));
    }

    #[test]
    fn parses_content_length_and_chunked_bodies() {
        let r =
            parse_response(b"HTTP/1.1 202 Accepted\r\nContent-Length: 2\r\n\r\n{}extra").unwrap();
        assert_eq!((r.status, r.body.as_slice()), (202, &b"{}"[..]));
        let r = parse_response(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\n{\"a\"\r\n3\r\n:1}\r\n0\r\n\r\n",
        )
        .unwrap();
        assert_eq!(r.into_json().unwrap(), json!({"a": 1}));
        assert!(parse_response(b"garbage").is_err());
        assert!(parse_response(b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\n{}").is_err());
    }

    #[test]
    fn non_success_surfaces_api_message_or_raw_body() {
        let body = br#"{"code":"not_found","message":"File not found","details":"Refresh.","retryable":false}"#;
        let err = HttpResponse {
            status: 404,
            body: body.to_vec(),
        }
        .into_json()
        .unwrap_err();
        assert_eq!(err.to_string(), "File not found Refresh. (HTTP 404)");
        let err = api_error(502, b"bad gateway");
        assert_eq!(err.to_string(), "Daemon returned HTTP 502: bad gateway");
        assert_eq!(api_error(500, b"").to_string(), "Daemon returned HTTP 500");
    }

    #[test]
    fn transfer_selection_ignores_stale_and_unrelated_records() {
        let t = |dir: &str, id: &str, status: &str, at: u64| {
            json!({"direction": dir, "file_id": id, "file_name": "a.bin",
                   "status": status, "started_at": at, "percent_complete": 40.0,
                   "error": "boom"})
        };
        let list = vec![
            t("upload", "old", "completed", 5),
            t("download", "x", "completed", 100),
            t("upload", "new", "in_progress", 100),
        ];
        let q = TransferQuery {
            direction: "upload",
            file_id: None,
            file_name: Some("a.bin".into()),
            since: 50,
        };
        assert_eq!(
            evaluate_transfers(&list, &q),
            Some(TransferState::InProgress { percent: 40.0 })
        );
        let list = vec![t("upload", "new", "failed", 100)];
        assert_eq!(
            evaluate_transfers(&list, &q),
            Some(TransferState::Failed {
                error: "boom".into()
            })
        );
        let by_id = TransferQuery {
            direction: "upload",
            file_id: Some("other".into()),
            file_name: None,
            since: 0,
        };
        assert_eq!(evaluate_transfers(&list, &by_id), None);
    }

    #[tokio::test]
    async fn unreachable_daemon_reports_actionable_error() {
        let port = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().port()
        };
        let err = DaemonClient::new(port, "t").ping().await.unwrap_err();
        assert!(matches!(err, DaemonClientError::Unreachable { .. }));
        let msg = err.to_string();
        assert!(msg.contains("backdit daemon") && msg.contains("--direct"));
    }
}
