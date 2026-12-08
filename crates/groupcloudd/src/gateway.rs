use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context as TaskContext, Poll};

use anyhow::{Context, Result};
use axum::body::Body;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, HeaderValue, Request, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get, post};
use axum::{Json, Router};
use bytes::Bytes;
use futures::{AsyncRead, AsyncWrite};
use groupcloud_types::{GatewayRequest, GatewayResponse};
use http_body_util::{BodyExt, Full};
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use serde::Deserialize;
use tokio::io::{AsyncBufReadExt, AsyncRead as TokioRead, AsyncWrite as TokioWrite, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio_util::compat::{
    FuturesAsyncReadCompatExt, TokioAsyncReadCompatExt, TokioAsyncWriteCompatExt,
};
use tower::Service as TowerService;
use tracing::{debug, info, warn};

use crate::k8s_proxy::K8sImpersonationProxy;
use crate::service::GroupcloudService;

const HEADER_MEMBER: &str = "x-groupcloud-member";

/// RAII guard that deletes the Unix socket file when `groupcloudd` shuts down cleanly.
pub struct UnixSocketGuard {
    path: PathBuf,
}

impl UnixSocketGuard {
    pub fn new(path: PathBuf) -> Self {
        Self { path }
    }
}

impl Drop for UnixSocketGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

#[derive(Clone)]
pub struct GatewayState {
    pub service: Arc<GroupcloudService>,
    pub k8s_proxy: Option<Arc<K8sImpersonationProxy>>,
    pub bridge_bin: String,
    pub socket_path: String,
}

async fn handle_authorized_keys(State(state): State<GatewayState>) -> Response {
    match state
        .service
        .render_gateway_authorized_keys(&state.bridge_bin, &state.socket_path)
        .await
    {
        Ok(text) => (StatusCode::OK, text).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    }
}

async fn handle_rpc(
    State(state): State<GatewayState>,
    headers: HeaderMap,
    Json(req): Json<GatewayRequest>,
) -> Response {
    let Some(member) = headers
        .get(HEADER_MEMBER)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string)
    else {
        return (StatusCode::UNAUTHORIZED, "missing X-Groupcloud-Member").into_response();
    };
    let resp = state.service.handle_gateway_rpc(&member, req).await;
    (StatusCode::OK, Json(resp)).into_response()
}

#[derive(Deserialize)]
struct SessionWaitQuery {
    member: String,
}

async fn handle_session_wait(
    State(state): State<GatewayState>,
    Query(q): Query<SessionWaitQuery>,
) -> Response {
    // If already revoked/unknown, return immediately so the bridge terminates.
    match state.service.get_active_member(&q.member).await {
        Ok(Some(_)) => {}
        _ => return (StatusCode::GONE, "revoked").into_response(),
    }
    let mut rx = state.service.sessions().subscribe(&q.member).await;
    let _ = rx.changed().await;
    (StatusCode::GONE, "revoked").into_response()
}

async fn handle_k8s_proxy(State(state): State<GatewayState>, req: Request<Body>) -> Response {
    let Some(member) = req
        .headers()
        .get(HEADER_MEMBER)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string)
    else {
        return (StatusCode::UNAUTHORIZED, "missing X-Groupcloud-Member").into_response();
    };
    let Some(ref proxy) = state.k8s_proxy else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            "kubernetes proxy is not configured",
        )
            .into_response();
    };
    let k8s_path = {
        let path_and_query = req
            .uri()
            .path_and_query()
            .map_or("/", http::uri::PathAndQuery::as_str);
        let stripped = path_and_query
            .strip_prefix("/internal/k8s")
            .unwrap_or(path_and_query);
        if stripped.is_empty() {
            "/".to_string()
        } else {
            stripped.to_string()
        }
    };
    proxy
        .proxy_request(&state.service, &member, &k8s_path, req)
        .await
}

/// Builds the internal Unix-socket Axum router.
pub fn router(state: GatewayState) -> Router {
    Router::new()
        .route("/internal/authorized-keys", get(handle_authorized_keys))
        .route("/internal/rpc", post(handle_rpc))
        .route("/internal/session-wait", get(handle_session_wait))
        .route("/internal/k8s", any(handle_k8s_proxy))
        .route("/internal/k8s/{*rest}", any(handle_k8s_proxy))
        .with_state(state)
}

/// Binds and serves the internal Unix-socket gateway until `shutdown` resolves.
pub async fn serve_unix_gateway(
    socket_path: PathBuf,
    socket_mode: u32,
    state: GatewayState,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) -> Result<()> {
    if let Some(parent) = socket_path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("creating socket dir {}", parent.display()))?;
    }
    if socket_path.exists() {
        let _ = std::fs::remove_file(&socket_path);
    }

    let listener = UnixListener::bind(&socket_path)
        .with_context(|| format!("binding unix socket {}", socket_path.display()))?;
    std::fs::set_permissions(&socket_path, std::fs::Permissions::from_mode(socket_mode))
        .with_context(|| format!("chmod {:o} on {}", socket_mode, socket_path.display()))?;
    let _guard = UnixSocketGuard::new(socket_path.clone());
    info!(socket = %socket_path.display(), "listening on Unix gateway socket");

    let app = router(state);
    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                info!("shutting down Unix gateway socket");
                break;
            }
            accepted = listener.accept() => {
                let (stream, _) = match accepted {
                    Ok(pair) => pair,
                    Err(e) => {
                        warn!(error = %e, "unix gateway accept error");
                        continue;
                    }
                };
                let app_clone = app.clone();
                tokio::spawn(async move {
                    let io = TokioIo::new(stream);
                    let svc = service_fn(move |req: hyper::Request<hyper::body::Incoming>| {
                        let mut app_inner = app_clone.clone();
                        async move {
                            let req = req.map(Body::new);
                            app_inner.call(req).await
                        }
                    });
                    if let Err(e) = hyper::server::conn::http1::Builder::new()
                        .serve_connection(io, svc)
                        .await
                    {
                        debug!(error = %e, "unix gateway connection ended");
                    }
                });
            }
        }
    }
    Ok(())
}

/// Helper called by OpenSSH `AuthorizedKeysCommand` to query `groupcloudd` over the Unix socket.
pub async fn fetch_authorized_keys(socket_path: &Path) -> Result<String> {
    let req = hyper::Request::builder()
        .method("GET")
        .uri("http://localhost/internal/authorized-keys")
        .header("host", "localhost")
        .body(Full::new(Bytes::new()))?;
    let (status, body) = send_unix_http(socket_path, req).await?;
    if !status.is_success() {
        anyhow::bail!(
            "authorized-keys request failed ({status}): {}",
            String::from_utf8_lossy(&body)
        );
    }
    Ok(String::from_utf8_lossy(&body).into_owned())
}

/// Helper called by `groupcloudd ssh-bridge` for single-shot JSON RPC mode.
pub async fn forward_rpc_line(
    socket_path: &Path,
    member: &str,
    line: &str,
) -> Result<GatewayResponse> {
    let req = hyper::Request::builder()
        .method("POST")
        .uri("http://localhost/internal/rpc")
        .header("host", "localhost")
        .header("content-type", "application/json")
        .header(HEADER_MEMBER, member)
        .body(Full::new(Bytes::copy_from_slice(line.as_bytes())))?;
    let (status, body) = send_unix_http(socket_path, req).await?;
    if !status.is_success() {
        anyhow::bail!(
            "gateway rpc failed ({status}): {}",
            String::from_utf8_lossy(&body)
        );
    }
    let parsed: GatewayResponse = serde_json::from_slice(&body)?;
    Ok(parsed)
}

async fn send_unix_http(
    socket_path: &Path,
    req: hyper::Request<Full<Bytes>>,
) -> Result<(StatusCode, Bytes)> {
    let stream = UnixStream::connect(socket_path)
        .await
        .with_context(|| format!("connecting to {}", socket_path.display()))?;
    let io = TokioIo::new(stream);
    let (mut sender, conn) = hyper::client::conn::http1::handshake(io).await?;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let resp = sender.send_request(req).await?;
    let status = resp.status();
    let collected = resp.into_body().collect().await?.to_bytes();
    Ok((status, collected))
}

/// Runs the OpenSSH `ForceCommand` bridge (`groupcloudd ssh-bridge`) over stdin/stdout.
pub async fn run_ssh_bridge(socket_path: &Path, member: &str, orig_cmd: &str) -> Result<()> {
    let trimmed = orig_cmd.trim();
    match trimmed {
        "" | "rpc" => {
            let mut reader = BufReader::new(tokio::io::stdin());
            let mut line = String::new();
            let n = reader.read_line(&mut line).await?;
            if n == 0 {
                return Ok(());
            }
            let resp = forward_rpc_line(socket_path, member, line.trim()).await?;
            let out = format!("{}\n", serde_json::to_string(&resp)?);
            let mut stdout = tokio::io::stdout();
            tokio::io::AsyncWriteExt::write_all(&mut stdout, out.as_bytes()).await?;
            tokio::io::AsyncWriteExt::flush(&mut stdout).await?;
            Ok(())
        }
        "k8s-proxy" => {
            let duplex = DuplexIo::new(tokio::io::stdin(), tokio::io::stdout());
            run_yamux_k8s_bridge(socket_path.to_path_buf(), member.to_string(), duplex).await
        }
        other => {
            anyhow::bail!("unsupported groupcloud SSH command: '{other}'");
        }
    }
}

/// Runs the server side of a yamux multiplexed HTTP/1.1 Kubernetes proxy over any full-duplex
/// async stream (stdin/stdout in production, `tokio::io::duplex` in unit tests).
pub async fn run_yamux_k8s_bridge<R, W>(
    socket_path: PathBuf,
    member: String,
    io: DuplexIo<R, W>,
) -> Result<()>
where
    R: TokioRead + Unpin + Send + 'static,
    W: TokioWrite + Unpin + Send + 'static,
{
    let mut cfg = yamux::Config::default();
    cfg.set_max_num_streams(256);
    let mut conn = yamux::Connection::new(io, cfg, yamux::Mode::Server);

    // Watch for instant member revocation in the background.
    let wait_sock = socket_path.clone();
    let wait_member = member.clone();
    let revoke_fut = async move {
        let uri = format!("http://localhost/internal/session-wait?member={wait_member}");
        if let Ok(req) = hyper::Request::builder()
            .method("GET")
            .uri(uri)
            .header("host", "localhost")
            .body(Full::new(Bytes::new()))
        {
            let _ = send_unix_http(&wait_sock, req).await;
        }
    };
    tokio::pin!(revoke_fut);

    loop {
        let next_stream = futures::future::poll_fn(|cx| conn.poll_next_inbound(cx));
        tokio::select! {
            () = &mut revoke_fut => {
                debug!(member = %member, "revocation signal received; closing yamux k8s bridge");
                break;
            }
            maybe = next_stream => {
                match maybe {
                    Some(Ok(stream)) => {
                        let sock = socket_path.clone();
                        let mem = member.clone();
                        tokio::spawn(async move {
                            let compat = TokioIo::new(stream.compat());
                            let svc = service_fn(move |req: hyper::Request<hyper::body::Incoming>| {
                                let sock = sock.clone();
                                let mem = mem.clone();
                                async move { forward_k8s_http(&sock, &mem, req).await }
                            });
                            let _ = hyper::server::conn::http1::Builder::new()
                                .serve_connection(compat, svc)
                                .await;
                        });
                    }
                    Some(Err(e)) => {
                        debug!(error = %e, "yamux bridge stream error");
                        break;
                    }
                    None => break,
                }
            }
        }
    }
    Ok(())
}

async fn forward_k8s_http(
    socket_path: &Path,
    member: &str,
    req: hyper::Request<hyper::body::Incoming>,
) -> std::result::Result<hyper::Response<Body>, std::convert::Infallible> {
    match forward_k8s_http_inner(socket_path, member, req).await {
        Ok(resp) => Ok(resp),
        Err(e) => Ok(hyper::Response::builder()
            .status(StatusCode::BAD_GATEWAY)
            .body(Body::from(format!("bridge error: {e}")))
            .unwrap_or_else(|_| hyper::Response::new(Body::empty()))),
    }
}

async fn forward_k8s_http_inner(
    socket_path: &Path,
    member: &str,
    mut req: hyper::Request<hyper::body::Incoming>,
) -> Result<hyper::Response<Body>> {
    let orig_pq = req
        .uri()
        .path_and_query()
        .map_or("/", http::uri::PathAndQuery::as_str);
    let prefixed = if orig_pq.starts_with('/') {
        format!("/internal/k8s{orig_pq}")
    } else {
        format!("/internal/k8s/{orig_pq}")
    };
    *req.uri_mut() = prefixed.parse()?;
    req.headers_mut()
        .insert(HEADER_MEMBER, HeaderValue::from_str(member)?);
    req.headers_mut()
        .insert("host", HeaderValue::from_static("localhost"));

    let stream = UnixStream::connect(socket_path).await?;
    let io = TokioIo::new(stream);
    let (mut sender, conn) = hyper::client::conn::http1::handshake(io).await?;
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let resp = sender.send_request(req).await?;
    Ok(resp.map(Body::new))
}

/// Combines a separate Tokio reader and writer (e.g., `stdin` + `stdout`) into a single
/// `futures::AsyncRead + futures::AsyncWrite` suitable for `yamux::Connection`.
pub struct DuplexIo<R, W> {
    reader: tokio_util::compat::Compat<R>,
    writer: tokio_util::compat::Compat<W>,
}

impl<R: TokioRead + Unpin, W: TokioWrite + Unpin> DuplexIo<R, W> {
    pub fn new(reader: R, writer: W) -> Self {
        Self {
            reader: reader.compat(),
            writer: writer.compat_write(),
        }
    }
}

impl<R: TokioRead + Unpin, W: TokioWrite + Unpin> AsyncRead for DuplexIo<R, W> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut [u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.reader).poll_read(cx, buf)
    }
}

impl<R: TokioRead + Unpin, W: TokioWrite + Unpin> AsyncWrite for DuplexIo<R, W> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.writer).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.writer).poll_flush(cx)
    }

    fn poll_close(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.writer).poll_close(cx)
    }
}
