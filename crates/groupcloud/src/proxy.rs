use std::pin::Pin;
use std::task::{Context as TaskContext, Poll};

use anyhow::{Context, Result};
use futures::{AsyncRead, AsyncWrite};
use tokio::io::{AsyncRead as TokioRead, AsyncWrite as TokioWrite};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot, watch};
use tokio_util::compat::{
    FuturesAsyncReadCompatExt, TokioAsyncReadCompatExt, TokioAsyncWriteCompatExt,
};

use crate::config::CliConfig;
use crate::ssh::spawn_k8s_proxy_ssh;

/// Combines a separate Tokio reader and writer into a `futures::AsyncRead + AsyncWrite`.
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

/// Runs the local TCP-to-yamux Kubernetes API proxy over an already-open full-duplex transport.
/// Exits cleanly when `shutdown` fires or when the remote yamux connection closes (e.g. revocation).
pub async fn run_local_proxy_over_io<R, W>(
    listener: TcpListener,
    io: DuplexIo<R, W>,
    mut shutdown: watch::Receiver<bool>,
) -> Result<()>
where
    R: TokioRead + Unpin + Send + 'static,
    W: TokioWrite + Unpin + Send + 'static,
{
    let mut ycfg = yamux::Config::default();
    ycfg.set_max_num_streams(256);
    let mut conn = yamux::Connection::new(io, ycfg, yamux::Mode::Client);

    let (open_tx, mut open_rx) = mpsc::channel::<oneshot::Sender<Result<yamux::Stream>>>(64);
    let (closed_tx, mut closed_rx) = oneshot::channel::<()>();

    // Single task owns the yamux::Connection, driving both incoming frames and outbound stream opens.
    let driver = tokio::spawn(async move {
        let mut pending: Vec<oneshot::Sender<Result<yamux::Stream>>> = Vec::new();
        loop {
            if let Some(reply) = pending.pop() {
                match futures::future::poll_fn(|cx| conn.poll_new_outbound(cx)).await {
                    Ok(stream) => {
                        let _ = reply.send(Ok(stream));
                    }
                    Err(e) => {
                        let _ = reply.send(Err(anyhow::anyhow!("yamux open failed: {e}")));
                        break;
                    }
                }
                continue;
            }

            let next_in = futures::future::poll_fn(|cx| conn.poll_next_inbound(cx));
            tokio::select! {
                maybe_req = open_rx.recv() => {
                    if let Some(reply) = maybe_req {
                        pending.push(reply);
                    } else {
                        break;
                    }
                }
                in_res = next_in => {
                    match in_res {
                        Some(Ok(_)) => {}
                        Some(Err(_)) | None => break,
                    }
                }
            }
        }
        let _ = closed_tx.send(());
    });

    loop {
        tokio::select! {
            _ = shutdown.changed() => break,
            _ = &mut closed_rx => break,
            accepted = listener.accept() => {
                let (mut tcp, _) = accepted?;
                let tx = open_tx.clone();
                tokio::spawn(async move {
                    let (reply_tx, reply_rx) = oneshot::channel();
                    if tx.send(reply_tx).await.is_err() {
                        return;
                    }
                    let Ok(Ok(stream)) = reply_rx.await else {
                        return;
                    };
                    let mut compat = stream.compat();
                    let _ = tokio::io::copy_bidirectional(&mut tcp, &mut compat).await;
                });
            }
        }
    }

    drop(open_tx);
    driver.abort();
    Ok(())
}

/// Opens an SSH tunnel to the control-plane gateway (`k8s-proxy`) and binds a local TCP listener
/// so unmodified `kubectl` and `helm` work transparently. Automatically kills the SSH child on exit.
pub async fn run_ssh_k8s_proxy(cfg: &CliConfig, listen_addr: &str) -> Result<()> {
    let listener = TcpListener::bind(listen_addr)
        .await
        .with_context(|| format!("binding local Kubernetes proxy on {listen_addr}"))?;
    let bound = listener.local_addr()?;

    let mut session = spawn_k8s_proxy_ssh(cfg).await?;
    let stdout = session.child.stdout.take().context("missing ssh stdout")?;
    let stdin = session.child.stdin.take().context("missing ssh stdin")?;

    eprintln!(
        "groupcloud Kubernetes proxy listening on http://{bound} -> {}@{}:{}",
        cfg.gateway_user, session.endpoint.host, session.endpoint.port
    );

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let sig = tokio::spawn(async move {
        let _ = tokio::signal::ctrl_c().await;
        let _ = shutdown_tx.send(true);
    });

    let res = run_local_proxy_over_io(listener, DuplexIo::new(stdout, stdin), shutdown_rx).await;
    sig.abort();
    let _ = session.child.kill().await;
    let _ = session.child.wait().await;
    res
}
