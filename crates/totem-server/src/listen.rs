//! Serving the hub's router on a listening socket, so that no one client can hold up the
//! others.
//!
//! - **Connections.** At most [`ServeLimits::max_connections`] are served at once. One more
//!   is answered `503` with the error envelope and closed; a connection's place is free again
//!   before the hub closes it.
//! - **Slow requests.** A request whose headers have not all arrived within
//!   [`ServeLimits::header_read_timeout`] has its connection closed, and so does a kept-alive
//!   connection that sends nothing for that long.
//! - **Unread answers.** When a client stops reading (an event stream nobody consumes, a
//!   download left hanging) and an answer cannot be written for
//!   [`ServeLimits::write_stall_timeout`], the connection is dropped, which also ends the
//!   event stream behind it, instead of holding the answer for ever.
//! - **Size.** Header blocks larger than [`MAX_HEADER_BUFFER`] are refused by the HTTP layer
//!   itself (in the error envelope, see [`crate::envelope_io`]); the front door ([`crate::guard`]) answers smaller but still oversized requests
//!   with the error envelope.
//!
//! Every request is screened by [`crate::guard::protect`] first.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use axum::Router;
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{watch, OwnedSemaphorePermit, Semaphore};
use tokio::time::Sleep;
use totem_protocol::ApiErrorResponse;
use tower::Service as _;

use crate::envelope_io::EnvelopeIo;
use crate::guard::{protect, ConnectionInfo, HostPolicy, API_CONTENT_SECURITY_POLICY};

/// Largest request head (request line and headers) the HTTP layer reads at all.
pub const MAX_HEADER_BUFFER: usize = 64 * 1024;

/// Connections being turned away at once; beyond this they are closed without an answer.
const MAX_TURNING_AWAY: usize = 64;

/// How long the hub spends telling a connection it is full.
const TURN_AWAY_TIME: Duration = Duration::from_secs(2);

/// How much the hub lets any one client take.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServeLimits {
    /// Open connections served at once.
    pub max_connections: usize,
    /// Longest wait for a request's headers to arrive.
    pub header_read_timeout: Duration,
    /// Longest a client may leave an answer unread before its connection is dropped.
    pub write_stall_timeout: Duration,
}

impl Default for ServeLimits {
    fn default() -> Self {
        Self {
            max_connections: 512,
            header_read_timeout: Duration::from_secs(30),
            write_stall_timeout: Duration::from_secs(60),
        }
    }
}

/// Serves `router` on `listener` behind the front door until `shutdown` completes, then waits
/// for open connections to finish their current answer within a bounded grace period.
pub async fn serve<F>(
    listener: TcpListener,
    router: Router,
    policy: HostPolicy,
    limits: ServeLimits,
    shutdown: F,
) -> io::Result<()>
where
    F: Future<Output = ()> + Send,
{
    let app = protect(router, policy);
    let slots = Arc::new(Semaphore::new(limits.max_connections.max(1)));
    let turning_away = Arc::new(Semaphore::new(MAX_TURNING_AWAY));
    let (stop_tx, stop_rx) = watch::channel(false);
    let mut shutdown = std::pin::pin!(shutdown);
    loop {
        let accepted = tokio::select! {
            accepted = listener.accept() => accepted,
            () = &mut shutdown => break,
        };
        let stream = match accepted {
            Ok((stream, _peer)) => stream,
            Err(err) if is_one_connection(&err) => continue,
            Err(err) => {
                // Out of file handles or similar: back off instead of spinning on the error.
                tracing::error!(error = %err, "the hub could not accept a connection");
                tokio::time::sleep(Duration::from_secs(1)).await;
                continue;
            }
        };
        let Ok(slot) = Arc::clone(&slots).try_acquire_owned() else {
            if let Ok(turning) = Arc::clone(&turning_away).try_acquire_owned() {
                tokio::spawn(turn_away(stream, turning));
            }
            continue;
        };
        let Ok(local) = stream.local_addr() else {
            continue;
        };
        let _ = stream.set_nodelay(true);
        let info = ConnectionInfo { local };
        // The envelope wraps the guarded socket, so even the answers the HTTP library writes
        // itself (too long an address, too large headers) carry it.
        let io = TokioIo::new(EnvelopeIo::new(Guarded::new(
            stream,
            slot,
            limits.write_stall_timeout,
        )));
        let app = app.clone();
        let stopping = stop_rx.clone();
        let service = hyper::service::service_fn(move |mut request: hyper::Request<Incoming>| {
            request.extensions_mut().insert(info);
            request.extensions_mut().insert(stopping.clone());
            let mut app = app.clone();
            async move { app.call(request).await }
        });
        let mut builder = http1::Builder::new();
        builder
            .timer(TokioTimer::new())
            .header_read_timeout(limits.header_read_timeout)
            .max_buf_size(MAX_HEADER_BUFFER);
        let connection = builder.serve_connection(io, service);
        let mut stop = stop_rx.clone();
        tokio::spawn(async move {
            let mut connection = std::pin::pin!(connection);
            let finished = tokio::select! {
                result = connection.as_mut() => Some(result),
                _ = stop.wait_for(|stopping| *stopping) => None,
            };
            let result = match finished {
                Some(result) => result,
                None => {
                    connection.as_mut().graceful_shutdown();
                    let Ok(result) = tokio::time::timeout(Duration::from_secs(2), connection).await else {
                        return;
                    };
                    result
                }
            };
            if let Err(err) = result {
                tracing::debug!(error = %err, "connection ended");
            }
        });
    }
    drop(listener);
    let _ = stop_tx.send(true);
    // Connection tasks and their SSE forwarders each hold a receiver.
    drop(stop_rx);
    stop_tx.closed().await;
    Ok(())
}

/// Accept errors that concern one connection only.
fn is_one_connection(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::ConnectionRefused
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::ConnectionReset
    )
}

/// Answers a connection over the limit with `503` and the error envelope, then closes it.
async fn turn_away(mut stream: TcpStream, _turning: OwnedSemaphorePermit) {
    let body = serde_json::to_string(&ApiErrorResponse {
        code: "too_many_connections".to_string(),
        message: "The hub has too many open connections right now. Try again in a moment."
            .to_string(),
    })
    .unwrap_or_default();
    let reply = format!(
        "HTTP/1.1 503 Service Unavailable\r\n\
         content-type: application/json\r\n\
         content-length: {}\r\n\
         retry-after: 1\r\n\
         cache-control: no-store\r\n\
         x-content-type-options: nosniff\r\n\
         x-frame-options: DENY\r\n\
         content-security-policy: {API_CONTENT_SECURITY_POLICY}\r\n\
         connection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = tokio::time::timeout(TURN_AWAY_TIME, async {
        stream.write_all(reply.as_bytes()).await?;
        stream.shutdown().await?;
        // Take in what the client sent, so closing does not reset the connection before the
        // client has read the answer.
        let mut sink = [0u8; 4096];
        let mut taken = 0;
        loop {
            let read = stream.read(&mut sink).await?;
            taken += read;
            if read == 0 || taken > MAX_HEADER_BUFFER {
                return Ok::<_, io::Error>(());
            }
        }
    })
    .await;
}

/// A connection's socket, with its place among the open connections and a limit on how long
/// a write may wait for the client to read.
struct Guarded {
    stream: TcpStream,
    /// Released when the hub starts closing the connection, so the place is free by the time
    /// the client sees it close.
    slot: Option<OwnedSemaphorePermit>,
    stall_limit: Duration,
    /// Running while a write is waiting for the client to read.
    stalled: Option<Pin<Box<Sleep>>>,
}

impl Guarded {
    fn new(stream: TcpStream, slot: OwnedSemaphorePermit, stall_limit: Duration) -> Self {
        Self {
            stream,
            slot: Some(slot),
            stall_limit,
            stalled: None,
        }
    }

    /// Passes on a write's result, failing it once it has waited longer than the limit.
    fn watch_write<T>(
        &mut self,
        cx: &mut Context<'_>,
        result: Poll<io::Result<T>>,
    ) -> Poll<io::Result<T>> {
        if result.is_ready() {
            self.stalled = None;
            return result;
        }
        let limit = self.stall_limit;
        let timer = self
            .stalled
            .get_or_insert_with(|| Box::pin(tokio::time::sleep(limit)));
        match timer.as_mut().poll(cx) {
            Poll::Ready(()) => {
                tracing::debug!("dropping a connection whose client stopped reading");
                Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "the client stopped reading",
                )))
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AsyncRead for Guarded {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for Guarded {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let result = Pin::new(&mut this.stream).poll_write(cx, buf);
        this.watch_write(cx, result)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let result = Pin::new(&mut this.stream).poll_write_vectored(cx, bufs);
        this.watch_write(cx, result)
    }

    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let result = Pin::new(&mut this.stream).poll_flush(cx);
        this.watch_write(cx, result)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.slot.take();
        Pin::new(&mut this.stream).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_write_the_client_never_reads_fails_after_the_limit() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let client = tokio::net::TcpSocket::new_v4().expect("socket");
        client.set_recv_buffer_size(4096).expect("buffer");
        let _client = client.connect(addr).await.expect("connect");
        let (server, _) = listener.accept().await.expect("accept");
        let slots = Arc::new(Semaphore::new(1));
        let slot = Arc::clone(&slots).try_acquire_owned().expect("slot");
        let mut guarded = Guarded::new(server, slot, Duration::from_millis(200));
        let chunk = vec![0u8; 64 * 1024];
        let outcome = tokio::time::timeout(Duration::from_secs(20), async {
            loop {
                if let Err(err) = guarded.write_all(&chunk).await {
                    return err;
                }
            }
        })
        .await
        .expect("the stalled write failed within the limit");
        assert_eq!(outcome.kind(), io::ErrorKind::TimedOut);
        assert_eq!(
            slots.available_permits(),
            0,
            "the place is held until the socket goes"
        );
        drop(guarded);
        assert_eq!(slots.available_permits(), 1);
    }
}
