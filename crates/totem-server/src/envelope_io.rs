//! Every answer the hub sends is the `{"error":{"code","message"}}` envelope, even the few the
//! HTTP library writes itself before the router sees the request: a request line too long
//! (`414`), headers too large (`431`) and a request that is not valid HTTP (`400`).
//!
//! The library answers those with a status line and an empty body, then closes the
//! connection. [`EnvelopeListener`] hands the server connections that recognise exactly that
//! answer as it is written and send it with the envelope instead. Nothing the router writes
//! is ever changed: its errors always carry a body.

use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::task::{ready, Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};

/// The hub's listener: a TCP listener whose connections carry the envelope. Serve the hub's
/// router with `axum::serve(EnvelopeListener::new(listener), router)`.
pub struct EnvelopeListener(TcpListener);

impl EnvelopeListener {
    /// Wraps a bound listener.
    pub fn new(listener: TcpListener) -> Self {
        Self(listener)
    }
}

impl axum::serve::Listener for EnvelopeListener {
    type Io = EnvelopeIo<TcpStream>;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        let (io, addr) = axum::serve::Listener::accept(&mut self.0).await;
        (EnvelopeIo::new(io), addr)
    }

    fn local_addr(&self) -> io::Result<Self::Addr> {
        self.0.local_addr()
    }
}

/// One connection: reads pass through; an empty error answer from the HTTP library is sent
/// with the envelope.
pub struct EnvelopeIo<T> {
    inner: T,
    pending: Vec<u8>,
    sent: usize,
}

impl<T> EnvelopeIo<T> {
    /// Wraps one connection.
    pub fn new(inner: T) -> Self {
        Self { inner, pending: Vec::new(), sent: 0 }
    }
}

/// The code and sentence for an answer the HTTP library writes itself.
fn said(status: &str) -> Option<(&'static str, &'static str)> {
    match status {
        "400" => Some(("bad_request", "The hub could not read this request: it is not valid HTTP.")),
        "414" => Some((
            "uri_too_long",
            "The address of this request is too long. Send long values in the request body instead.",
        )),
        "431" => Some((
            "headers_too_large",
            "The headers of this request are too large. Send a shorter access token and fewer headers.",
        )),
        _ => None,
    }
}

/// `written` with the envelope as its body, when it is a whole answer with no body for one of
/// the statuses in [`said`]; `None` for anything else.
pub(crate) fn with_envelope(written: &[u8]) -> Option<Vec<u8>> {
    let text = std::str::from_utf8(written).ok()?;
    let head = text.strip_suffix("\r\n\r\n")?;
    let status = head.strip_prefix("HTTP/1.1 ")?.get(..3)?;
    let (code, message) = said(status)?;
    let mut lines: Vec<&str> = head.split("\r\n").collect();
    let empty = lines.iter().position(|line| line.eq_ignore_ascii_case("content-length: 0"))?;
    if lines.iter().any(|line| line.to_ascii_lowercase().starts_with("content-type:")) {
        return None;
    }
    let body = serde_json::json!({ "error": { "code": code, "message": message } }).to_string();
    let length = format!("content-length: {}", body.len());
    lines[empty] = &length;
    lines.insert(empty, "content-type: application/json");
    Some(format!("{}\r\n\r\n{body}", lines.join("\r\n")).into_bytes())
}

impl<T: AsyncWrite + Unpin> EnvelopeIo<T> {
    /// Writes what is left of an answer that was given the envelope.
    fn poll_pending(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.sent < self.pending.len() {
            let n = ready!(Pin::new(&mut self.inner).poll_write(cx, &self.pending[self.sent..]))?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.sent += n;
        }
        self.pending.clear();
        self.sent = 0;
        Poll::Ready(Ok(()))
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for EnvelopeIo<T> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for EnvelopeIo<T> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        ready!(self.poll_pending(cx))?;
        if let Some(answer) = with_envelope(buf) {
            self.pending = answer;
            self.sent = 0;
            if let Poll::Ready(Err(err)) = self.poll_pending(cx) {
                return Poll::Ready(Err(err));
            }
            return Poll::Ready(Ok(buf.len()));
        }
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_pending(cx))?;
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_pending(cx))?;
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }

    fn is_write_vectored(&self) -> bool {
        // One answer arrives in one write, so it can be recognised whole.
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_an_empty_library_answer_is_given_the_envelope() {
        let empty = b"HTTP/1.1 414 URI Too Long\r\nconnection: close\r\ncontent-length: 0\r\ndate: x\r\n\r\n";
        let answer = String::from_utf8(with_envelope(empty).unwrap()).unwrap();
        let (head, body) = answer.split_once("\r\n\r\n").unwrap();
        assert!(head.starts_with("HTTP/1.1 414 URI Too Long\r\n"), "{head}");
        assert!(head.contains("content-type: application/json"), "{head}");
        assert!(head.contains(&format!("content-length: {}", body.len())), "{head}");
        let parsed: serde_json::Value = serde_json::from_str(body).unwrap();
        assert_eq!(parsed["error"]["code"], "uri_too_long");

        // An answer with a body, another status, or a partial head is left alone.
        assert!(with_envelope(b"HTTP/1.1 404 Not Found\r\ncontent-length: 0\r\n\r\n").is_none());
        assert!(with_envelope(b"HTTP/1.1 400 Bad Request\r\ncontent-type: application/json\r\ncontent-length: 0\r\n\r\n").is_none());
        assert!(with_envelope(b"HTTP/1.1 400 Bad Request\r\ncontent-length: 12\r\n\r\n").is_none());
        assert!(with_envelope(b"HTTP/1.1 431 Request Header Fields Too Large\r\ncontent-length: 0\r\n").is_none());
        assert!(with_envelope(b"{\"error\":{}}").is_none());
    }
}
