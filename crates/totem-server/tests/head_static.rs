//! `HEAD` on the web app's files answers with the headers `GET` would send, including the
//! length of the body it leaves out.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use totem_core::{EventBus, Supervisor};
use totem_server::{ServerAdapter, UiAssets};

struct Build(PathBuf);

impl Drop for Build {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Sends one request and returns the response head (lower-cased) and the bytes after it.
async fn ask(addr: SocketAddr, method: &str, path: &str) -> (String, Vec<u8>) {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let request = format!("{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut bytes = Vec::new();
    let _ = stream.read_to_end(&mut bytes).await;
    let split = bytes.windows(4).position(|w| w == b"\r\n\r\n").expect("response head");
    let head = String::from_utf8_lossy(&bytes[..split]).to_ascii_lowercase();
    (head, bytes[split + 4..].to_vec())
}

fn header(head: &str, name: &str) -> Option<String> {
    head.lines()
        .find_map(|line| line.strip_prefix(&format!("{name}:")).map(|v| v.trim().to_owned()))
}

#[tokio::test]
async fn head_reports_the_length_get_sends() {
    let root = std::env::temp_dir().join(format!("totem-head-{}", uuid::Uuid::now_v7()));
    std::fs::create_dir_all(root.join("assets")).unwrap();
    let build = Build(root);
    std::fs::write(build.0.join("index.html"), "<!doctype html><title>Totem app</title>").unwrap();
    std::fs::write(build.0.join("assets/app.js"), "export const answer = 42;\n").unwrap();

    let bus = EventBus::new("home");
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = ServerAdapter::with_listener(listener).unwrap().with_ui(UiAssets::Dir(build.0.clone()));
    let supervisor = Supervisor::new(Arc::clone(&bus));
    supervisor.start_root_adapter(Arc::new(server)).unwrap();

    for path in ["/", "/assets/app.js", "/assets/missing.css", "/rooms/kitchen"] {
        let (get_head, body) = ask(addr, "GET", path).await;
        let (head_head, head_body) = ask(addr, "HEAD", path).await;
        assert!(!body.is_empty(), "{path}: GET sent nothing");
        assert!(head_body.is_empty(), "{path}: HEAD sent a body");
        assert_eq!(
            get_head.lines().next(),
            head_head.lines().next(),
            "{path}: HEAD and GET differ in status"
        );
        assert_eq!(header(&get_head, "content-length"), Some(body.len().to_string()), "{path}: {get_head}");
        assert_eq!(
            header(&head_head, "content-length"),
            Some(body.len().to_string()),
            "{path}: {head_head}"
        );
    }
    supervisor.shutdown_all();
}
