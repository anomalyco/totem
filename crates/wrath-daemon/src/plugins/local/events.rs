//! UPnP event callbacks are hints to refresh the affected speaker over SOAP.
//! Only a subscribed peer with the current SID and a fresh sequence may wake it.
use super::Endpoint;
use axum::{
    extract::{ConnectInfo, State},
    http::{HeaderMap, Method, StatusCode},
    routing::any,
    Router,
};
use std::{net::SocketAddr, time::Duration};
use tokio::{
    net::TcpListener,
    sync::{mpsc, oneshot},
    task::JoinHandle,
    time::Instant,
};

struct Notice {
    peer: SocketAddr,
    sid: String,
    seq: u32,
    reply: oneshot::Sender<StatusCode>,
}

async fn notify(
    State(tx): State<mpsc::Sender<Notice>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    method: Method,
    headers: HeaderMap,
) -> StatusCode {
    let header = |name: &str| headers.get(name).and_then(|v| v.to_str().ok());
    if method.as_str() != "NOTIFY"
        || header("nt") != Some("upnp:event")
        || header("nts") != Some("upnp:propchange")
    {
        return StatusCode::BAD_REQUEST;
    }
    let (Some(sid), Some(seq)) = (
        header("sid").filter(|s| !s.is_empty() && s.len() <= 256),
        header("seq").and_then(|s| s.parse().ok()),
    ) else {
        return StatusCode::BAD_REQUEST;
    };
    let (reply, rx) = oneshot::channel();
    if tx
        .try_send(Notice {
            peer,
            sid: sid.into(),
            seq,
            reply,
        })
        .is_err()
    {
        return StatusCode::SERVICE_UNAVAILABLE;
    }
    tokio::time::timeout(Duration::from_secs(3), rx)
        .await
        .ok()
        .and_then(Result::ok)
        .unwrap_or(StatusCode::SERVICE_UNAVAILABLE)
}

struct Subscription {
    peer: SocketAddr,
    url: String,
    speaker: String,
    sid: String,
    seq: Option<u32>,
    renew: Instant,
}

pub(super) struct Events {
    server: JoinHandle<()>,
    task: JoinHandle<()>,
    updates: mpsc::Receiver<String>,
}

impl Drop for Events {
    fn drop(&mut self) {
        self.server.abort();
        self.task.abort();
    }
}

impl Events {
    pub(super) async fn listen(target: &Endpoint) -> Result<Self, String> {
        let bind = target.item["callback_bind"].as_str().unwrap_or("0.0.0.0:0");
        let host = target.item["callback_host"]
            .as_str()
            .ok_or("Missing callback address")?;
        crate::config::local_host(host)?;
        let listener = TcpListener::bind(bind)
            .await
            .map_err(|_| "Callback address unavailable")?;
        let port = listener
            .local_addr()
            .map_err(|_| "No callback port")?
            .port();
        let callback = format!("<http://{host}:{port}/gena>");
        let mut subscriptions = Vec::new();
        for row in target.item["devices"].as_array().ok_or("No speakers")? {
            let mut speaker = target.clone();
            speaker.item = row.clone();
            let peer = speaker.address().await?;
            for path in [
                "MediaRenderer/AVTransport",
                "MediaRenderer/RenderingControl",
                "ZoneGroupTopology",
            ] {
                subscriptions.push(Subscription {
                    peer,
                    url: format!("http://{peer}/{path}/Event"),
                    speaker: row["speaker_id"].as_str().ok_or("Missing speaker")?.into(),
                    sid: String::new(),
                    seq: None,
                    renew: Instant::now(),
                });
            }
        }
        let client = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(3))
            .build()
            .map_err(|_| "No callback client")?;
        let (tx, mut rx) = mpsc::channel::<Notice>(32);
        let app = Router::new().route("/gena", any(notify)).with_state(tx);
        let server = tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await;
        });
        let (tx, updates) = mpsc::channel(32);
        let task = tokio::spawn(async move {
            while let Some(next) = subscriptions.iter().map(|s| s.renew).min() {
                tokio::select! {
                    Some(msg)=rx.recv()=>{
                        let found=subscriptions.iter_mut().find(|s|s.peer.ip()==msg.peer.ip() && s.sid==msg.sid);
                        if let Some(s)=found {
                            if s.seq.is_none_or(|last|msg.seq!=last && msg.seq.wrapping_sub(last)<1<<31){
                                s.seq=Some(msg.seq);
                                let _=tx.try_send(s.speaker.clone());
                            }
                            let _=msg.reply.send(StatusCode::OK);
                        }else{let _=msg.reply.send(StatusCode::PRECONDITION_FAILED);}
                    },
                    _=tokio::time::sleep_until(next)=>{
                        let Some(sub)=subscriptions.iter_mut().find(|s|s.renew==next) else{continue};
                        let req=client.request(Method::from_bytes(b"SUBSCRIBE").expect("method"),&sub.url).header("timeout","Second-1800");
                        let req=if sub.sid.is_empty(){req.header("nt","upnp:event").header("callback",&callback)}else{req.header("sid",&sub.sid)};
                        sub.renew=Instant::now()+Duration::from_secs(30);
                        let Ok(response)=req.send().await else{continue};
                        if response.status()==StatusCode::PRECONDITION_FAILED && !sub.sid.is_empty(){
                            sub.sid.clear();
                            sub.renew=Instant::now();
                        }
                        if !response.status().is_success(){continue;}
                        let header=|name:&str|response.headers().get(name).and_then(|v|v.to_str().ok());
                        let Some(sid)=header("sid").filter(|s|!s.is_empty() && s.len()<=256) else{continue};
                        if sub.sid!=sid{sub.seq=None;sub.sid=sid.into();}
                        let ttl=header("timeout").and_then(|t|t.strip_prefix("Second-")).and_then(|t|t.parse::<u64>().ok()).unwrap_or(1800).clamp(60,86400);
                        sub.renew=Instant::now()+Duration::from_secs(ttl/2);
                    }
                }
            }
        });
        Ok(Self {
            task,
            server,
            updates,
        })
    }

    pub(super) async fn read(&mut self) -> Result<serde_json::Value, String> {
        self.updates
            .recv()
            .await
            .map(Into::into)
            .ok_or("Event listener stopped".into())
    }
}
