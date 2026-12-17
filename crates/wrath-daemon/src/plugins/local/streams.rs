//! Bounded stream operations for the local session. The VM receives decoded
//! messages only; neither TLS credentials nor a general socket enter the guest.
use super::{http, tls, Endpoint};
use futures_util::{SinkExt, StreamExt};
use rumqttc::{AsyncClient, Event, EventLoop, MqttOptions, Packet, QoS, Transport};
use serde_json::{json, Value};
use std::{io::Read, sync::Arc, time::Duration};
use tokio::{
    net::{TcpListener, TcpStream},
    time::timeout,
};
use tokio_tungstenite::{
    tungstenite::{
        client::IntoClientRequest,
        handshake::server::{Request, Response},
        protocol::WebSocketConfig,
        Message,
    },
    MaybeTlsStream, WebSocketStream,
};

type Socket = WebSocketStream<MaybeTlsStream<TcpStream>>;

#[derive(Default)]
pub(super) enum Stream {
    #[default]
    Closed,
    Speakers(super::events::Events),
    Printer(AsyncClient, Box<EventLoop>, String),
    Console(Box<Socket>),
    Charger(ChargerState),
}

pub(super) enum ChargerState {
    Listening {
        listener: TcpListener,
    },
    Connected {
        listener: TcpListener,
        socket: Box<WebSocketStream<TcpStream>>,
    },
}

impl Stream {
    async fn open(&mut self, target: &Endpoint, request: &Value) -> Result<(), String> {
        match target.id.as_str() {
            "sonos" if target.item["subscribe_events"] == true => {
                *self = Self::Speakers(super::events::Events::listen(target).await?)
            }
            "bambu" => {
                let addr = target.address().await?;
                let serial = target.item["serial"]
                    .as_str()
                    .ok_or("Missing serial")?
                    .trim();
                if !crate::config::safe_id(serial, 64, false) {
                    return Err("Invalid serial".into());
                }
                let password = target
                    .credential()?
                    .filter(|s| s.len() == 8 && s.bytes().all(|b| b.is_ascii_alphanumeric()))
                    .ok_or("Invalid access code")?;
                let config = tls::broker_tls_config(
                    target.item["tls_insecure"] == true,
                    target.item["pinned_ca_pem_path"]
                        .as_str()
                        .map(std::path::Path::new),
                    target.item["pinned_cert_sha256"].as_str(),
                )?;
                let mut mqtt = MqttOptions::new(
                    format!("wrath-{serial}"),
                    addr.ip().to_string(),
                    addr.port(),
                );
                mqtt.set_transport(Transport::tls_with_config(
                    rumqttc::TlsConfiguration::Rustls(config),
                ))
                .set_keep_alive(Duration::from_secs(30))
                .set_credentials("bblp", password)
                .set_max_packet_size(1 << 20, 65536);
                let (client, mut events) = AsyncClient::new(mqtt, 64);
                loop {
                    match events.poll().await.map_err(|_| "MQTT unavailable")? {
                        Event::Incoming(Packet::ConnAck(_)) => client
                            .subscribe(format!("device/{serial}/report"), QoS::AtLeastOnce)
                            .await
                            .map_err(|_| "Subscribe failed")?,
                        Event::Incoming(Packet::SubAck(ack)) => {
                            if !matches!(
                                ack.return_codes.as_slice(),
                                [rumqttc::SubscribeReasonCode::Success(_)]
                            ) {
                                return Err("Printer refused subscription".into());
                            }
                            break;
                        }
                        _ => {}
                    }
                }
                *self = Self::Printer(client, Box::new(events), serial.into());
            }
            "unifi" => {
                let cursor = request["cursor"]
                    .as_str()
                    .filter(|s| crate::config::safe_id(s, 128, true))
                    .ok_or("Invalid update ID")?;
                let addr = target.address().await?;
                let plain =
                    target.item["allow_cleartext_loopback"] == true && addr.ip().is_loopback();
                let scheme = if plain { "ws" } else { "wss" };
                let host = target.item["tls_server_name"]
                    .as_str()
                    .or(target.item["host"].as_str())
                    .ok_or("Missing host")?;
                let host = if host.contains(':') {
                    format!("[{host}]")
                } else {
                    host.into()
                };
                let mut req = format!(
                    "{scheme}://{host}:{}/proxy/protect/ws/updates?lastUpdateId={cursor}",
                    addr.port()
                )
                .into_client_request()
                .map_err(|_| "Invalid console")?;
                req.headers_mut().extend(http::headers(target)?);
                let connector = if plain {
                    tokio_tungstenite::Connector::Plain
                } else {
                    tokio_tungstenite::Connector::Rustls(Arc::new(tls::console(&target.item)?))
                };
                let tcp = TcpStream::connect(addr)
                    .await
                    .map_err(|_| "Console unavailable")?;
                let (mut ws, _) = tokio_tungstenite::client_async_tls_with_config(
                    req,
                    tcp,
                    Some(limits(2162704)),
                    Some(connector),
                )
                .await
                .map_err(|_| "Stream unavailable")?;
                if let Some(items) = target.item["subscribe_items"]
                    .as_array()
                    .filter(|a| !a.is_empty())
                {
                    let mut bytes = Vec::new();
                    for (kind, obj) in [
                        (
                            1,
                            json!({"action":"subscribe","modelKey":"updates","id":"updates"}),
                        ),
                        (2, json!({"action":"subscribe","items":items})),
                    ] {
                        let data = obj.to_string();
                        if data.len() > 65536 {
                            return Err("Subscription too large".into());
                        }
                        bytes.extend([kind, 1, 0, 0]);
                        bytes.extend((data.len() as u32).to_be_bytes());
                        bytes.extend(data.as_bytes());
                    }
                    ws.send(Message::Binary(bytes.into()))
                        .await
                        .map_err(|_| "Subscription failed")?;
                }
                *self = Self::Console(Box::new(ws));
            }
            "ev" if target.item["transport"] == "ocpp" => {
                if matches!(self, Self::Charger(_)) {
                    return Ok(());
                }
                let bind = target.item["bind"]
                    .as_str()
                    .ok_or("Missing bind address")?
                    .trim();
                let listener = TcpListener::bind((bind, target.port()))
                    .await
                    .map_err(|_| "Cannot listen on charger port")?;
                *self = Self::Charger(ChargerState::Listening { listener });
            }
            _ => return Err("Stream not configured".into()),
        }
        Ok(())
    }

    // Move the bound listener only after the awaited operation finishes. A
    // timed-out read must leave the current listener and connection in place.
    fn switch_charger(&mut self, next: impl FnOnce(TcpListener) -> ChargerState) {
        *self = match std::mem::take(self) {
            Self::Charger(ChargerState::Listening { listener } | ChargerState::Connected { listener, .. }) => {
                Self::Charger(next(listener))
            }
            other => other,
        };
    }

    async fn read(&mut self, target: &Endpoint) -> Result<Value, String> {
        loop {
            match self {
                Self::Speakers(events) => return events.read().await,
                Self::Closed => return Err("Closed".into()),
                Self::Printer(_, events, serial) => {
                    if let Event::Incoming(Packet::Publish(msg)) =
                        events.poll().await.map_err(|_| "Printer disconnected")?
                    {
                        if msg.topic == format!("device/{serial}/report") {
                            if let Ok(data) = serde_json::from_slice(&msg.payload) {
                                return Ok(data);
                            }
                        }
                    }
                }
                Self::Console(ws) => match ws.next().await {
                    Some(Ok(Message::Binary(bytes))) => {
                        if let Some(packet) = packet(&bytes) {
                            return Ok(packet);
                        }
                    }
                    Some(Ok(Message::Ping(_) | Message::Pong(_))) => continue,
                    _ => return Err("Console disconnected".into()),
                },
                Self::Charger(ChargerState::Connected { listener, socket }) => {
                    let frame = tokio::select! {
                        next = socket.next() => next,
                        extra = listener.accept() => {
                            if let Ok((mut tcp, _)) = extra {
                                use tokio::io::AsyncWriteExt;
                                let _ = tcp.write_all(
                                    b"HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\n\r\n"
                                ).await;
                            }
                            continue;
                        }
                    };
                    let result = match frame {
                        Some(Ok(Message::Text(text))) => {
                            serde_json::from_str(&text).map_err(|_| "Invalid charger frame".into())
                        }
                        Some(Ok(Message::Ping(_) | Message::Pong(_))) => continue,
                        _ => Err("Charger disconnected".into()),
                    };
                    if result.is_err() {
                        self.switch_charger(|listener| ChargerState::Listening { listener });
                    }
                    return result;
                }
                Self::Charger(ChargerState::Listening { listener }) => {
                    let (tcp, addr) = listener.accept().await.map_err(|_| "Listener closed")?;
                    if !wrath_adapter_vault::network::ip_in_cidrs(addr.ip(), &target.ranges) {
                        continue;
                    }
                    let expected = target.item["charge_point_id"].as_str();
                    let callback = |req: &Request, mut response: Response| {
                        let id = req.uri().path().trim_start_matches('/');
                        if !crate::config::safe_id(id, 64, true)
                            || expected.is_some_and(|e| e != id)
                            || !req
                                .headers()
                                .get("sec-websocket-protocol")
                                .and_then(|v| v.to_str().ok())
                                .is_some_and(|v| v.split(',').any(|s| s.trim() == "ocpp1.6"))
                        {
                            return Err(axum::http::Response::builder()
                                .status(403)
                                .body(None)
                                .expect("status"));
                        }
                        response.headers_mut().insert(
                            "sec-websocket-protocol",
                            "ocpp1.6".parse().expect("constant"),
                        );
                        Ok(response)
                    };
                    if let Ok(ws) = tokio_tungstenite::accept_hdr_async_with_config(
                        tcp,
                        callback,
                        Some(limits(65536)),
                    )
                    .await
                    {
                        self.switch_charger(|listener| ChargerState::Connected {
                            listener,
                            socket: Box::new(ws),
                        });
                    }
                }
            }
        }
    }

    pub(super) async fn exchange(
        &mut self,
        target: &Endpoint,
        op: &str,
        value: Value,
    ) -> Result<Value, String> {
        match op {
            "open" => self.open(target, &value).await?,
            "write" => {
                let data = value.to_string();
                if data.len() > 65536 {
                    return Err("Message too large".into());
                }
                match self {
                    Self::Printer(client, _, serial) => client
                        .try_publish(
                            format!("device/{serial}/request"),
                            QoS::AtLeastOnce,
                            false,
                            data,
                        )
                        .map_err(|_| "MQTT write failed")?,
                    Self::Charger(ChargerState::Connected { socket, .. }) => {
                        let sent = socket.send(Message::Text(data.into())).await;
                        if sent.is_err() {
                            self.switch_charger(|listener| ChargerState::Listening { listener });
                            return Err("Charger disconnected".into());
                        }
                    }
                    _ => return Err("No writable stream".into()),
                }
            }
            "read" => {
                return timeout(
                    Duration::from_millis(value.as_u64().unwrap_or(250).clamp(1, 5000)),
                    self.read(target),
                )
                .await
                .unwrap_or(Ok(Value::Null))
            }
            _ => return Err("Unknown operation".into()),
        }
        Ok(Value::Null)
    }
}

fn limits(n: usize) -> WebSocketConfig {
    WebSocketConfig::default()
        .max_frame_size(Some(n))
        .max_message_size(Some(n))
}

fn packet(mut data: &[u8]) -> Option<Value> {
    let mut parts = Vec::new();
    for (kind, max) in [(1, 65536usize), (2, 2 << 20)] {
        let header = data.get(..8)?;
        if header[0] != kind || header[1] != 1 || header[2] > 1 {
            return None;
        }
        let size = u32::from_be_bytes(header[4..].try_into().ok()?) as usize;
        if size > max {
            return None;
        }
        let raw = data.get(8..8 + size)?;
        let mut inflated = Vec::new();
        let payload = if header[2] == 1 {
            flate2::read::ZlibDecoder::new(raw)
                .take(max as u64 + 1)
                .read_to_end(&mut inflated)
                .ok()?;
            if inflated.len() > max {
                return None;
            }
            &inflated
        } else {
            raw
        };
        parts.push(serde_json::from_slice(payload).ok()?);
        data = &data[8 + size..];
    }
    data.is_empty().then_some(Value::Array(parts))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn reopening_preserves_the_charger_and_disconnect_keeps_the_bound_port() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let target = Endpoint {
            id: "ev".into(),
            item: json!({
                "transport": "ocpp", "bind": "127.0.0.1", "port": addr.port(),
                "charge_point_id": "charger"
            }),
            owner: wrath_core::PrincipalId::root(),
            vault: None,
            secret: None,
            ranges: vec!["127.0.0.1/32".into()],
        };
        let mut stream = Stream::Charger(ChargerState::Listening { listener });
        stream.open(&target, &Value::Null).await.unwrap();
        assert!(stream.exchange(&target, "write", json!([])).await.is_err());

        let connect = async {
            let mut request = format!("ws://{addr}/charger").into_client_request().unwrap();
            request.headers_mut().insert("sec-websocket-protocol", "ocpp1.6".parse().unwrap());
            let (mut client, _) = tokio_tungstenite::connect_async(request).await.unwrap();
            client.send(Message::Text("[2]".into())).await.unwrap();
            client
        };
        let (mut client, first) = timeout(Duration::from_secs(5), async {
            tokio::join!(connect, stream.read(&target))
        }).await.unwrap();
        assert_eq!(first.unwrap(), json!([2]));
        stream.open(&target, &Value::Null).await.unwrap();
        stream.exchange(&target, "write", json!([3])).await.unwrap();
        let reply = timeout(Duration::from_secs(5), client.next()).await.unwrap().unwrap().unwrap();
        assert_eq!(reply, Message::Text("[3]".into()));

        client.close(None).await.unwrap();
        let closed = timeout(Duration::from_secs(5), stream.read(&target)).await.unwrap();
        assert_eq!(closed.unwrap_err(), "Charger disconnected");
        let Stream::Charger(ChargerState::Listening { listener }) = stream else {
            panic!("expected the listener after disconnect");
        };
        assert_eq!(listener.local_addr().unwrap(), addr);
    }
}
