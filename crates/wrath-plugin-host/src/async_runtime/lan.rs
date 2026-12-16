//! Script-owned socket lifetimes, using the same target, source and framing
//! checks as the request/reply brokers.

use super::{bytes, error, text, V};
use super::{session::Session, EgressBroker};
use crate::manifest::{Derived, Transport};
use crate::tcp::{encode_frame, read_frame, TcpLanPolicy, MAX_TCP_FRAME_BYTES};
use crate::udp::{UdpLanPolicy, MAX_DATAGRAM_BYTES};
use psychoscript::HostResult;
use std::net::{Ipv4Addr, SocketAddrV4};
use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpStream, UdpSocket};

pub(super) struct Sockets {
    bind: Ipv4Addr,
    broadcast: Ipv4Addr,
    udp: Option<UdpSocket>,
    session: Session,
    tcp: Option<BufReader<TcpStream>>,
}

fn port(arg: &V, default: u16) -> Result<u16, V> {
    match arg.get("port") {
        None => Ok(default),
        Some(v) if v.as_f64() == Some(f64::from(default)) => Ok(default),
        _ => Err(error("port not declared")),
    }
}

impl Sockets {
    pub(super) fn new(network: Option<(Ipv4Addr, Ipv4Addr)>) -> Self {
        let (bind, broadcast) = network.unwrap_or((Ipv4Addr::UNSPECIFIED, Ipv4Addr::BROADCAST));
        Self {
            bind,
            broadcast,
            udp: None,
            tcp: None,
            session: Session::default(),
        }
    }

    pub async fn call(
        &mut self,
        d: &Derived,
        broker: &EgressBroker,
        op: &str,
        args: &[V],
    ) -> HostResult {
        let arg = args.first().unwrap_or(&V::Null);
        let result = tokio::time::timeout(d.request_timeout, async {
            if d.is_tcp() {
                self.tcp(d, broker, op, arg).await
            } else {
                self.udp(d, op, arg).await
            }
        })
        .await
        .unwrap_or_else(|_| Err(error("socket timeout")));
        if result.is_err() {
            self.tcp = None;
        }
        result
    }

    async fn tcp(&mut self, d: &Derived, broker: &EgressBroker, op: &str, arg: &V) -> HostResult {
        let plan = d.tcp.as_ref().ok_or_else(|| error("TCP denied"))?;
        match op {
            "connect" => {
                let target = TcpLanPolicy::from_derived(d)
                    .map_err(|_| error("invalid TCP policy"))?
                    .check_target(text(arg.get("host"))?, port(arg, plan.port)?)
                    .map_err(|_| error("TCP target denied"))?;
                let stream = TcpStream::connect(target)
                    .await
                    .map_err(|_| error("connection failed"))?;
                self.session = Session::default();
                self.tcp = Some(BufReader::new(stream));
            }
            "close" => self.tcp = None,
            _ => {
                let stream = self.tcp.as_mut().ok_or_else(|| error("socket closed"))?;
                if op == "crypt" {
                    let peer = stream
                        .get_ref()
                        .peer_addr()
                        .map_err(|_| error("socket closed"))?;
                    return self.session.crypt(d, broker, &peer.ip().to_string(), arg);
                }
                if op == "recv" {
                    if d.raw_tcp {
                        let limit = arg
                            .as_f64()
                            .filter(|n| {
                                n.fract() == 0. && *n >= 1. && *n <= MAX_TCP_FRAME_BYTES as f64
                            })
                            .ok_or_else(|| error("invalid read size"))?
                            as usize;
                        let mut bytes = vec![0; limit];
                        stream
                            .read_exact(&mut bytes)
                            .await
                            .map_err(|_| error("short TCP read"))?;
                        return Ok(V::Bytes(bytes));
                    }
                    let frame = read_frame(stream, plan.framing, MAX_TCP_FRAME_BYTES)
                        .await
                        .map_err(|_| error("invalid TCP frame"))?;
                    if frame.is_none() {
                        self.tcp = None;
                    }
                    return Ok(frame.map_or(V::Null, V::Bytes));
                }
                let data = bytes(arg.get("bytes").or(Some(arg)))?;
                // Port 502 permits only a single Modbus read-holding-registers query.
                if plan.port == 502
                    && (data.len() != 12
                        || data[2..6] != [0, 0, 0, 6]
                        || data[7] != 3
                        || !(1..=247).contains(&data[6])
                        || data[10] != 0
                        || !(1..=125).contains(&data[11]))
                {
                    return Err(error("expected a register read"));
                }
                let mut frame = if d.raw_tcp {
                    if data.len() > MAX_TCP_FRAME_BYTES {
                        return Err(error("TCP frame too large"));
                    }
                    data
                } else {
                    encode_frame(plan.framing, &data).map_err(|_| error("invalid TCP frame"))?
                };
                if !d.raw_tcp
                    && plan.framing == crate::manifest::TcpFraming::Newline
                    && matches!(arg.get("lf"), Some(V::Bool(true)))
                {
                    frame.remove(frame.len() - 2);
                }
                stream
                    .get_mut()
                    .write_all(&frame)
                    .await
                    .map_err(|_| error("TCP send failed"))?;
            }
        }
        Ok(V::Null)
    }

    async fn udp(&mut self, d: &Derived, op: &str, arg: &V) -> HostResult {
        let Transport::Udp { port: declared } = d.transport else {
            return Err(error("UDP denied"));
        };
        let policy = UdpLanPolicy::from_capabilities(&d.capabilities)
            .map_err(|_| error("invalid UDP policy"))?;
        let socket = match &self.udp {
            Some(socket) => socket,
            None => self.udp.insert(
                UdpSocket::bind((self.bind, 0))
                    .await
                    .map_err(|_| error("UDP bind failed"))?,
            ),
        };
        if op == "recv" {
            let mut buf = vec![0; MAX_DATAGRAM_BYTES];
            loop {
                let (n, source) = socket
                    .recv_from(&mut buf)
                    .await
                    .map_err(|_| error("UDP receive failed"))?;
                if let Some(ip) = policy.accepts_source(source) {
                    buf.truncate(n);
                    return Ok(V::object([
                        ("host", ip.to_string().into()),
                        ("port", V::Number(source.port().into())),
                        ("bytes", V::Bytes(buf)),
                    ]));
                }
            }
        }
        let port = port(arg, declared)?;
        let broadcast = op == "broadcast";
        let target = if broadcast {
            if !policy.broadcast() || !policy.allows_broadcast_address(self.broadcast) {
                return Err(error("broadcast denied"));
            }
            SocketAddrV4::new(self.broadcast, port)
        } else {
            policy
                .check_target(text(arg.get("host"))?, port)
                .map_err(|_| error("UDP target denied"))?
        };
        let data = bytes(arg.get("bytes").or(Some(arg)))?;
        if data.len() > MAX_DATAGRAM_BYTES {
            return Err(error("datagram too large"));
        }
        socket
            .set_broadcast(broadcast)
            .map_err(|_| error("broadcast denied"))?;
        socket
            .send_to(&data, target)
            .await
            .map_err(|_| error("UDP send failed"))?;
        Ok(V::Null)
    }
}
