//! Zigbee Device Object (ZDO) frames used by the coordinator's device interview.
//!
//! ZDO messages travel in the ZDO profile (`0x0000`) between endpoint 0 of two nodes. Each
//! begins with a transaction sequence number; responses use the request's cluster id with the
//! high bit set.

use crate::ids::{ClusterId, EndpointId, Eui64, IdError, ProfileId, ShortAddr, UnicastAddr};
use crate::wire::{put_u16_le, Reader};

/// `Node_Desc_req`.
pub const NODE_DESC_REQ: ClusterId = ClusterId::new(0x0002);
/// `Simple_Desc_req`.
pub const SIMPLE_DESC_REQ: ClusterId = ClusterId::new(0x0004);
/// `Active_EP_req`.
pub const ACTIVE_EP_REQ: ClusterId = ClusterId::new(0x0005);
/// `Device_annce`.
pub const DEVICE_ANNCE: ClusterId = ClusterId::new(0x0013);
/// `Simple_Desc_rsp`.
pub const SIMPLE_DESC_RSP: ClusterId = ClusterId::new(0x8004);
/// `Active_EP_rsp`.
pub const ACTIVE_EP_RSP: ClusterId = ClusterId::new(0x8005);

/// The most clusters one side of a simple descriptor may list.
pub const MAX_CLUSTERS: usize = 64;

/// Why bytes are not a valid ZDO frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ZdoError {
    /// The frame ended early.
    #[error("{0} is truncated")]
    Truncated(&'static str),
    /// Bytes were left after the frame.
    #[error("{what} has {extra} trailing bytes")]
    TrailingBytes {
        /// What was being parsed.
        what: &'static str,
        /// How many bytes were left.
        extra: usize,
    },
    /// A declared length did not match the bytes that followed.
    #[error("simple descriptor length {declared} does not match {actual} bytes")]
    LengthMismatch {
        /// What the frame said.
        declared: usize,
        /// What it held.
        actual: usize,
    },
    /// More clusters or endpoints than allowed.
    #[error("{0} has too many entries")]
    TooMany(&'static str),
    /// An identifier failed to parse.
    #[error(transparent)]
    Id(#[from] IdError),
}

fn truncated(what: &'static str) -> impl Fn() -> ZdoError {
    move || ZdoError::Truncated(what)
}

fn finish(reader: Reader<'_>, what: &'static str) -> Result<(), ZdoError> {
    if reader.is_empty() {
        Ok(())
    } else {
        Err(ZdoError::TrailingBytes {
            what,
            extra: reader.remaining(),
        })
    }
}

/// A ZDO status byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ZdoStatus(pub u8);

impl ZdoStatus {
    /// Success.
    pub const SUCCESS: ZdoStatus = ZdoStatus(0x00);
    /// The address of interest is unknown to the responder.
    pub const DEVICE_NOT_FOUND: ZdoStatus = ZdoStatus(0x81);
    /// The endpoint is out of range.
    pub const INVALID_EP: ZdoStatus = ZdoStatus(0x82);
    /// The endpoint has no simple descriptor.
    pub const NOT_ACTIVE: ZdoStatus = ZdoStatus(0x83);
}

/// The profile every ZDO frame travels in.
pub const PROFILE: ProfileId = ProfileId::ZDO;

/// `Active_EP_req`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ActiveEndpointsRequest {
    /// Transaction sequence number.
    pub tsn: u8,
    /// The node asked about.
    pub node: UnicastAddr,
}

/// `Simple_Desc_req`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SimpleDescriptorRequest {
    /// Transaction sequence number.
    pub tsn: u8,
    /// The node asked about.
    pub node: UnicastAddr,
    /// The application endpoint asked about.
    pub endpoint: EndpointId,
}

/// `Device_annce`: a node announcing itself after joining or rejoining.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeviceAnnounce {
    /// Transaction sequence number.
    pub tsn: u8,
    /// Short address.
    pub node: UnicastAddr,
    /// IEEE address.
    pub eui64: Eui64,
    /// MAC capability flags.
    pub capability: u8,
}

impl DeviceAnnounce {
    /// Capability bit: the receiver stays on when idle (not a sleepy end device).
    pub const RX_ON_WHEN_IDLE: u8 = 0x08;
}

/// `Active_EP_rsp`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveEndpointsResponse {
    /// Transaction sequence number.
    pub tsn: u8,
    /// Result.
    pub status: ZdoStatus,
    /// The node described.
    pub node: ShortAddr,
    /// Application endpoints (1..=240).
    pub endpoints: Vec<EndpointId>,
    /// Other listed endpoints (Green Power 242, reserved), kept apart and not interviewed.
    pub other_endpoints: Vec<u8>,
}

/// A simple descriptor: what one endpoint implements.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SimpleDescriptor {
    /// The application endpoint.
    pub endpoint: EndpointId,
    /// Profile.
    pub profile: ProfileId,
    /// Device id.
    pub device_id: u16,
    /// Device version (four bits).
    pub device_version: u8,
    /// Server clusters.
    pub input_clusters: Vec<ClusterId>,
    /// Client clusters.
    pub output_clusters: Vec<ClusterId>,
}

impl SimpleDescriptor {
    fn read(r: &mut Reader<'_>) -> Result<Self, ZdoError> {
        let t = truncated("simple descriptor");
        let endpoint = EndpointId::application(r.u8().ok_or_else(&t)?)?;
        let profile = ProfileId::new(r.u16_le().ok_or_else(&t)?);
        let device_id = r.u16_le().ok_or_else(&t)?;
        let device_version = r.u8().ok_or_else(&t)? & 0x0F;
        let list = |r: &mut Reader<'_>| -> Result<Vec<ClusterId>, ZdoError> {
            let count = usize::from(r.u8().ok_or_else(&t)?);
            if count > MAX_CLUSTERS {
                return Err(ZdoError::TooMany("cluster list"));
            }
            (0..count)
                .map(|_| r.u16_le().map(ClusterId::new).ok_or_else(&t))
                .collect()
        };
        let input_clusters = list(r)?;
        let output_clusters = list(r)?;
        Ok(SimpleDescriptor {
            endpoint,
            profile,
            device_id,
            device_version,
            input_clusters,
            output_clusters,
        })
    }

    fn write(&self, out: &mut Vec<u8>) -> Result<(), ZdoError> {
        out.push(self.endpoint.get());
        put_u16_le(out, self.profile.get());
        put_u16_le(out, self.device_id);
        out.push(self.device_version & 0x0F);
        for list in [&self.input_clusters, &self.output_clusters] {
            let count = u8::try_from(list.len())
                .ok()
                .filter(|n| usize::from(*n) <= MAX_CLUSTERS)
                .ok_or(ZdoError::TooMany("cluster list"))?;
            out.push(count);
            for cluster in list {
                put_u16_le(out, cluster.get());
            }
        }
        Ok(())
    }

    /// True when the endpoint serves `cluster`.
    pub fn has_input(&self, cluster: ClusterId) -> bool {
        self.input_clusters.contains(&cluster)
    }
}

/// `Simple_Desc_rsp`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SimpleDescriptorResponse {
    /// Transaction sequence number.
    pub tsn: u8,
    /// Result.
    pub status: ZdoStatus,
    /// The node described.
    pub node: ShortAddr,
    /// The descriptor, present on success.
    pub descriptor: Option<SimpleDescriptor>,
}

/// A decoded ZDO frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ZdoMessage {
    /// `Active_EP_req`.
    ActiveEndpointsRequest(ActiveEndpointsRequest),
    /// `Simple_Desc_req`.
    SimpleDescriptorRequest(SimpleDescriptorRequest),
    /// `Device_annce`.
    DeviceAnnounce(DeviceAnnounce),
    /// `Active_EP_rsp`.
    ActiveEndpointsResponse(ActiveEndpointsResponse),
    /// `Simple_Desc_rsp`.
    SimpleDescriptorResponse(SimpleDescriptorResponse),
    /// A ZDO cluster this crate does not decode.
    Other {
        /// Cluster.
        cluster: ClusterId,
        /// Transaction sequence number, when present.
        tsn: Option<u8>,
    },
}

impl ZdoMessage {
    /// The ZDO cluster id this message travels on.
    pub fn cluster(&self) -> ClusterId {
        match self {
            ZdoMessage::ActiveEndpointsRequest(_) => ACTIVE_EP_REQ,
            ZdoMessage::SimpleDescriptorRequest(_) => SIMPLE_DESC_REQ,
            ZdoMessage::DeviceAnnounce(_) => DEVICE_ANNCE,
            ZdoMessage::ActiveEndpointsResponse(_) => ACTIVE_EP_RSP,
            ZdoMessage::SimpleDescriptorResponse(_) => SIMPLE_DESC_RSP,
            ZdoMessage::Other { cluster, .. } => *cluster,
        }
    }

    /// Decodes a ZDO payload received on `cluster`.
    pub fn decode(cluster: ClusterId, payload: &[u8]) -> Result<ZdoMessage, ZdoError> {
        let mut r = Reader::new(payload);
        let message = match cluster {
            ACTIVE_EP_REQ => {
                let t = truncated("Active_EP_req");
                ZdoMessage::ActiveEndpointsRequest(ActiveEndpointsRequest {
                    tsn: r.u8().ok_or_else(&t)?,
                    node: UnicastAddr::new(r.u16_le().ok_or_else(&t)?)?,
                })
            }
            SIMPLE_DESC_REQ => {
                let t = truncated("Simple_Desc_req");
                ZdoMessage::SimpleDescriptorRequest(SimpleDescriptorRequest {
                    tsn: r.u8().ok_or_else(&t)?,
                    node: UnicastAddr::new(r.u16_le().ok_or_else(&t)?)?,
                    endpoint: EndpointId::application(r.u8().ok_or_else(&t)?)?,
                })
            }
            DEVICE_ANNCE => {
                let t = truncated("Device_annce");
                ZdoMessage::DeviceAnnounce(DeviceAnnounce {
                    tsn: r.u8().ok_or_else(&t)?,
                    node: UnicastAddr::new(r.u16_le().ok_or_else(&t)?)?,
                    eui64: Eui64::from_le_bytes(r.array().ok_or_else(&t)?)?,
                    capability: r.u8().ok_or_else(&t)?,
                })
            }
            ACTIVE_EP_RSP => {
                let t = truncated("Active_EP_rsp");
                let tsn = r.u8().ok_or_else(&t)?;
                let status = ZdoStatus(r.u8().ok_or_else(&t)?);
                let node = ShortAddr::new(r.u16_le().ok_or_else(&t)?);
                let count = usize::from(r.u8().ok_or_else(&t)?);
                let raw = r.take(count).ok_or_else(&t)?;
                let (endpoints, other_endpoints): (Vec<u8>, Vec<u8>) = raw
                    .iter()
                    .partition(|ep| EndpointId::application(**ep).is_ok());
                ZdoMessage::ActiveEndpointsResponse(ActiveEndpointsResponse {
                    tsn,
                    status,
                    node,
                    endpoints: endpoints
                        .into_iter()
                        .filter_map(|ep| EndpointId::application(ep).ok())
                        .collect(),
                    other_endpoints,
                })
            }
            SIMPLE_DESC_RSP => {
                let t = truncated("Simple_Desc_rsp");
                let tsn = r.u8().ok_or_else(&t)?;
                let status = ZdoStatus(r.u8().ok_or_else(&t)?);
                let node = ShortAddr::new(r.u16_le().ok_or_else(&t)?);
                let declared = usize::from(r.u8().ok_or_else(&t)?);
                let body = r.take(declared).ok_or(ZdoError::LengthMismatch {
                    declared,
                    actual: r.remaining(),
                })?;
                let descriptor = if declared == 0 {
                    None
                } else {
                    let mut inner = Reader::new(body);
                    let descriptor = SimpleDescriptor::read(&mut inner)?;
                    finish(inner, "simple descriptor")?;
                    Some(descriptor)
                };
                ZdoMessage::SimpleDescriptorResponse(SimpleDescriptorResponse {
                    tsn,
                    status,
                    node,
                    descriptor,
                })
            }
            other => {
                return Ok(ZdoMessage::Other {
                    cluster: other,
                    tsn: payload.first().copied(),
                })
            }
        };
        finish(r, "ZDO frame")?;
        Ok(message)
    }

    /// Encodes the ZDO payload.
    pub fn encode(&self) -> Result<Vec<u8>, ZdoError> {
        let mut out = Vec::new();
        match self {
            ZdoMessage::ActiveEndpointsRequest(req) => {
                out.push(req.tsn);
                put_u16_le(&mut out, req.node.get());
            }
            ZdoMessage::SimpleDescriptorRequest(req) => {
                out.push(req.tsn);
                put_u16_le(&mut out, req.node.get());
                out.push(req.endpoint.get());
            }
            ZdoMessage::DeviceAnnounce(annce) => {
                out.push(annce.tsn);
                put_u16_le(&mut out, annce.node.get());
                out.extend_from_slice(&annce.eui64.to_le_bytes());
                out.push(annce.capability);
            }
            ZdoMessage::ActiveEndpointsResponse(rsp) => {
                out.push(rsp.tsn);
                out.push(rsp.status.0);
                put_u16_le(&mut out, rsp.node.get());
                let count = rsp
                    .endpoints
                    .len()
                    .checked_add(rsp.other_endpoints.len())
                    .and_then(|n| u8::try_from(n).ok())
                    .ok_or(ZdoError::TooMany("endpoint list"))?;
                out.push(count);
                out.extend(rsp.endpoints.iter().map(|ep| ep.get()));
                out.extend_from_slice(&rsp.other_endpoints);
            }
            ZdoMessage::SimpleDescriptorResponse(rsp) => {
                out.push(rsp.tsn);
                out.push(rsp.status.0);
                put_u16_le(&mut out, rsp.node.get());
                let mut body = Vec::new();
                if let Some(descriptor) = &rsp.descriptor {
                    descriptor.write(&mut body)?;
                }
                let len = u8::try_from(body.len()).map_err(|_| ZdoError::TooMany("descriptor"))?;
                out.push(len);
                out.extend_from_slice(&body);
            }
            ZdoMessage::Other { tsn, .. } => out.extend(tsn.iter()),
        }
        Ok(out)
    }
}
