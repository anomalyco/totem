//! Pluggable advertisement sources for the passive Bluetooth Low Energy sensor Adapter.
//!
//! This Adapter decodes advertisements; it does not scan for them. Anything that can say "I
//! saw this packet from this address" is a source, and every source is one implementation of
//! [`BleAdvertisementSource`]. Three shapes ship here:
//!
//! - [`ChannelSource`], an in-process channel a host fills from its own scanner (a local HCI or
//!   D-Bus scanner, a `bluepy`-style helper, a test). The host owns the radio, the permissions
//!   and the buffering; this crate only decodes.
//! - [`advertisement_from_json`], the pure conversion from one `ble.advertisement@1` bus payload
//!   to a [`RawAdvertisement`]. The shell subscribes to that schema so an ESPHome Bluetooth
//!   Proxy bridge, or any other Adapter that publishes advertisements, becomes a source without
//!   this crate knowing anything about it.
//!
//! # Why a source trait rather than a radio
//!
//! A passive decoder is useful with or without a radio. Making the radio the Adapter's own
//! responsibility would tie it to one host, one permission model and one Bluetooth stack, and
//! would make every test need hardware. The trait keeps the decode path identical whatever the
//! source is, which is exactly what the pure core needs in order to be testable at all.

use async_trait::async_trait;
use serde_json::Value;
use tokio::sync::{mpsc, Mutex};

use totem_adapter_sdk::{SdkError, SdkResult};

use crate::adv::RawAdvertisement;
use crate::pure_codec::advertisement_from_bus_payload;
use crate::schemas::BleAdvertisementPayload;

/// Default number of advertisements a [`ChannelSource`] buffers before a send blocks.
pub const DEFAULT_CHANNEL_CAPACITY: usize = 256;
/// Largest channel capacity a host may ask for.
pub const MAX_CHANNEL_CAPACITY: usize = 4096;

/// A source of raw Bluetooth Low Energy advertisements.
///
/// `next` resolves to `None` when the source is finished; the shell then stops that feed and
/// keeps any other feed running. An implementation must be cheap to call concurrently from one
/// task and must never block indefinitely without honouring the Adapter's shutdown, which the
/// shell signals by dropping the future.
#[async_trait]
pub trait BleAdvertisementSource: Send + Sync + 'static {
    /// Waits for the next advertisement, or `None` when the source has ended.
    async fn next(&self) -> Option<RawAdvertisement>;
}

/// An in-process advertisement source backed by a bounded channel.
pub struct ChannelSource {
    receiver: Mutex<mpsc::Receiver<RawAdvertisement>>,
}

impl ChannelSource {
    /// Builds a channel source and the sender that fills it.
    ///
    /// # Errors
    ///
    /// [`SdkError::Protocol`] for a capacity of zero or above [`MAX_CHANNEL_CAPACITY`].
    pub fn new(capacity: usize) -> SdkResult<(Self, AdvertisementSender)> {
        if capacity == 0 || capacity > MAX_CHANNEL_CAPACITY {
            return Err(SdkError::Protocol(format!(
                "BLE channel capacity {capacity} must be within 1..={MAX_CHANNEL_CAPACITY}"
            )));
        }
        let (sender, receiver) = mpsc::channel(capacity);
        Ok((
            Self {
                receiver: Mutex::new(receiver),
            },
            AdvertisementSender { sender },
        ))
    }
}

#[async_trait]
impl BleAdvertisementSource for ChannelSource {
    async fn next(&self) -> Option<RawAdvertisement> {
        let mut guard = self.receiver.lock().await;
        guard.recv().await
    }
}

/// The sending half of a [`ChannelSource`].
///
/// Dropping every sender closes the channel, which ends the feed.
#[derive(Clone)]
pub struct AdvertisementSender {
    sender: mpsc::Sender<RawAdvertisement>,
}

impl AdvertisementSender {
    /// Queues one advertisement, waiting for room when the channel is full.
    ///
    /// # Errors
    ///
    /// [`SdkError::Disconnected`] when the receiving side has gone.
    pub async fn send(&self, advertisement: RawAdvertisement) -> SdkResult<()> {
        self.sender.send(advertisement).await.map_err(|_| {
            SdkError::Disconnected("the BLE advertisement channel is closed".to_string())
        })
    }

    /// Queues one advertisement without waiting.
    ///
    /// # Errors
    ///
    /// [`SdkError::Disconnected`] when the channel is closed and [`SdkError::Timeout`] when it
    /// is full.
    pub fn try_send(&self, advertisement: RawAdvertisement) -> SdkResult<()> {
        self.sender
            .try_send(advertisement)
            .map_err(|err| match err {
                mpsc::error::TrySendError::Full(_) => {
                    SdkError::Timeout("the BLE advertisement channel is full".to_string())
                }
                mpsc::error::TrySendError::Closed(_) => {
                    SdkError::Disconnected("the BLE advertisement channel is closed".to_string())
                }
            })
    }
}

/// Rebuilds one advertisement from a `ble.advertisement@1` bus payload.
///
/// Returns `None` for a payload that is not a valid advertisement, so the shell can drop it
/// without knowing anything about the wire format. The conversion itself is the pure
/// [`advertisement_from_bus_payload`]; this function only performs the JSON deserialisation.
pub fn advertisement_from_json(payload: &Value) -> Option<RawAdvertisement> {
    let typed: BleAdvertisementPayload = serde_json::from_value(payload.clone()).ok()?;
    advertisement_from_bus_payload(&typed)
}
