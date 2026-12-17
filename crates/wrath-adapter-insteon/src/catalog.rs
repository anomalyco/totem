//! Rebuildable identity cache. Paths and live state always come from the current run.

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};
use tokio::io::AsyncReadExt;

use crate::{DeviceCategory, DiscoveredDeviceInfo, InsteonAddress};

const VERSION: u32 = 1;
// Even a full ALDB fits comfortably in one MiB.
const MAX_CATALOG_BYTES: u64 = 1024 * 1024;
static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);

#[derive(Serialize, Deserialize)]
struct Catalog {
    version: u32,
    modem: String,
    devices: BTreeMap<String, CachedDevice>,
}

pub(crate) type Identities = BTreeMap<InsteonAddress, CachedDevice>;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct CachedDevice {
    pub devcat: u8,
    pub subcat: u8,
    pub firmware: u8,
}

impl CachedDevice {
    pub fn metadata(self) -> (u8, u8, u8) {
        (self.devcat, self.subcat, self.firmware)
    }
}

impl From<&DiscoveredDeviceInfo> for CachedDevice {
    fn from(device: &DiscoveredDeviceInfo) -> Self {
        Self {
            devcat: device.devcat,
            subcat: device.subcat,
            firmware: device.firmware,
        }
    }
}

async fn read(path: &Path, modem: InsteonAddress) -> io::Result<Identities> {
    let invalid = |reason| io::Error::new(io::ErrorKind::InvalidData, reason);
    let file = tokio::fs::File::open(path).await?;
    let mut bytes = Vec::new();
    file.take(MAX_CATALOG_BYTES + 1)
        .read_to_end(&mut bytes)
        .await?;
    if bytes.len() as u64 > MAX_CATALOG_BYTES {
        return Err(invalid("catalog exceeds size limit"));
    }
    let catalog: Catalog = serde_json::from_slice(&bytes)?;
    if catalog.version != VERSION {
        return Err(invalid("unsupported catalog version"));
    }
    if catalog.modem != modem.to_string() {
        return Err(invalid("catalog belongs to a different modem"));
    }
    catalog
        .devices
        .into_iter()
        .map(|(key, device)| {
            let address: InsteonAddress =
                key.parse().map_err(|_| invalid("invalid device address"))?;
            if key != address.to_string() || DeviceCategory::from_devcat(device.devcat).is_none() {
                return Err(invalid("invalid device identity"));
            }
            Ok((address, device))
        })
        .collect()
}

pub(crate) async fn load(path: &Path, modem: InsteonAddress) -> Option<Identities> {
    match read(path, modem).await {
        Ok(devices) => Some(devices),
        Err(error) => {
            tracing::warn!(%error, "Insteon catalog unavailable, discovering devices");
            None
        }
    }
}

pub(crate) async fn save_if_changed(
    path: &Path,
    modem: InsteonAddress,
    previous: Option<&Identities>,
    devices: &[DiscoveredDeviceInfo],
) {
    let identities: Identities = devices.iter().map(|d| (d.address, d.into())).collect();
    if previous == Some(&identities) {
        return;
    }
    let path = path.to_owned();
    let result = tokio::task::spawn_blocking(move || {
        let catalog = Catalog {
            version: VERSION,
            modem: modem.to_string(),
            devices: identities
                .into_iter()
                .map(|(addr, id)| (addr.to_string(), id))
                .collect(),
        };
        write_atomic(&path, &serde_json::to_vec(&catalog)?)
    })
    .await;
    if let Err(error) = result.map_err(io::Error::other).flatten() {
        tracing::warn!(%error, "could not save Insteon catalog");
    }
}

fn write_atomic(path: &Path, bytes: &[u8]) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let seq = TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    let tmp = path.with_file_name(format!(".insteon-catalog.{}.{seq}.tmp", std::process::id()));
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let mut file = options.open(&tmp)?;
    let result = (|| {
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp, path)
    })();
    if result.is_err() {
        let _ = fs::remove_file(tmp);
    }
    result
}
