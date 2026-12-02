//! Real OS serial port transport for the SmartLabs Insteon 2413S Serial PLM.
//!
//! The 2413S PLM speaks its binary `0x02`-framed protocol over an RS-232/USB serial link
//! configured as 19200 baud, 8 data bits, no parity, 1 stop bit, no flow control.
//! [`SerialPortTransport`] opens that device through [`tokio_serial`] and adapts the resulting
//! [`tokio_serial::SerialStream`] to the SDK's [`ByteTransport`] trait, so the existing
//! [`totem_adapter_sdk::SerialFrameClient`] / [`crate::InsteonPlmSession`] stack can drive real
//! hardware exactly as it drives the in-memory test channel.

use std::fmt;

use async_trait::async_trait;
use tokio_serial::{DataBits, FlowControl, Parity, SerialStream, StopBits};
use totem_adapter_sdk::{AsyncIoByteTransport, ByteTransport, SdkError, SdkResult};

/// Baud rate the SmartLabs Insteon 2413S Serial PLM expects (19200 8N1).
pub const DEFAULT_PLM_BAUD_RATE: u32 = 19_200;

/// Upper bound on an accepted serial device path.
///
/// Keeps the value handed to the OS bounded even when the configuration comes from an
/// untrusted source.
const MAX_SERIAL_PATH_BYTES: usize = 1024;

/// Serial line settings for an OS serial device.
///
/// Defaults match the Insteon 2413S PLM: 19200 baud, 8 data bits, no parity, 1 stop bit,
/// no flow control, and exclusive access requested on Unix.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SerialPortConfig {
    /// OS device path of the serial port.
    pub path: String,
    /// Line speed in bits per second.
    pub baud_rate: u32,
    /// Number of data bits per character.
    pub data_bits: DataBits,
    /// Parity checking mode.
    pub parity: Parity,
    /// Number of stop bits per character.
    pub stop_bits: StopBits,
    /// Flow control mode.
    pub flow_control: FlowControl,
    /// Whether exclusive access is requested for the device on Unix platforms.
    ///
    /// Exclusive access keeps a second process from opening the same PLM and interleaving
    /// bytes with ours; the flag is ignored on platforms that have no equivalent.
    pub exclusive: bool,
}

impl SerialPortConfig {
    /// Creates a 19200 8N1, no-flow-control configuration for `path`.
    pub fn new(path: impl Into<String>) -> Self {
        Self {
            path: path.into(),
            baud_rate: DEFAULT_PLM_BAUD_RATE,
            data_bits: DataBits::Eight,
            parity: Parity::None,
            stop_bits: StopBits::One,
            flow_control: FlowControl::None,
            exclusive: cfg!(unix),
        }
    }

    /// Sets the line speed in bits per second.
    #[must_use]
    pub fn with_baud_rate(mut self, baud_rate: u32) -> Self {
        self.baud_rate = baud_rate;
        self
    }

    /// Sets the number of data bits per character.
    #[must_use]
    pub fn with_data_bits(mut self, data_bits: DataBits) -> Self {
        self.data_bits = data_bits;
        self
    }

    /// Sets the parity checking mode.
    #[must_use]
    pub fn with_parity(mut self, parity: Parity) -> Self {
        self.parity = parity;
        self
    }

    /// Sets the number of stop bits per character.
    #[must_use]
    pub fn with_stop_bits(mut self, stop_bits: StopBits) -> Self {
        self.stop_bits = stop_bits;
        self
    }

    /// Sets the flow control mode.
    #[must_use]
    pub fn with_flow_control(mut self, flow_control: FlowControl) -> Self {
        self.flow_control = flow_control;
        self
    }

    /// Sets whether exclusive access is requested for the device.
    #[must_use]
    pub fn with_exclusive(mut self, exclusive: bool) -> Self {
        self.exclusive = exclusive;
        self
    }

    /// Checks that the settings can be handed to the OS as a serial device.
    ///
    /// Rejects an empty or whitespace-only path, a path containing a NUL byte or other
    /// control characters, an over-long path, and a zero baud rate. The path itself is not
    /// echoed in the error so a misconfiguration cannot leak a device name into logs twice.
    ///
    /// The shape of the path is also constrained so a configuration mistake can never point
    /// the PLM transport at a system node that is not a serial line:
    ///
    /// - On Unix the path must be absolute and live under `/dev/`, must not contain `..`
    ///   components, and must not name a forbidden non-serial node (`/dev/console`,
    ///   `/dev/tty`, `/dev/ptmx`, `/dev/null`, `/dev/zero`, `/dev/random`, `/dev/urandom`) or
    ///   anything under `/dev/pts/`.
    /// - On Windows the path must be `COM<digits>` or `\\.\COM<digits>`.
    pub fn validate(&self) -> SdkResult<()> {
        if self.path.trim().is_empty() {
            return Err(SdkError::Protocol("serial port path is empty".to_string()));
        }
        if self.path.len() > MAX_SERIAL_PATH_BYTES {
            return Err(SdkError::Protocol(format!(
                "serial port path exceeds {MAX_SERIAL_PATH_BYTES} bytes"
            )));
        }
        if self.path.as_bytes().contains(&0) {
            return Err(SdkError::Protocol(
                "serial port path contains a NUL byte".to_string(),
            ));
        }
        if self.path.chars().any(char::is_control) {
            return Err(SdkError::Protocol(
                "serial port path contains control characters".to_string(),
            ));
        }
        if self.baud_rate == 0 {
            return Err(SdkError::Protocol(
                "serial port baud rate must be greater than zero".to_string(),
            ));
        }

        // H8: a serial path must be an absolute device node, never a relative path that would
        // resolve against the process working directory.
        #[cfg(unix)]
        {
            use std::path::{Component, Path};

            let path = Path::new(&self.path);
            if !path.is_absolute() || !self.path.starts_with("/dev/") {
                return Err(SdkError::Protocol(
                    "serial port path must be an absolute path under /dev/".to_string(),
                ));
            }
            if path
                .components()
                .any(|component| matches!(component, Component::ParentDir))
            {
                return Err(SdkError::Protocol(
                    "serial port path must not contain '..' components".to_string(),
                ));
            }
            // System nodes that exist next to serial devices but are not serial lines; opening
            // them either floods the transport with binary junk or consumes console input.
            const FORBIDDEN_DEVICE_NODES: &[&str] = &[
                "/dev/console",
                "/dev/tty",
                "/dev/ptmx",
                "/dev/null",
                "/dev/zero",
                "/dev/random",
                "/dev/urandom",
            ];
            if FORBIDDEN_DEVICE_NODES.contains(&self.path.as_str())
                || self.path.starts_with("/dev/pts/")
            {
                return Err(SdkError::Protocol(
                    "serial port path names a non-serial system device".to_string(),
                ));
            }
        }

        #[cfg(windows)]
        {
            let stripped = self.path.strip_prefix(r"\\.\").unwrap_or(&self.path);
            let valid = stripped.strip_prefix("COM").is_some_and(|digits| {
                !digits.is_empty() && digits.bytes().all(|byte| byte.is_ascii_digit())
            });
            if !valid {
                return Err(SdkError::Protocol(
                    "serial port path must be COM<digits> or \\\\.\\COM<digits>".to_string(),
                ));
            }
        }

        Ok(())
    }
}

/// An open OS serial port adapted to the SDK's [`ByteTransport`] trait.
pub struct SerialPortTransport {
    transport: AsyncIoByteTransport<SerialStream>,
    config: SerialPortConfig,
}

impl fmt::Debug for SerialPortTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SerialPortTransport")
            .field("path", &self.config.path)
            .field("baud_rate", &self.config.baud_rate)
            .field("data_bits", &self.config.data_bits)
            .field("parity", &self.config.parity)
            .field("stop_bits", &self.config.stop_bits)
            .field("flow_control", &self.config.flow_control)
            .field("exclusive", &self.config.exclusive)
            .finish_non_exhaustive()
    }
}

impl SerialPortTransport {
    /// Opens `path` at `baud_rate` with the 8N1, no-flow-control defaults.
    ///
    /// An invalid path or baud rate yields [`SdkError::Protocol`]; a device that cannot be
    /// opened (missing node, busy device, unsupported settings) yields [`SdkError::Io`].
    pub fn open(path: impl AsRef<str>, baud_rate: u32) -> SdkResult<Self> {
        let config = SerialPortConfig::new(path.as_ref()).with_baud_rate(baud_rate);
        Self::open_config(&config)
    }

    /// Opens a SmartLabs Insteon 2413S Serial PLM at [`DEFAULT_PLM_BAUD_RATE`] (19200 8N1).
    pub fn open_plm(path: impl AsRef<str>) -> SdkResult<Self> {
        Self::open(path, DEFAULT_PLM_BAUD_RATE)
    }

    /// Opens the serial device described by `config`.
    ///
    /// Returns [`SdkError::Protocol`] when called outside a Tokio runtime or when `config`
    /// does not describe a serial device, and [`SdkError::Io`] when the device node cannot be
    /// inspected or opened.
    pub fn open_config(config: &SerialPortConfig) -> SdkResult<Self> {
        config.validate()?;

        // M6: `SerialStream::open` registers the device with the current Tokio reactor and
        // panics when no runtime is active. Report that as a Protocol error instead.
        tokio::runtime::Handle::try_current().map_err(|_| {
            SdkError::Protocol("SerialPortTransport requires an active Tokio runtime".to_string())
        })?;

        // H8: refuse regular files, directories, FIFOs and sockets before handing the path to
        // the serial layer, which would otherwise happily "open" a plain file.
        #[cfg(unix)]
        check_is_char_device(&config.path)?;

        let builder = tokio_serial::new(config.path.as_str(), config.baud_rate)
            .data_bits(config.data_bits)
            .parity(config.parity)
            .stop_bits(config.stop_bits)
            .flow_control(config.flow_control);

        // Exclusive access is applied while opening so no other process can attach to the
        // PLM between `open` and the first byte we read.
        #[cfg(unix)]
        let builder = builder.exclusive(config.exclusive);

        // `set_exclusive` needs a mutable handle on Unix; the port is not shared yet.
        #[cfg_attr(not(unix), allow(unused_mut))]
        let mut stream = SerialStream::open(&builder).map_err(map_serial_error)?;

        // Re-assert the requested exclusivity on the opened stream so a caller asking for it
        // learns immediately when the platform refuses the request.
        #[cfg(unix)]
        stream
            .set_exclusive(config.exclusive)
            .map_err(map_serial_error)?;

        Ok(Self {
            transport: AsyncIoByteTransport::new(stream),
            config: config.clone(),
        })
    }

    /// Returns the settings this transport was opened with.
    pub fn config(&self) -> &SerialPortConfig {
        &self.config
    }
}

#[async_trait]
impl ByteTransport for SerialPortTransport {
    async fn read(&self, buf: &mut [u8]) -> SdkResult<usize> {
        self.transport.read(buf).await
    }

    async fn write_all(&self, data: &[u8]) -> SdkResult<()> {
        self.transport.write_all(data).await
    }

    async fn flush(&self) -> SdkResult<()> {
        self.transport.flush().await
    }
}

/// Checks that `path` resolves to a character device before it is handed to the serial layer.
///
/// A serial port is always a character device; a regular file, directory, FIFO or socket at the
/// configured path is a configuration mistake and must not be treated as a serial line. A
/// missing node is reported as [`SdkError::Io`] so callers can tell "no such device" from
/// "wrong kind of device".
#[cfg(unix)]
fn check_is_char_device(path: &str) -> SdkResult<()> {
    use std::os::unix::fs::FileTypeExt;

    let metadata = std::fs::metadata(path).map_err(SdkError::Io)?;
    if !metadata.file_type().is_char_device() {
        return Err(SdkError::Protocol(
            "serial path is not a character device".to_string(),
        ));
    }
    Ok(())
}

/// Maps a `tokio_serial` failure onto the SDK's I/O error, preserving the underlying kind.
fn map_serial_error(err: tokio_serial::Error) -> SdkError {
    SdkError::Io(std::io::Error::from(err))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plm_defaults_are_19200_8n1_with_no_flow_control() {
        let config = SerialPortConfig::new("/dev/ttyUSB0");

        assert_eq!(config.path, "/dev/ttyUSB0");
        assert_eq!(config.baud_rate, DEFAULT_PLM_BAUD_RATE);
        assert_eq!(config.data_bits, DataBits::Eight);
        assert_eq!(config.parity, Parity::None);
        assert_eq!(config.stop_bits, StopBits::One);
        assert_eq!(config.flow_control, FlowControl::None);
        assert_eq!(config.exclusive, cfg!(unix));
        assert!(config.validate().is_ok());
    }

    #[test]
    fn builder_methods_replace_single_settings_only() {
        let config = SerialPortConfig::new("/dev/ttyS0")
            .with_baud_rate(9_600)
            .with_data_bits(DataBits::Seven)
            .with_parity(Parity::Even)
            .with_stop_bits(StopBits::Two)
            .with_flow_control(FlowControl::Hardware)
            .with_exclusive(false);

        assert_eq!(config.baud_rate, 9_600);
        assert_eq!(config.data_bits, DataBits::Seven);
        assert_eq!(config.parity, Parity::Even);
        assert_eq!(config.stop_bits, StopBits::Two);
        assert_eq!(config.flow_control, FlowControl::Hardware);
        assert!(!config.exclusive);
        assert!(config.validate().is_ok());
    }

    #[test]
    fn validation_rejects_empty_and_whitespace_paths() {
        for path in ["", " ", "\t", "  \n "] {
            let err = SerialPortConfig::new(path).validate().unwrap_err();
            assert!(
                matches!(err, SdkError::Protocol(_)),
                "expected protocol error for path {path:?}, got {err:?}"
            );
        }
    }

    #[test]
    fn validation_rejects_nul_bytes_and_control_characters() {
        let nul = SerialPortConfig::new("/dev/ttyUSB\0").validate().unwrap_err();
        assert!(matches!(nul, SdkError::Protocol(_)));

        let control = SerialPortConfig::new("/dev/tty\u{7}USB").validate().unwrap_err();
        assert!(matches!(control, SdkError::Protocol(_)));
    }

    #[test]
    fn validation_rejects_zero_baud_rate() {
        let err = SerialPortConfig::new("/dev/ttyUSB0")
            .with_baud_rate(0)
            .validate()
            .unwrap_err();
        assert!(matches!(err, SdkError::Protocol(_)));
    }

    #[test]
    fn validation_rejects_over_long_paths() {
        let err = SerialPortConfig::new("/dev/".to_string() + &"x".repeat(MAX_SERIAL_PATH_BYTES))
            .validate()
            .unwrap_err();
        assert!(matches!(err, SdkError::Protocol(_)));
    }

    #[cfg(unix)]
    #[test]
    fn validation_rejects_non_device_relative_and_traversing_paths() {
        for path in [
            // Relative paths resolve against the process working directory.
            "ttyUSB0",
            "dev/ttyUSB0",
            "./ttyUSB0",
            // Parent traversal escapes /dev.
            "/dev/../etc/passwd",
            "/dev/tty/../../etc/passwd",
            // System nodes that are not serial lines.
            "/dev/console",
            "/dev/tty",
            "/dev/ptmx",
            "/dev/pts/0",
            "/dev/pts/12",
            "/dev/null",
            "/dev/zero",
            "/dev/random",
            "/dev/urandom",
            // Outside /dev entirely.
            "/tmp/ttyUSB0",
        ] {
            let err = SerialPortConfig::new(path).validate().unwrap_err();
            assert!(
                matches!(err, SdkError::Protocol(_)),
                "expected protocol error for path {path:?}, got {err:?}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn validation_accepts_usb_and_callout_serial_device_paths() {
        for path in [
            "/dev/ttyUSB0",
            "/dev/ttyUSB12",
            "/dev/ttyACM0",
            "/dev/ttyS0",
            "/dev/cu.usbserial-0001",
            "/dev/cu.SLAB_USBtoUART",
            "/dev/serial/by-id/usb-FTDI_FT232R_USB_UART_A50285BI-if00-port0",
        ] {
            assert!(
                SerialPortConfig::new(path).validate().is_ok(),
                "expected serial path {path:?} to be accepted"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn character_device_check_rejects_regular_files_directories_and_missing_nodes() {
        use std::path::PathBuf;

        let dir: PathBuf =
            std::env::temp_dir().join(format!("totem-insteon-serial-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("temporary directory should be creatable");
        let file = dir.join("regular-file");
        std::fs::write(&file, b"not a serial port").expect("temporary file should be writable");
        let dir_str = dir.to_string_lossy().into_owned();
        let file_str = file.to_string_lossy().into_owned();

        // A regular file must be rejected as "wrong kind of device".
        let err = check_is_char_device(&file_str).unwrap_err();
        assert!(matches!(err, SdkError::Protocol(_)), "unexpected: {err:?}");

        // A directory must be rejected as "wrong kind of device".
        let err = check_is_char_device(&dir_str).unwrap_err();
        assert!(matches!(err, SdkError::Protocol(_)), "unexpected: {err:?}");

        // A missing node is reported as an I/O error, not a protocol error.
        let missing = dir.join("missing-device");
        let err = check_is_char_device(&missing.to_string_lossy()).unwrap_err();
        assert!(matches!(err, SdkError::Io(_)), "unexpected: {err:?}");

        // A genuine character device passes the file-type check itself; whether a given node is
        // an acceptable *serial* line is a separate policy decision made by `validate()`.
        if std::fs::metadata("/dev/null").is_ok() {
            assert!(check_is_char_device("/dev/null").is_ok());
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn opening_outside_a_tokio_runtime_returns_a_protocol_error() {
        // Regular `#[test]`: no reactor is running, so the transport must fail cleanly instead
        // of panicking inside `SerialStream::open`.
        let err = SerialPortTransport::open("/dev/ttyUSB0", DEFAULT_PLM_BAUD_RATE)
            .expect_err("opening a serial port outside a Tokio runtime must fail");
        match err {
            SdkError::Protocol(message) => {
                assert!(
                    message.contains("Tokio runtime"),
                    "unexpected message: {message}"
                );
            }
            other => panic!("expected a protocol error, got {other:?}"),
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn opening_a_non_char_device_path_returns_a_protocol_error() {
        // `/tmp` exists but is a directory outside /dev: rejected before any open(2).
        let err = SerialPortTransport::open("/tmp", DEFAULT_PLM_BAUD_RATE)
            .expect_err("a directory must never open as a serial port");
        assert!(matches!(err, SdkError::Protocol(_)), "unexpected: {err:?}");

        // `/dev/console` is a character device but not a PLM serial line.
        let err = SerialPortTransport::open("/dev/console", DEFAULT_PLM_BAUD_RATE)
            .expect_err("a non-serial system node must never open as a serial port");
        assert!(matches!(err, SdkError::Protocol(_)), "unexpected: {err:?}");
    }

    #[tokio::test]
    async fn opening_a_missing_device_returns_an_io_error() {
        let err = SerialPortTransport::open("/dev/totem-nonexistent-serial-port-xyz", 19_200)
            .expect_err("a nonexistent serial device must not open");
        assert!(matches!(err, SdkError::Io(_)), "unexpected error: {err:?}");
    }

    #[tokio::test]
    async fn opening_plm_on_a_missing_device_returns_an_io_error() {
        let err = SerialPortTransport::open_plm("/dev/totem-nonexistent-serial-port-xyz")
            .expect_err("a nonexistent serial device must not open");
        assert!(matches!(err, SdkError::Io(_)), "unexpected error: {err:?}");
    }

    #[test]
    fn opening_an_invalid_config_fails_before_touching_the_device() {
        let config = SerialPortConfig::new("   ");
        let err = SerialPortTransport::open_config(&config).unwrap_err();
        assert!(matches!(err, SdkError::Protocol(_)));

        let config = SerialPortConfig::new("/dev/ttyUSB0").with_baud_rate(0);
        let err = SerialPortTransport::open_config(&config).unwrap_err();
        assert!(matches!(err, SdkError::Protocol(_)));
    }
}
