//! The serial ports the hub can see, offered when a form asks for one (an Insteon modem).
//!
//! [`is_serial_port_name`] is the pure rule; [`list`] reads `/dev` (and the stable
//! `/dev/serial/by-id` names on Linux) and keeps what it accepts.

/// `true` for a `/dev` entry name that is a USB or board serial port a modem shows up as.
///
/// Built-in virtual consoles (`ttyS0`...) and macOS's Bluetooth and debug ports are left
/// out, so the list holds what a person plugged in.
pub fn is_serial_port_name(name: &str) -> bool {
    const LINUX: &[&str] = &["ttyUSB", "ttyACM", "ttyAMA"];
    const MACOS: &[&str] = &["cu.usbserial", "cu.usbmodem", "cu.SLAB_USBtoUART", "cu.wchusbserial"];
    let digits_after = |prefix: &str| {
        name.strip_prefix(prefix)
            .is_some_and(|rest| !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit()))
    };
    LINUX.iter().any(|prefix| digits_after(prefix))
        || MACOS.iter().any(|prefix| name.starts_with(prefix) && name.len() > prefix.len())
}

/// Serial ports on this computer, sorted, stable names first.
pub fn list() -> Vec<String> {
    let mut ports = Vec::new();
    if let Ok(entries) = std::fs::read_dir("/dev/serial/by-id") {
        for entry in entries.flatten() {
            ports.push(entry.path().to_string_lossy().into_owned());
        }
    }
    ports.sort();
    let mut plain = Vec::new();
    if let Ok(entries) = std::fs::read_dir("/dev") {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if is_serial_port_name(&name) {
                plain.push(format!("/dev/{name}"));
            }
        }
    }
    plain.sort();
    ports.extend(plain);
    ports
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_plugged_in_serial_ports_are_offered() {
        for name in ["ttyUSB0", "ttyACM12", "ttyAMA0", "cu.usbserial-A1B2", "cu.usbmodem14101"] {
            assert!(is_serial_port_name(name), "{name}");
        }
        for name in ["ttyS0", "tty", "ttyUSB", "ttyUSBx", "cu.Bluetooth-Incoming-Port", "cu.debug-console", "null"] {
            assert!(!is_serial_port_name(name), "{name}");
        }
    }
}
