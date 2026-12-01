//! WebAssembly binary magic, format, and strict allowlist import verification.
//!
//! Supports both WebAssembly Component Model binaries and core WebAssembly modules.
//! Enforces zero ambient authority with a default-deny **allowlist**: only explicitly
//! permitted `totem:*` and safe non-FS/non-socket WASI imports are allowed, and
//! capability-sensitive imports (egress, hardware, secrets) must match declared
//! `SandboxCapability` entries in the adapter manifest.

use serde::{Deserialize, Serialize};
use totem_core::{EgressRule, SandboxCapability, SecretMode};
use wasmparser::{Encoding, Parser, Payload};

use crate::error::RegistryError;

/// Standard WebAssembly binary magic header (`\0asm`).
pub const WASM_MAGIC: [u8; 4] = [0x00, 0x61, 0x73, 0x6d];

/// Detected WebAssembly binary format.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WasmBinaryFormat {
    CoreModule,
    Component,
}

/// Single import declared inside a WebAssembly module or component.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WasmImport {
    /// Module name (core WASM) or interface/package namespace (component model).
    pub module: String,
    /// Imported symbol name (core WASM) or empty for top-level component interface imports.
    pub name: String,
}

impl WasmImport {
    pub fn display_name(&self) -> String {
        if self.name.is_empty() {
            self.module.clone()
        } else {
            format!("{}::{}", self.module, self.name)
        }
    }
}

/// Summary produced by inspecting a WebAssembly adapter binary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WasmInspection {
    pub format: WasmBinaryFormat,
    pub imports: Vec<WasmImport>,
}

/// Validates WASM binary magic, parses sections with `wasmparser`, extracts imports,
/// and enforces strict allowlist and capability alignment against `declared_sandbox`.
pub fn inspect_and_verify_wasm(
    bytes: &[u8],
    declared_sandbox: &[SandboxCapability],
) -> Result<WasmInspection, RegistryError> {
    if bytes.len() < 8 {
        return Err(RegistryError::WasmValidation(
            "binary is shorter than the 8-byte WebAssembly header".to_string(),
        ));
    }
    if bytes[..4] != WASM_MAGIC {
        return Err(RegistryError::WasmValidation(
            "invalid WebAssembly magic header (expected \\0asm)".to_string(),
        ));
    }

    let mut format: Option<WasmBinaryFormat> = None;
    let mut imports = Vec::new();
    let parser = Parser::new(0);

    for payload in parser.parse_all(bytes) {
        let payload = payload.map_err(|e| {
            RegistryError::WasmValidation(format!("malformed WebAssembly binary: {e}"))
        })?;
        match payload {
            Payload::Version { encoding, .. } => {
                if format.is_none() {
                    format = Some(match encoding {
                        Encoding::Component => WasmBinaryFormat::Component,
                        Encoding::Module => WasmBinaryFormat::CoreModule,
                    });
                }
            }
            Payload::ImportSection(reader) => {
                for import in reader {
                    let import = import.map_err(|e| {
                        RegistryError::WasmValidation(format!("invalid import section entry: {e}"))
                    })?;
                    imports.push(WasmImport {
                        module: import.module.to_string(),
                        name: import.name.to_string(),
                    });
                }
            }
            Payload::ComponentImportSection(reader) => {
                for import in reader {
                    let import = import.map_err(|e| {
                        RegistryError::WasmValidation(format!(
                            "invalid component import section entry: {e}"
                        ))
                    })?;
                    imports.push(WasmImport {
                        module: import.name.0.to_string(),
                        name: String::new(),
                    });
                }
            }
            _ => {}
        }
    }

    let format = format.ok_or_else(|| {
        RegistryError::WasmValidation("missing WebAssembly version header".to_string())
    })?;

    verify_imports_against_allowlist(&imports, declared_sandbox)?;

    Ok(WasmInspection { format, imports })
}

fn verify_imports_against_allowlist(
    imports: &[WasmImport],
    sandbox: &[SandboxCapability],
) -> Result<(), RegistryError> {
    let has_egress = sandbox
        .iter()
        .any(|c| matches!(c, SandboxCapability::Egress(rule) if !matches!(rule, EgressRule::None)));
    let has_hardware = sandbox
        .iter()
        .any(|c| matches!(c, SandboxCapability::Hardware(_)));
    let has_any_secret = sandbox
        .iter()
        .any(|c| matches!(c, SandboxCapability::Secret(_)));
    let has_direct_secret = sandbox
        .iter()
        .any(|c| matches!(c, SandboxCapability::Secret(SecretMode::DirectLocalOnly { .. })));

    for imp in imports {
        let module_lc = imp.module.to_ascii_lowercase();
        let name_lc = imp.name.to_ascii_lowercase();
        let full = imp.display_name();

        // 1. Unconditionally allowed pure Totem bus & non-FS/non-socket WASI imports.
        if is_always_allowed_import(&module_lc, &name_lc) {
            continue;
        }

        // 2. Capability-gated allowlist: network / HTTP egress.
        if is_egress_allowlisted_import(&module_lc, &name_lc) {
            if !has_egress {
                return Err(RegistryError::UndeclaredWasmCapability {
                    import: full,
                    required_capability: "sandbox egress rule (local_only or host_pattern)"
                        .to_string(),
                });
            }
            continue;
        }

        // 3. Capability-gated allowlist: hardware handles.
        if is_hardware_allowlisted_import(&module_lc, &name_lc) {
            if !has_hardware {
                return Err(RegistryError::UndeclaredWasmCapability {
                    import: full,
                    required_capability: "sandbox hardware handle".to_string(),
                });
            }
            continue;
        }

        // 4. Capability-gated allowlist: direct local-only secrets.
        if is_direct_secret_allowlisted_import(&module_lc, &name_lc) {
            if !has_direct_secret {
                return Err(RegistryError::UndeclaredWasmCapability {
                    import: full,
                    required_capability: "sandbox secret (direct_local_only)".to_string(),
                });
            }
            continue;
        }

        // 5. Capability-gated allowlist: opaque secret handles.
        if is_secret_allowlisted_import(&module_lc, &name_lc) {
            if !has_any_secret {
                return Err(RegistryError::UndeclaredWasmCapability {
                    import: full,
                    required_capability: "sandbox secret handle".to_string(),
                });
            }
            continue;
        }

        // 6. Default deny: any import outside the explicit allowlist is rejected.
        return Err(RegistryError::ForbiddenWasmImport {
            import: full,
            reason: "import is not permitted by the sandboxed WASM import allowlist".to_string(),
        });
    }

    Ok(())
}

fn matches_wit_interface(module_lc: &str, base: &str) -> bool {
    module_lc == base
        || module_lc
            .strip_prefix(base)
            .is_some_and(|rest| rest.starts_with('@'))
}

fn is_always_allowed_import(module: &str, name: &str) -> bool {
    const SAFE_WIT_INTERFACES: &[&str] = &[
        // Totem core adapter bus interfaces
        "totem:adapter/bus",
        "totem:adapter/events",
        "totem:adapter/types",
        "totem:adapter/logging",
        "totem:adapter/clock",
        // Safe WASI Preview 2 non-FS, non-socket, non-env interfaces
        "wasi:clocks/wall-clock",
        "wasi:clocks/monotonic-clock",
        "wasi:random/random",
        "wasi:random/insecure",
        "wasi:random/insecure-seed",
        "wasi:io/poll",
        "wasi:io/streams",
        "wasi:io/error",
        "wasi:logging/logging",
    ];

    if SAFE_WIT_INTERFACES
        .iter()
        .any(|iface| matches_wit_interface(module, iface))
    {
        return true;
    }

    if module == "totem" {
        return matches!(
            name,
            "emit_event" | "subscribe" | "ack_event" | "request" | "log" | "now_ms"
        );
    }

    // Only safe, non-FS, non-env, non-socket WASI Preview 1 functions on `wasi_snapshot_preview1`.
    // Legacy `wasi_unstable` is intentionally excluded from the allowlist.
    if module == "wasi_snapshot_preview1" {
        return matches!(
            name,
            "clock_res_get"
                | "clock_time_get"
                | "random_get"
                | "sched_yield"
                | "poll_oneoff"
                | "fd_write"
                | "fd_close"
                | "proc_exit"
                | "args_get"
                | "args_sizes_get"
        );
    }

    false
}

fn is_egress_allowlisted_import(module: &str, name: &str) -> bool {
    const EGRESS_WIT_INTERFACES: &[&str] = &[
        "wasi:http/outgoing-handler",
        "wasi:http/types",
        "totem:adapter/egress",
        "totem:adapter/http",
        "totem:adapter/net",
    ];
    EGRESS_WIT_INTERFACES
        .iter()
        .any(|iface| matches_wit_interface(module, iface))
        || (module == "totem" && (name.starts_with("http_") || name.starts_with("egress_")))
}

fn is_hardware_allowlisted_import(module: &str, name: &str) -> bool {
    const HARDWARE_WIT_INTERFACES: &[&str] = &[
        "totem:adapter/hardware",
        "totem:adapter/usb",
        "totem:adapter/ble",
        "totem:adapter/serial",
        "totem:adapter/radio",
    ];
    HARDWARE_WIT_INTERFACES
        .iter()
        .any(|iface| matches_wit_interface(module, iface))
        || (module == "totem" && name.starts_with("hardware_"))
}

fn is_direct_secret_allowlisted_import(module: &str, name: &str) -> bool {
    const DIRECT_SECRET_WIT_INTERFACES: &[&str] = &[
        "totem:adapter/direct-secret",
        "totem:adapter/direct-secrets",
    ];
    DIRECT_SECRET_WIT_INTERFACES
        .iter()
        .any(|iface| matches_wit_interface(module, iface))
        || (module == "totem" && name.starts_with("direct_secret_"))
}

fn is_secret_allowlisted_import(module: &str, name: &str) -> bool {
    const SECRET_WIT_INTERFACES: &[&str] = &[
        "totem:adapter/secret",
        "totem:adapter/secrets",
        "totem:adapter/secret-handle",
    ];
    SECRET_WIT_INTERFACES
        .iter()
        .any(|iface| matches_wit_interface(module, iface))
        || (module == "totem" && name.starts_with("secret_"))
}
