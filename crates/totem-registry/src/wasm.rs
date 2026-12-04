//! WebAssembly binary magic, format, and strict allowlist import verification.
//!
//! Supports both WebAssembly Component Model binaries and core WebAssembly modules.
//! Default deny: an import passes only when `totem-wasm-host` links it
//! ([`HOST_LINKED_WIT_INTERFACES`] for components, [`HOST_LINKED_CORE_IMPORTS`] for core
//! modules), so an artifact that passes the gate can also instantiate. The unified
//! `totem:adapter/host` interface needs no declared capability here because the host checks
//! `manifest.sandbox` (egress hosts and secret bindings) through `EgressBroker` on every call.

use serde::{Deserialize, Serialize};
use totem_core::{EgressRule, SandboxCapability};
use wasmparser::{ComponentTypeRef, Encoding, Parser, Payload, TypeBounds};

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
    let mut depth: usize = 0;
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
                } else {
                    depth = depth.saturating_add(1);
                }
            }
            Payload::End(_) => {
                depth = depth.saturating_sub(1);
            }
            Payload::ImportSection(reader) if depth == 0 && format == Some(WasmBinaryFormat::CoreModule) => {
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
            Payload::ComponentImportSection(reader) if depth == 0 && format == Some(WasmBinaryFormat::Component) => {
                for import in reader {
                    let import = import.map_err(|e| {
                        RegistryError::WasmValidation(format!(
                            "invalid component import section entry: {e}"
                        ))
                    })?;
                    // Pure WIT type-equality aliases (e.g. `use types.{adapter-error, event-envelope}`)
                    // carry zero executable or resource authority.
                    if matches!(import.ty, ComponentTypeRef::Type(TypeBounds::Eq(_))) {
                        continue;
                    }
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

    verify_imports_against_allowlist(format, &imports, declared_sandbox)?;

    Ok(WasmInspection { format, imports })
}

/// The WIT interfaces `totem-wasm-host` links into every component, named without a version.
///
/// The host links nothing else, so a component importing any other interface could pass every
/// other gate and still never instantiate; the gate refuses it instead. Capabilities are not
/// checked here: the host checks `manifest.sandbox` on every `totem:adapter/host` call.
/// `totem-wasm-host`'s tests resolve one import of each against the real linker.
pub const HOST_LINKED_WIT_INTERFACES: &[&str] = &[
    "totem:adapter/host",
    "totem:adapter/types",
    "wasi:cli/environment",
    "wasi:cli/exit",
    "wasi:cli/stdin",
    "wasi:cli/stdout",
    "wasi:cli/stderr",
    "wasi:cli/terminal-input",
    "wasi:cli/terminal-output",
    "wasi:cli/terminal-stdin",
    "wasi:cli/terminal-stdout",
    "wasi:cli/terminal-stderr",
    "wasi:clocks/monotonic-clock",
    "wasi:io/error",
    "wasi:io/poll",
    "wasi:io/streams",
];

/// What a core-module host import needs declared in the manifest's sandbox.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CoreImportNeeds {
    /// Nothing: always allowed.
    Nothing,
    /// An egress rule other than `none`.
    Egress,
    /// A secret handle.
    Secret,
}

/// The functions `totem-wasm-host` links into a core module, and what each needs declared.
/// Any other core import is refused, for the same reason as [`HOST_LINKED_WIT_INTERFACES`].
pub const HOST_LINKED_CORE_IMPORTS: &[(&str, &str, CoreImportNeeds)] = &[
    ("totem_host", "bus_emit", CoreImportNeeds::Nothing),
    ("totem_host", "log", CoreImportNeeds::Nothing),
    ("totem_host", "http_fetch", CoreImportNeeds::Egress),
    ("totem_host", "hmac_sha256", CoreImportNeeds::Secret),
];

fn verify_imports_against_allowlist(
    format: WasmBinaryFormat,
    imports: &[WasmImport],
    sandbox: &[SandboxCapability],
) -> Result<(), RegistryError> {
    let has_egress = sandbox
        .iter()
        .any(|c| matches!(c, SandboxCapability::Egress(rule) if !matches!(rule, EgressRule::None)));
    let has_any_secret = sandbox
        .iter()
        .any(|c| matches!(c, SandboxCapability::Secret(_)));

    for imp in imports {
        let full = imp.display_name();
        match format {
            WasmBinaryFormat::Component => {
                let module_lc = imp.module.to_ascii_lowercase();
                if HOST_LINKED_WIT_INTERFACES
                    .iter()
                    .any(|iface| matches_wit_interface(&module_lc, iface))
                {
                    continue;
                }
            }
            WasmBinaryFormat::CoreModule => {
                let linked = HOST_LINKED_CORE_IMPORTS
                    .iter()
                    .find(|(module, name, _)| imp.module == *module && imp.name == *name);
                match linked.map(|(_, _, needs)| *needs) {
                    Some(CoreImportNeeds::Nothing) => continue,
                    Some(CoreImportNeeds::Egress) if has_egress => continue,
                    Some(CoreImportNeeds::Secret) if has_any_secret => continue,
                    Some(CoreImportNeeds::Egress) => {
                        return Err(RegistryError::UndeclaredWasmCapability {
                            import: full,
                            required_capability: "sandbox egress rule (local_only or host_pattern)"
                                .to_string(),
                        });
                    }
                    Some(CoreImportNeeds::Secret) => {
                        return Err(RegistryError::UndeclaredWasmCapability {
                            import: full,
                            required_capability: "sandbox secret handle".to_string(),
                        });
                    }
                    None => {}
                }
            }
        }

        // Default deny: the host links nothing else, so the artifact could not instantiate.
        return Err(RegistryError::ForbiddenWasmImport {
            import: full,
            reason: "the Totem host links no such import, so the artifact could never instantiate"
                .to_string(),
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
