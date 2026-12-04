//! Passing the registry gate means the host can link the artifact.
//!
//! Every import `totem-registry` accepts ([`HOST_LINKED_WIT_INTERFACES`] for components,
//! [`HOST_LINKED_CORE_IMPORTS`] for core modules) is resolved here against the host's real
//! linker. If the gate ever allows an import the host does not link, an artifact could pass
//! verification and still fail to instantiate; this test fails first.

use totem_registry::{HOST_LINKED_CORE_IMPORTS, HOST_LINKED_WIT_INTERFACES};
use totem_wasm_host::WasmRuntime;

/// A component that imports `interface` and needs one real item from it, so the import only
/// resolves when the host links that interface. (An instance import that needs nothing
/// resolves against any linker, so it would prove nothing.)
fn probe(interface: &str) -> String {
    const STREAMS: &str = r#"(import "wasi:io/streams@0.2.0" (instance $s (export "input-stream" (type (sub resource))) (export "output-stream" (type (sub resource))))) (alias export $s "input-stream" (type $in)) (alias export $s "output-stream" (type $out))"#;
    const TERMINALS: &str = r#"(import "wasi:cli/terminal-input@0.2.0" (instance $ti (export "terminal-input" (type (sub resource))))) (alias export $ti "terminal-input" (type $tin)) (import "wasi:cli/terminal-output@0.2.0" (instance $to (export "terminal-output" (type (sub resource))))) (alias export $to "terminal-output" (type $tout))"#;
    let body = match interface {
        "totem:adapter/host" => r#"(import "totem:adapter/host@0.1.0" (instance (type $l (enum "trace" "debug" "info" "warn" "error")) (export "log-level" (type $ll (eq $l))) (export "log" (func (param "level" $ll) (param "message" string)))))"#.to_string(),
        // Only value types: an import of it needs no implementation from any host.
        "totem:adapter/types" => r#"(import "totem:adapter/types@0.1.0" (instance (type $l (enum "trace" "debug" "info" "warn" "error")) (export "log-level" (type (eq $l)))))"#.to_string(),
        "wasi:cli/environment" => r#"(import "wasi:cli/environment@0.2.0" (instance (export "get-arguments" (func (result (list string))))))"#.to_string(),
        "wasi:cli/exit" => r#"(import "wasi:cli/exit@0.2.0" (instance (export "exit" (func (param "status" (result))))))"#.to_string(),
        "wasi:cli/stdin" => format!(r#"{STREAMS} (import "wasi:cli/stdin@0.2.0" (instance (alias outer 1 $in (type $t)) (export "get-stdin" (func (result (own $t))))))"#),
        "wasi:cli/stdout" => format!(r#"{STREAMS} (import "wasi:cli/stdout@0.2.0" (instance (alias outer 1 $out (type $t)) (export "get-stdout" (func (result (own $t))))))"#),
        "wasi:cli/stderr" => format!(r#"{STREAMS} (import "wasi:cli/stderr@0.2.0" (instance (alias outer 1 $out (type $t)) (export "get-stderr" (func (result (own $t))))))"#),
        "wasi:cli/terminal-input" => r#"(import "wasi:cli/terminal-input@0.2.0" (instance (export "terminal-input" (type (sub resource)))))"#.to_string(),
        "wasi:cli/terminal-output" => r#"(import "wasi:cli/terminal-output@0.2.0" (instance (export "terminal-output" (type (sub resource)))))"#.to_string(),
        "wasi:cli/terminal-stdin" => format!(r#"{TERMINALS} (import "wasi:cli/terminal-stdin@0.2.0" (instance (alias outer 1 $tin (type $t)) (export "get-terminal-stdin" (func (result (option (own $t)))))))"#),
        "wasi:cli/terminal-stdout" => format!(r#"{TERMINALS} (import "wasi:cli/terminal-stdout@0.2.0" (instance (alias outer 1 $tout (type $t)) (export "get-terminal-stdout" (func (result (option (own $t)))))))"#),
        "wasi:cli/terminal-stderr" => format!(r#"{TERMINALS} (import "wasi:cli/terminal-stderr@0.2.0" (instance (alias outer 1 $tout (type $t)) (export "get-terminal-stderr" (func (result (option (own $t)))))))"#),
        "wasi:clocks/monotonic-clock" => r#"(import "wasi:clocks/monotonic-clock@0.2.0" (instance (export "now" (func (result u64)))))"#.to_string(),
        "wasi:io/error" => r#"(import "wasi:io/error@0.2.0" (instance (export "error" (type (sub resource)))))"#.to_string(),
        "wasi:io/poll" => r#"(import "wasi:io/poll@0.2.0" (instance (export "pollable" (type (sub resource)))))"#.to_string(),
        "wasi:io/streams" => STREAMS.to_string(),
        // Interfaces the host must NOT link, for the negative check below.
        "wasi:clocks/wall-clock" => r#"(import "wasi:clocks/wall-clock@0.2.0" (instance (export "now" (func (result u64)))))"#.to_string(),
        "wasi:random/random" => r#"(import "wasi:random/random@0.2.0" (instance (export "get-random-u64" (func (result u64)))))"#.to_string(),
        "wasi:filesystem/preopens" => r#"(import "wasi:filesystem/preopens@0.2.0" (instance (export "descriptor" (type (sub resource)))))"#.to_string(),
        other => panic!("add a probe for {other} to this test"),
    };
    format!("(component {body})")
}

/// The signature the host gives each core import, in WAT.
fn core_signature(name: &str) -> &'static str {
    match name {
        "bus_emit" => "(param i32 i32 i32 i32 i32 i32) (result i32)",
        "http_fetch" | "hmac_sha256" => "(param i32 i32 i32 i32) (result i32)",
        "log" => "(param i32 i32 i32)",
        other => panic!("add the host's signature for core import {other} to this test"),
    }
}

#[test]
fn every_interface_the_gate_accepts_resolves_against_the_host_linker() {
    let runtime = WasmRuntime::new().expect("engine");
    let mut unlinked = Vec::new();
    for interface in HOST_LINKED_WIT_INTERFACES {
        let compiled = runtime
            .compile_component(probe(interface).as_bytes())
            .expect("probe compiles");
        if let Err(err) = runtime.check_links(&compiled) {
            unlinked.push(format!("{interface}: {err}"));
        }
    }
    assert!(
        unlinked.is_empty(),
        "the registry accepts interfaces the host never links:\n{}",
        unlinked.join("\n")
    );
}

#[test]
fn every_core_import_the_gate_accepts_resolves_against_the_host_linker() {
    let runtime = WasmRuntime::new().expect("engine");
    let mut unlinked = Vec::new();
    for (module, name, _) in HOST_LINKED_CORE_IMPORTS {
        let wat = format!(
            "(module (import \"{module}\" \"{name}\" (func {})) (memory (export \"memory\") 1))",
            core_signature(name)
        );
        let compiled = runtime
            .compile_core_module(wat.as_bytes())
            .expect("module compiles");
        if let Err(err) = runtime.check_links(&compiled) {
            unlinked.push(format!("{module}::{name}: {err}"));
        }
    }
    assert!(
        unlinked.is_empty(),
        "the registry accepts core imports the host never links:\n{}",
        unlinked.join("\n")
    );
}

#[test]
fn the_link_check_refuses_what_the_host_does_not_link() {
    let runtime = WasmRuntime::new().expect("engine");
    for interface in [
        "wasi:clocks/wall-clock",
        "wasi:random/random",
        "wasi:filesystem/preopens",
    ] {
        let compiled = runtime
            .compile_component(probe(interface).as_bytes())
            .expect("probe compiles");
        assert!(
            runtime.check_links(&compiled).is_err(),
            "{interface} resolved"
        );
    }
    let wat = "(module (import \"wasi_snapshot_preview1\" \"clock_time_get\" (func (param i32 i64 i32) (result i32))))";
    let compiled = runtime
        .compile_core_module(wat.as_bytes())
        .expect("module compiles");
    assert!(
        runtime.check_links(&compiled).is_err(),
        "a WASI preview 1 import resolved"
    );
}
