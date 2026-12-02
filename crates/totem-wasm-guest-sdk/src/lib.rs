//! `totem-wasm-guest-sdk`: the guest SDK for sandboxed WebAssembly Totem Adapters.
//!
//! A sandboxed Adapter is a WebAssembly component implementing the
//! `totem:adapter@0.1.0` world described in `wit/totem-adapter.wit`. This crate
//! gives the Adapter author three things and nothing else:
//!
//! - Typed Totem vocabulary — [`EventEnvelope`], [`EmitRequest`], [`HttpRequest`],
//!   [`HttpResponse`], [`HmacSignRequest`], [`AdapterError`], [`LogLevel`] — so no
//!   generated binding type ever appears in Adapter code.
//! - Capability-gated host imports in [`host`]: Events are emitted through the
//!   Adapter's own context, HTTP goes through the Capability-Gated Egress Broker,
//!   and HMAC signing happens host-side so raw secret material never enters
//!   Adapter memory. There is no ambient filesystem, socket or environment access.
//! - [`GuestAdapter`] plus [`export_adapter!`], which wires an implementation to
//!   the world's `init` and `on-event` exports.
//!
//! The generated bindings live in [`wit`] and are an implementation detail; the
//! crate re-exports `wit-bindgen` through `__private` so guest crates do not have
//! to depend on it directly.
//!
//! # Example
//!
//! ```no_run
//! use serde::{Deserialize, Serialize};
//! use totem_wasm_guest_sdk::{
//!     export_adapter, host, AdapterResult, EventEnvelope, GuestAdapter,
//! };
//!
//! #[derive(Debug, Deserialize)]
//! struct ClockTick {
//!     tick: u64,
//! }
//!
//! #[derive(Debug, Serialize)]
//! struct Ticked {
//!     tick: u64,
//! }
//!
//! #[derive(Default)]
//! struct ClockAdapter;
//!
//! impl GuestAdapter for ClockAdapter {
//!     fn on_event(&mut self, event: EventEnvelope) -> AdapterResult<()> {
//!         let tick: ClockTick = event.payload()?;
//!         host::log_debug("clock tick received");
//!         host::emit_json(
//!             "/adapters/clock/clock",
//!             "clock.ticked@1",
//!             &Ticked { tick: tick.tick },
//!             Some(&event.id),
//!         )?;
//!         Ok(())
//!     }
//! }
//!
//! export_adapter!(ClockAdapter);
//! ```
//!
//! # Vocabulary
//!
//! An **Adapter** owns one or more **Things** and publishes **Events** about them
//! on **Paths** that carry a versioned **Schema**. The host decides which Events
//! reach the Adapter through **Routes**, and only under the **Grants** it holds —
//! there is no ambient authority to widen at runtime.

#![deny(missing_docs)]
#![deny(unsafe_code)]

// The generated bindings name this crate by path, which is also how guest crates
// see it; the alias keeps `$crate`-independent paths inside `wit` resolvable.
extern crate self as totem_wasm_guest_sdk;

pub mod adapter;
mod convert;
pub mod host;
pub mod types;

pub use adapter::GuestAdapter;
pub use types::{
    AdapterError, AdapterResult, EmitRequest, EventEnvelope, HmacSignRequest, HttpHeader,
    HttpRequest, HttpResponse, LogLevel,
};

/// Generated Rust bindings for the `totem:adapter@0.1.0` world.
///
/// Guest Adapters do not normally name these types: use the SDK's own types and
/// [`export_adapter!`] instead. The module is public because the export macro
/// expands to paths under it.
#[doc(hidden)]
#[allow(unsafe_code)]
#[allow(clippy::all, dead_code, missing_docs)]
pub mod wit {
    wit_bindgen::generate!({
        path: "../../wit",
        world: "adapter",
        pub_export_macro: true,
        export_macro_name: "__export_wit_adapter",
        default_bindings_module: "totem_wasm_guest_sdk::wit",
        runtime_path: "totem_wasm_guest_sdk::__private::wit_bindgen",
    });
}

/// Support items referenced by [`export_adapter!`]; not public API.
#[doc(hidden)]
pub mod __private {
    /// The `wit-bindgen` crate and its runtime surface, re-exported so guest
    /// crates never depend on `wit-bindgen` directly.
    pub mod wit_bindgen {
        pub use ::wit_bindgen::*;
        pub use ::wit_bindgen::rt::*;
    }

    pub use crate::adapter::{adapter_init, adapter_on_event};

    use crate::types::AdapterError;

    /// Convert an SDK error into the WIT record returned across the boundary.
    pub fn to_wit_error(error: AdapterError) -> crate::wit::totem::adapter::types::AdapterError {
        error.into()
    }
}

/// Export a [`GuestAdapter`] implementation as the `totem:adapter@0.1.0` world.
///
/// The macro creates a private bridge type, keeps the single Adapter instance in
/// a `static Mutex<Option<T>>`, and implements the WIT `Guest` trait for the
/// bridge. The SDK's own bridge logic contains zero `unsafe` code (lock poisoning
/// and re-entrant calls become [`AdapterError`]s with codes
/// `adapter_state_poisoned` and `adapter_reentered`, never panics); note that
/// `wit-bindgen`'s generated Component Model FFI export shims expand `unsafe`, so
/// guest crates with `#![deny(unsafe_code)]` should place `#[allow(unsafe_code)]`
/// on the `export_adapter!` invocation.
///
/// Adapter types are instantiated with [`Default`] by `init`, and lazily on the
/// first `on-event` if `init` never ran. Because the instance lives in a `static`,
/// the Adapter type must be `Send`.
///
/// ```no_run
/// use totem_wasm_guest_sdk::{export_adapter, AdapterResult, EventEnvelope, GuestAdapter};
///
/// #[derive(Default)]
/// struct DemoAdapter;
///
/// impl GuestAdapter for DemoAdapter {
///     fn on_event(&mut self, _event: EventEnvelope) -> AdapterResult<()> {
///         Ok(())
///     }
/// }
///
/// export_adapter!(DemoAdapter);
/// ```
#[macro_export]
macro_rules! export_adapter {
    ($adapter_ty:ty) => {
        const _: () = {
            #[doc(hidden)]
            struct __TotemGuestAdapterBridge;

            #[doc(hidden)]
            static __TOTEM_GUEST_ADAPTER: ::std::sync::Mutex<::core::option::Option<$adapter_ty>> =
                ::std::sync::Mutex::new(::core::option::Option::None);

            impl $crate::wit::Guest for __TotemGuestAdapterBridge {
                fn init() -> ::core::result::Result<(), $crate::wit::AdapterError> {
                    $crate::__private::adapter_init(&__TOTEM_GUEST_ADAPTER)
                        .map_err($crate::__private::to_wit_error)
                }

                fn on_event(
                    event: $crate::wit::EventEnvelope,
                ) -> ::core::result::Result<(), $crate::wit::AdapterError> {
                    $crate::__private::adapter_on_event(
                        &__TOTEM_GUEST_ADAPTER,
                        ::core::convert::From::from(event),
                    )
                    .map_err($crate::__private::to_wit_error)
                }
            }

            $crate::wit::__export_wit_adapter!(
                __TotemGuestAdapterBridge with_types_in $crate::wit
            );
        };
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct ExportedAdapter {
        events: usize,
    }

    impl GuestAdapter for ExportedAdapter {
        fn on_event(&mut self, _event: EventEnvelope) -> AdapterResult<()> {
            self.events += 1;
            Ok(())
        }
    }

    // Compile-time proof that the macro wires a plain Adapter to the world. The
    // generated Component Model shims need `unsafe`, so the lint is relaxed for
    // this module only; the SDK itself is `#![deny(unsafe_code)]`.
    #[allow(unsafe_code)]
    mod exported {
        use super::ExportedAdapter;

        totem_wasm_guest_sdk::export_adapter!(ExportedAdapter);
    }

    #[test]
    fn public_api_is_reachable_from_the_crate_root() {
        let _: AdapterError = AdapterError::new("code", "message");
        let _: AdapterResult<()> = Ok(());
        let _: LogLevel = LogLevel::Info;
        let _: HttpHeader = HttpHeader::new("authorization", "Bearer secret://token");
        let _ = HttpRequest::get("https://example.test");
        let _ = HttpResponse {
            status: 200,
            headers: Vec::new(),
            body: Vec::new(),
        };
        let _ = EmitRequest::new("/adapters/demo/x", "reading@1", "{}");
        let _ = HmacSignRequest::new("secret://key", "example.test", Vec::new());
        let event = EventEnvelope {
            id: "evt".to_string(),
            thing_id: "thing".to_string(),
            path: "/adapters/demo/x".to_string(),
            schema: "reading@1".to_string(),
            timestamp: "2026-01-01T00:00:00Z".to_string(),
            payload_json: "{}".to_string(),
            trace_id: "trace".to_string(),
            caused_by: None,
            emitter: "demo".to_string(),
        };
        assert!(ExportedAdapter::default().on_event(event).is_ok());
    }

    #[test]
    fn wit_world_exports_are_generated() {
        // The world's guest trait and records exist with the expected shapes.
        let error: wit::AdapterError = AdapterError::new("denied", "no grant").into();
        assert_eq!(error.code, "denied");
        assert_eq!(error.message, "no grant");
    }
}
