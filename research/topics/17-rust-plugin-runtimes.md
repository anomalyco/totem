# Rust plugin runtimes: what the evidence shows

## Summary

- Per call: a native dylib about 1.7 ns, core wasm 27 ns, a component 670 ns, and a local out-of-process call 11 to 100 microseconds. Isolation costs about three orders of magnitude for wasm and four to five for a separate process [11][38][39][40].
- Wasmtime plus the Component Model is the only in-process stack here with a language-neutral, typed, versioned contract (WIT); WASI 0.3.0 added native async on 2026-06-11, and Wasmtime 51.0.0 is the latest release I verified [1][2][10].
- The Component Model is still a Phase 1 Community Group proposal in late 2026. Production use is real; formal standardisation is not [8][9].
- Extism is a pragmatic bytes-in/bytes-out plugin ABI with host SDKs for more than a dozen languages, not the Component Model; it copies through a host-owned kernel and publishes throughput, not per-call latency [27][29][31].
- abi_stable and stabby dylibs are fast but not a safe plugin boundary: abi_stable excludes unloading, and a real product pins the exact compiler and feature set [32][37].

## How it works

### The four families

| Family | Examples | Published per-call cost | Isolation unit | Reload story |
| --- | --- | --- | --- | --- |
| Native dylib | abi_stable, stabby | 1.7 ns host to library [11] | None; same address space | Library cannot be unloaded [32] |
| Core wasm | Wasmtime module, Extism | 27 ns [11]; about 6.7 ns per 8-byte word copied [29] | Linear memory and `Store` [13] | New instance |
| Component | Wasmtime component, Zed extension | 670 ns; about 50% lower with async concurrency off (maintainer estimate) [11] | Instance plus typed ABI [6] | New instance |
| Out of process | JSON-RPC, gRPC, Cap'n Proto | 20 microseconds stdio [40], 98 microseconds gRPC [38], 11 microseconds Cap'n Proto [39] | OS process | Restart process |

Numbers come from different machines, dates and harnesses: useful for orders of magnitude, not for comparing runtimes within 20%.

### Wasmtime and the Component Model

A WebAssembly component is a core module plus a typed interface [7]. The interface is written in WIT, which defines only contracts: interfaces and worlds, not behaviour [7]. The host resolves a component's imports at instantiation, so the set of imports is the set of capabilities the host must supply [7]. WASI is the standard set of those imports [3]. Wasmtime is the implementation embedded by Zed, Spin, wasmCloud, Lapce and Extism's Rust runtime [15][22][24][28][42]; release 51.0.0 is dated 2026-11-20 [10].

The Canonical ABI makes cross-language calls work. It maps each WIT type to core wasm values: scalars directly, strings and lists through linear memory, resources as handles [6]. That is where the cost lives: aggregate arguments copy into the callee's memory and results copy back, and a component call has more setup than a core-module call, including a call context and resource tables [11].

WASI 0.3 moved async into the Component Model: `async func`, `stream<T>` and `future<T>` are now Canonical ABI primitives, and `wasi:io` is gone [1][5]. In WASI 0.2 each component had its own event loop, so a component in the middle of a chain could not forward wake-ups and composed streaming did not really work; 0.3 puts one event loop in the host and makes the runtime propagate completion across component boundaries [4]. WASI 0.3.0 shipped on 2026-06-11 and 0.3.1 on 2026-08-11, and patches now follow a two-month train. Wasmtime 46 was the first release to implement the final specification; 0.2, stable since January 2024, is superseded but still runs [1][2][3].

The Component Model is listed under Phase 1 (feature proposal) in the WebAssembly proposals repository, not Phase 5 (standardised) [9], and the component-model repository describes the current WASI releases as developer previews kept stable for production use outside the browser to collect feedback [8]. It is shipping and used, but not a W3C standard [8][9].

Call overhead has been measured in public. An August 2026 microbenchmark on the Wasmtime Zulip, using functions that add two arguments, reported 1.69 ns for a Rust dylib call, 26.9 ns for a Wasmtime core-module call, and 670 ns for a component call [11]. Wasmtime maintainers replied that the numbers were close to theirs, that the component cost was higher than it should be, that disabling the new async concurrency support speeds up component calls by about 50%, and that an optimisation had just landed; the cost is mostly on the host-to-wasm boundary, not wasm-to-wasm or wasm-to-host [11]. Those are not Totem numbers; benchmark before quoting them.

Wasmtime's 1.0 performance article reports instantiating `SpiderMonkey.wasm` dropping from about 2 ms to 5 microseconds, a 400x improvement, using copy-on-write heaps and pre-initialisation [12]. A 32-bit linear memory with no declared maximum reserves 8 GiB of virtual address space (2 GiB guard, 4 GiB memory, 2 GiB guard) while touching only one 64 KiB page at the start [13]. That is address space, not resident memory. A `Store` is the unit of isolation and is single-threaded; wasm objects cannot cross stores [13]. Envoy runs one execution instance per worker thread, each with its own linear memory, which never shrinks until the instance is destroyed [21].

A late-2024 Wasmtime issue reports a process at 2 MB RSS before loading a module and 22 MB after `Module::new`, attributed by maintainers to the Cranelift compilation path and its Rayon thread pool; disabling parallel compilation reduced it [14]. That is compile-time, not per-instance, memory. I found no published RSS-per-adapter figure; Totem should measure its own.

Hot reload is therefore building a new instance, not patching the old one. That is cheap in the best case but not free: wasmCloud 2.6 added warm instance pooling to reuse instances and cut per-invocation latency [26]. State in the old store is lost unless the adapter can rebuild it from events or a retained schema.

### Extism

Extism is an embeddable plugin framework rather than a runtime of its own [27]. It ships host SDKs for more than a dozen languages and PDKs that plugin authors compile into their wasm, and its ABI is deliberately simple: named exports take bytes and return bytes, with host functions and a host-owned kernel shared-memory region for data transfer [27]. It adds persistent module-scope variables, HTTP without WASI, limiters, timers and simpler host-function linking [27]. The Rust runtime embeds Wasmtime; release 1.41.0 uses Wasmtime 49 [28].

Extism is not the Component Model and does not try to be: an open Extism issue tracks a WASI preview 2 runtime without the Component Model [31]. There is no WIT, typed world or language-neutral interface description [31]: the contract is the byte protocol plus whatever serialisation the plugin and host agree on. That makes it easy to embed and hard to type-check.

Its published performance is about copying, not calling [29]. Dylibso's benchmark of a reflect plugin that round-trips a payload through the host function reports 21.958 ms for 6.25 MiB four ways, or 284 MiB/s; echo is 911 MiB/s and consume is 1.57 GiB/s, with about 6.7 ns per 8-byte kernel operation [29]. A maintainer estimates a host-function call at just a few nanoseconds, with the caveat that data volume dominates [30]. A no-op Extism plugin call latency is not published, so I cannot compare it directly with the 670 ns component figure. That is unverified.

### abi_stable and stabby dylibs

Rust has no stable ABI, so a dylib built by one compiler is not guaranteed to load into a host built by another [34]. abi_stable and stabby both define a stable subset and check compatibility at load time.

abi_stable provides a StableAbi derive, FFI-safe trait objects, prefix types for extensible vtables, and a load-time layout check that allows semver-compatible changes [32]. Its documentation lists a plugin system without unloading as a use case [32]. Version 0.11.3 was published on 2023-10-12; it had 91 direct dependents at the time of checking [33]. The licence is MIT or Apache-2.0 [33].

stabby takes a different approach: compact sum types, a stabby macro, and an ABI that is stable across compiler versions [34]. It is maintained by ZettaScale Labs, version 72.1.16 (2026-07-20), with 22 direct dependents, under EPL-2.0 or Apache-2.0 [34][35]. Its README carries a warning that, on Rust 1.78 and later, trait-object vtables are kept in a global lock-free set that is leaked, grows with the number of type and trait-set pairs, and uses linear lookup [34]. That matters when loading many small adapters.

The strongest real-world evidence for the dylib approach is also the strongest argument against it. Eclipse Zenoh's plugin compatibility record carries the Rust version, the Zenoh version and the exact feature set, and the check rejects any mismatch [37]. In practice every plugin must be built with the same compiler and feature set as the host [37]. That is workable for a vendor and hostile for a public adapter ecosystem.

Hot reload has the same shape. hot-lib-reloader reloads functions from a dylib into a running process, but its own documentation warns that changing a function signature or a shared type's layout leads to a crash, and that generic functions cannot be reloaded [36]. It is a development tool, not a sandbox. Zed's extension post says the team rejected shared libraries precisely because a bug in a third-party parser could crash the editor [15].

### Out of process

An out-of-process adapter trades the call cost for a hard boundary.

gRPC is HTTP/2 plus protobuf [38]. A 2026 tonic benchmark on macOS arm64, with a 1 KiB payload, reports p50 98 microseconds and p99 122 to 152 microseconds for a generated unary call; a hand-rolled h2 path with gRPC framing is p50 about 73 microseconds, so 25 to 28 microseconds of the cost is tonic's unary path [38].

Cap'n Proto is a binary encoding with an RPC layer that supports promise pipelining, so a chain of dependent calls can be sent as one round trip [41]. A November 2026 comparison on Linux aarch64 reports a small greet call over loopback TCP at p50 10.9 microseconds for the C++ implementation and 19.6 microseconds for the Rust capnp-rpc crate, against 9.0 microseconds for the same call in the comparison's own runtime [39]. Cap'n Proto is roughly an order of magnitude cheaper per call than gRPC [38][39], at the cost of a much smaller ecosystem and a schema language that is not WIT.

JSON-RPC over stdio is the pattern MCP uses: JSON messages over a pipe [40]. An August 2026 MCP transport benchmark, 400 calls per size on an Apple M4, reports 1 KiB round trips at p50 20 microseconds and p99 121 microseconds over stdio, versus p50 117 microseconds and p99 395 microseconds over HTTP keep-alive; cold start is 31 to 37 ms for both because a Node process has to boot [40]. At 256 KiB the transports converge within 9%, because both are then dominated by moving bytes through the kernel [40].

Restart is the hot-reload cost: 31 to 37 ms for a Node process [40], against 5 microseconds for a wasm instance in Wasmtime's benchmark [12]. Isolation is straightforward: a segfault kills the child, a hung call can be killed, and the supervisor restarts it. The cost is lifecycle: the child has its own memory, startup time and state, and every call pays serialisation plus a syscall. That is irrelevant at one event per second and fatal at 100 kHz.

### Products and what they chose

| Product | Runtime and contract | Evidence of scale or cost |
| --- | --- | --- |
| Zed | Wasmtime components; WIT API; extensions compiled to `wasm32-wasip2`; API version recorded in the manifest [15][16][17] | Chose wasm so a bad extension cannot crash the editor; 67 language extensions by April 2024 [15] |
| Envoy / proxy-wasm | proxy-wasm ABI v0.2.1; V8, WAMR or Wasmtime; one VM per worker thread [19][21] | CPU-bound extensions expected under 2x slower than native; higher memory because of many VMs [20]; crash counter and reload backoff [21] |
| Fermyon Spin | Wasmtime 48; WASI 0.3 final; components; HTTP middleware chain [22] | Millisecond cold-start claim [23] |
| wasmCloud | wash-runtime wraps Wasmtime; native host plugins and runtime component plugins; WASI P2 built in [24] | v2.0 in March 2026 [25]; 2.6 added warm instance pooling and per-component DNS allowlists [26] |
| Lapce | WASI Volts loaded by wasmtime, JSON-RPC plugin protocol [42] | The host opens an ambient directory in the plugin's WASI context [42] |
| Typst | wasmi interpreter; wasm plugins since 0.8 (2023-09-13); 32-bit shared library; byte-buffer functions [43][44][46] | Plugins are pure and have no filesystem or network access [43] |
| Helix | No plugin system in official releases [45] | Extensibility is built-in features plus LSP [45] |

Zed's design is closest to Totem's needs. Extensions are Rust compiled to `wasm32-wasip2`, packaged with Tree-sitter grammars, and loaded as a Wasmtime Component with host bindings generated from WIT [16]. The host builds a WASI context from the manifest and exposes `process:exec`, `download_file` and `npm:install` capabilities with command, host, path and package patterns that a user can narrow or remove [18]. The manifest also carries `wasm_api_version`, and the host selects the matching WIT version at load time [16].

Envoy shows the operational side: created, active, crashed and memory_size counters, per-plugin memory, one instance per worker, and reload only under `FAIL_RELOAD` with backoff [21]. The 2019 proxy-wasm design note lists the drawbacks plainly: higher memory from many VMs, payload copying, CPU-bound extensions under 2x slower than native, and a 10 to 20 MB runtime in the binary as of 2019 [20]. I found no published crash-rate numbers; Envoy exposes only a counter [21]. Crash rates are unverified.

wasmCloud is the interesting middle case because it runs both native and wasm host extensions [24]. Its runtime is a Rust crate around Wasmtime, with WASI P2 built in, and host plugins can be native Rust at build time or WebAssembly components deployed at runtime [24]. That is the tension Totem will face, and wasmCloud keeps both behind a host-plugin interface rather than claiming they are identical. Its v2 announcement states the security model: components start from zero access, with no file I/O, network or system calls unless granted through WASI interfaces [25].

Typst is the runtime counterpoint: it uses the wasmi interpreter and kept it deliberately, because moving to a JIT runtime would have reduced portability and security and added a large third-party dependency [46].

Helix is the counter-example. Its homepage says there is currently no plugin system [45]. The editor survives on built-ins and LSP, but the missing plugin API has an ecosystem cost.

## What it means for Totem

Adapters are a contract, not a runtime. All four families can carry the same event contract, with very different guarantees. Totem should define the adapter contract once and let the runtime vary. That is the only way principle 1, no privileged path for built-ins, survives contact with hardware adapters that need USB, BLE or a radio, none of which appear in the WASI 0.3 worlds [1].

Stacking maps to host-side instantiation. A component's imports are resolved by the host at instantiation [7], so a parent cannot load an arbitrary child unless the host exposes a loader. That is a feature: the supervisor instantiates the tree, injects only the child's granted imports, and refuses a child asking for more than its parent holds. Principle 2 and the grant model end up enforced by the linker.

Things are not runtime units. A Hue bridge adapter with 50 bulbs is one adapter and 50 things. If each thing were a wasm instance, a thousand things would reserve 8 TiB of virtual address space at the default reservation [13]; the actual work is one adapter holding 50 paths and schemas. Principle 6 says generalise to things; it does not say instantiate per thing.

The event bus is outside the sandbox. An adapter cannot emit an event without a host call or a return value [7]. At 670 ns per component call [11], one call per event caps a single adapter at roughly 1.5 million events/s in theory, and 100,000 events/s would spend about 6.7% of a core just crossing the boundary. That is fine for a home and wrong for an IMU. Batch 64 to 256 events per call, and keep high-rate streams out of band as handles, as Totem's primitives draft proposes.

Push and pull both reduce to host calls: a poller turns a clock tick into a fetch, in wasm with a clock import and an async task, in the host with a normal task. The flow sees the same events either way, so principle 5 holds. A flow should compile to routes plus a transform, not to a chain of wasm calls: the flow engine is an adapter, and routing should not pay 670 ns per edge [11].

Grants become link-time capabilities. A wasm adapter has no ambient authority: it can only call the imports the host linked [7][25], so an adapter not granted `wasi:filesystem` cannot link it. That is stronger than a runtime check, and Zed's capability config shows it is usable by normal users [18]. The corollary: every host function is a grant surface, so HTTP, secrets, storage and the event bus need explicit, narrow interfaces.

Crash isolation is a restart policy, not a guarantee. A wasm trap is contained, but the instance's state is gone [13][21]. Envoy's crashed counter and `FAIL_RELOAD` backoff are the right shape [21]. Emit `adapter.crashed` with the trap, keep the grants, restart with backoff, and surface repeated crashes. A dylib gives no such boundary; a segfault takes the core with it [15].

Hot reload is instance replacement. Because `Store` is the isolation unit and holds all wasm objects until deallocation [13], the clean swap is: instantiate a new store and component, point the routes at it, drain the old one, drop it. State must be rebuilt from retained schemas or replayed events. That is a product decision, not a runtime detail.

## Design implications

1. Define `totem:adapter@1` as a WIT world, not a Rust trait. Put the event envelope, request and confirmation, thing description and schema advertisement in WIT, version the package by major, and generate bindings for Rust, TypeScript and Python. Every runtime then implements the same contract, and the API is schema-first as principle 11 asks [7].

2. Run third-party adapters as Wasmtime components, one `Store` per adapter tree. Share one `Engine`, precompile to `cwasm`, enable the pooling allocator, and cap linear memory with a `ResourceLimiter`. This keeps the isolation unit aligned with the stacking unit and avoids per-thing instances [13].

3. Allow native built-ins only behind the same manifest and contract. A built-in that needs a radio or USB may execute natively, but it must speak the same WIT world, declare the same grants and emit the same events. No core-internal APIs and no private back door. If that is impossible, the adapter belongs in a separate process, not in the core.

4. Batch at the boundary. Pass events to wasm in frames of 64 to 256, not one host call per event. At 670 ns per call [11], a batch of 128 cuts the per-event cost to about 5 ns, which is the difference between fine for telemetry and fine for audio.

5. Make a trap a first-class event. Drop the store, emit `adapter.crashed` with the trap and the adapter path, restart from the manifest with backoff, and recover last values from retained schemas where they exist. Copy Envoy's operational model, including a crash counter per adapter [21].

6. Do not expose dylib loading to users. No abi_stable or stabby plugin API in v1. If a native escape hatch is needed, make it a child process speaking the out-of-process protocol, where a crash is contained and the ABI is a wire format rather than a compiler version [32][37].

7. Use JSON-RPC over stdio for out-of-process adapters. It costs about 20 microseconds p50 per 1 KiB call, is debuggable with ordinary tools, and matches the MCP ecosystem around it [40]. Use gRPC only for cross-machine federation, where 98 microseconds is noise next to network latency [38]. Cap'n Proto is a later optimisation if a profiler says 10 microseconds matters [39].

8. Keep WASI imports minimal and explicit. Grant clocks and random by default; grant `wasi:sockets` only to adapters that declare network egress; never grant `wasi:filesystem` to a third-party adapter. Put HTTP, secrets and storage behind Totem host functions so they can be audited and rate-limited [3][18].

9. Pin the runtime and test both WASI versions. Pin a Wasmtime release, compile adapters to `wasm32-wasip2`, and keep a WASI 0.2 build path because 0.2 components still run on 0.3-capable runtimes [1]. Treat a Wasmtime upgrade as a platform change with a compatibility suite, not a routine dependency bump.

10. Do not let the Component Model's phase status block the design. Build the adapter contract so it can be carried over JSON or CBOR if the component path stalls, and keep the WIT world as the source of truth rather than the only encoding [8][9].

## Open questions

1. Built-in execution model. Options: (a) every adapter is a wasm component; (b) built-ins are native Rust behind the same contract; (c) both. (a) rules out USB, BLE and radio adapters as long as WASI lacks them. (b) risks a capability gap third parties cannot match. I recommend (c): identical manifest, grants and schemas, with native-only capabilities declared and visible in the capability diff gate.

2. Runtime granularity. One `Store` per adapter, per adapter tree, or per thing? Per thing is disqualified by memory arithmetic; per adapter breaks stacking and duplicates the bridge's connection state. I recommend per adapter tree, with children linked by the supervisor.

3. Component Model risk. Bet the public ABI on WIT, or keep a runtime-neutral envelope and treat WIT as one binding? The Component Model is Phase 1 [9], but Spin runs WASI 0.3 [22], wasmCloud can build 0.3 components [26], and Zed ships components on WASI 0.2 [16]. I recommend the latter: WIT describes the contract, the wire envelope is versioned independently, and a JSON or CBOR path covers runtimes that cannot do components.

4. Extism as a second ABI. Extism would widen authoring languages, but duplicates the contract with a bytes-in/bytes-out model and no types [27][31]. I recommend not adopting it in v1; revisit if authors ask and the WIT bindings prove too heavy.

5. Hot-reload state. Drop state and rebuild from events, snapshot the store, or require adapters to be stateless. Snapshotting a wasm store has no stable public story in the sources I read. I recommend stateless or rebuild for v1, with retained schemas covering last-value state.

6. Dylib escape hatch. None, first-party only, or a separate process. I recommend a separate process: native performance without giving up crash isolation or ABI discipline.

7. Threading model. Wasmtime stores are single-threaded [13], so each adapter needs a task or a thread. Options: a thread per adapter, a worker pool with async tasks, or a thread per adapter tree. I recommend a worker pool sized to cores, with a blocking flag for adapters that need their own thread.

## Sources

1. https://wasi.dev/releases/wasi-p3
2. https://wasi.dev/roadmap
3. https://wasi.dev/releases
4. https://bytecodealliance.org/articles/WASI-0.3
5. https://component-model.bytecodealliance.org/design/async.html
6. https://component-model.bytecodealliance.org/advanced/canonical-abi.html
7. https://component-model.bytecodealliance.org/design/wit.html
8. https://github.com/WebAssembly/component-model
9. https://github.com/WebAssembly/proposals
10. https://github.com/bytecodealliance/wasmtime/releases/tag/v51.0.0
11. https://bytecodealliance.github.io/zulip-archive/stream/217126-wasmtime/topic/About.20core.20module.20vs.20component.20call.20performance.html
12. https://bytecodealliance.org/articles/wasmtime-10-performance
13. https://docs.wasmtime.dev/contributing-architecture.html
14. https://github.com/bytecodealliance/wasmtime/issues/9914
15. https://zed.dev/blog/language-extensions-part-1
16. https://zed.dev/blog/zed-decoded-extensions
17. https://zed.dev/docs/extensions/developing-extensions.html
18. https://zed.dev/docs/extensions/capabilities
19. https://github.com/proxy-wasm/spec
20. https://github.com/proxy-wasm/spec/blob/main/docs/WebAssembly-in-Envoy.md
21. https://www.envoyproxy.io/docs/envoy/latest/configuration/other_features/wasm.html
22. https://spinframework.dev/blog/announcing-spin-4-1
23. https://spinframework.dev/
24. https://wasmcloud.com/docs/runtime/
25. https://wasmcloud.com/blog/wasmcloud-v2-is-here/
26. https://wasmcloud.com/blog/wasmcloud-2-6-release/
27. https://github.com/extism/extism
28. https://github.com/extism/extism/releases
29. https://dylibso.com/blog/how-does-extism-work/
30. https://github.com/extism/extism/issues/680
31. https://github.com/extism/extism/issues/666
32. https://docs.rs/abi_stable/latest/abi_stable/
33. https://lib.rs/crates/abi_stable
34. https://github.com/ZettaScaleLabs/stabby
35. https://lib.rs/crates/stabby
36. https://github.com/rksm/hot-lib-reloader-rs
37. https://docs.rs/zenoh-plugin-trait/latest/src/zenoh_plugin_trait/compatibility.rs.html
38. https://github.com/grpc/grpc-rust/issues/2833
39. https://glowcap.org/performance/compared/
40. https://benchivo.com/developers/stdio-vs-http-latency/
41. https://capnproto.org/rpc.html
42. https://github.com/lapce/lapce/blob/master/lapce-proxy/src/plugin/wasi.rs
43. https://typst.app/docs/reference/foundations/plugin/
44. https://typst.app/docs/changelog/0.8.0/
45. https://helix-editor.com/
46. https://typst.app/blog/2025/typst-0.13/
