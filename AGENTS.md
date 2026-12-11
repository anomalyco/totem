# Working in this repo

The mechanical rules are enforced by checks, so run them before you hand work back:
`cargo clippy --workspace --all-targets -- -D warnings` and `cargo test --workspace`
(for the app, the same two with `--manifest-path apps/totem-ui/Cargo.toml`).

What no check can catch:

1. This repo is public. Never commit private conversations, meeting content or anyone's
   personal data. Summarise ideas instead of pasting them.
2. Clean room. Never copy code from another project, whatever its licence. Write it yourself
   and link what you learned from.
3. One obvious place, no duplicate layers. Extend existing functions, shared crates
   (`totem-protocol`, `totem-adapter-sdk`, `totem-routines`), and existing `tests/*_e2e.rs`
   harnesses in place rather than adding parallel `*_with_*` wrappers, copy-pasted
   parsers/HTTP/mDNS stacks, or new Cargo integration-test binaries. Coordinate file
   ownership in the orchestrator instead of duplicating code across crate boundaries.
4. Functional core, single-owner shell: zero locks or interior mutability (`Mutex`,
   `RwLock`, `RefCell`, `Cell`, `thread_local!`) in pure cores, protocol/codec/reducer
   modules, or `apps/totem-ui`.
5. Imperative shells (`totem-daemon`, `totem-server`, `totem-mcp`, `totem-adapter-*`)
   must use single-owner `tokio::select!` tasks for mutable state and
   `tokio::sync::watch<Arc<T>>` immutable snapshots for concurrent readers: never
   `Arc<Mutex<State>>` shared across tasks/handlers or guards held across `.await` /
   disk / network I/O.
6. Every new `Mutex` or `RwLock` requires a 1-line `// LOCK-JUSTIFICATION:` comment
   naming the synchronous OS/FFI/trait boundary that prevents single-task ownership.
