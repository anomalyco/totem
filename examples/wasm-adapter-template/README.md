# totem-adapter-template

The reference Totem adapter. Copy this directory, rename it, replace `step`, and you have a
working adapter with tests, a Wasm shell and a package manifest.

`src/lib.rs` is the whole adapter: `step` folds one `template.input@1` payload into the next
`Tally` and the `template.output@1` payload it implies — no clock, no I/O, no host calls.
`src/guest.rs` is the only file that touches the host, and only to emit and to log.
`manifest.json` declares the smallest possible trust surface: `sandbox` is empty, and the one
emit grant is the exact path `/adapters/template/state` rather than a glob over the prefix.

## Test (pure core, milliseconds; then the real bus)

    cd examples/wasm-adapter-template
    cargo test

The library is a `cdylib` only (see the comment next to `crate-type` in `Cargo.toml`), so the
tests include the pure core by path — `#[path = "../src/lib.rs"] mod adapter;` — instead of
linking the crate. `tests/manifest.rs` additionally parses the shipped `manifest.json` and
`package.json` as `totem_core::AdapterManifest` and `totem_registry::AdapterPackageManifest`
and checks them against the schema constants and the emit path.

## Build the Wasm component

    rustup target add wasm32-wasip2
    cargo build --release --target wasm32-wasip2
    # target/wasm32-wasip2/release/totem_adapter_template.wasm

## Sign and verify a copy (from the repository root)

The committed `package.json` keeps a 64-zero placeholder digest and no signature, so sign a
copy. `examples/wasm-adapter-template/keys/` is git-ignored: never commit a key or a signed manifest.

    ADAPTER=examples/wasm-adapter-template
    WASM=$ADAPTER/target/wasm32-wasip2/release/totem_adapter_template.wasm
    cargo run -q -p totem-cli -- adapter keygen --key-id local-dev --role package \
      --trust-tier local-unverified --out-private $ADAPTER/keys/dev.key.json \
      --out-public $ADAPTER/keys/dev.pub.json
    cp $ADAPTER/package.json $ADAPTER/keys/package.signed.json
    cargo run -q -p totem-cli -- adapter sign --key $ADAPTER/keys/dev.key.json \
      --input $ADAPTER/keys/package.signed.json --artifact $WASM \
      --output $ADAPTER/keys/package.signed.json
    cargo run -q -p totem-cli -- adapter verify $ADAPTER/keys/package.signed.json $WASM \
      --allow-unsigned-local

`--allow-unsigned-local` runs every gate that needs no signature and names the ones it
skipped; it is a preflight for iterating locally, never a publishable verdict.
