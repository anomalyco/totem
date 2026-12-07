# 0015, A plugin reaches only what it declares

Status: proposed, needs both founders

Records a change to `crates/totem-core/src/grant.rs` (three new `SandboxCapability` kinds,
`UdpLan`, `Timer` and `Kv`, their bounds, their intersection for a child, and a wider
Exfiltration Triangle), `crates/totem-core/src/error.rs`
(`ManifestError::LocalNetworkAndInternetEgress`, `ManifestError::InvalidDeviceProfile`), the new
`crates/totem-core/src/device_profile.rs`, the egress broker in
`crates/totem-adapter-vault/src/egress.rs`, and the new `crates/totem-plugin-host` crate (its
standard trait catalog is `src/traits.rs`).

## Problem

A plugin written by someone else must be able to talk to the devices it is for, and nothing
else. Until now an adapter could declare HTTP egress, hardware and secrets, but not the three
things a LAN device plugin needs most: datagrams to the home network, a timer to poll on, and a
small store to remember what it found. Without them a plugin would need a raw socket and a clock
of its own, and a raw socket on the home network reaches everything on it, including the hub's
own services and the cloud metadata address.

The first design put a polling runtime inside a WASM guest, so every plugin carried its own copy
of discovery, retries, confirm-after-write and fencing, and a fix to any of them meant rebuilding
every plugin. Requests also had to wait behind a whole poll tick, because a guest call cannot be
interrupted.

## Options

1. **Give plugins sockets and trust them to stay in range.** Rejected: nothing would hold the
   promise but the plugin's own code.
2. **A runtime inside each sandboxed guest.** Workable, and what was proposed first. Rejected:
   the host still has to enforce every rule, so the guest's runtime adds code to audit without
   adding safety, and every plugin ships its own copy of the hardest code.
3. **One engine on the hub owns every socket, loop and secret; a plugin is a manifest and a pure
   codec.** Chosen: the manifest says what the plugin may reach, the hub derives the
   capabilities from it, and the codec only turns bytes into facts and commands into bytes.

## Chosen

- **Three capabilities, each bounded.** `UdpLan { cidrs, ports, broadcast }`: every range is a
  private IPv4 range (RFC 1918 or loopback, never link-local), every port is 1024 or above and
  named once, and broadcast is allowed only when declared. `Timer { min_interval_ms }`: at least
  1000 ms. `Kv { max_bytes }`: 1 byte to 16 MiB, keys and values counted together. An adapter
  declares one timer and one store at most.
- **A child gets no more than its parent.** Ranges must sit inside the parent's, ports and
  broadcast are intersected, a child never ticks faster or stores more than its parent.
- **The Exfiltration Triangle covers datagrams.** `UdpLan` next to any internet egress is
  refused (`LocalNetworkAndInternetEgress`), whatever the secrets: a plugin that hears the home's
  devices must not be able to tell the internet.
- **Profiles name standard traits, never a safety class.** The core gets the mechanism only
  (`device_profile.rs`): an open trait name, a `TraitSpec` saying whether a trait takes
  requests and whether a request moves something physical, a profile checked against a catalog
  it is handed, and the two traits the host publishes for every Thing (`availability`,
  `name`). The core names no kind of device (its rules gate holds), so the 24 standard traits
  live with the plugin host, in `crates/totem-plugin-host/src/traits.rs`. `button` is left out
  until a moment can be reported. Whether a lock or a cover is Critical stays in the hub's own
  table, so a plugin cannot make a lock ordinary.
- **The broker does the plugin's auth on the hub.** Digest (SHA-256, MD5 for older devices),
  basic and bearer, with the secret read from the vault; `secret://` placeholders as whole query
  values; an optional secret left unset removes its header or query pair. A secret crosses the
  network unencrypted only when the manifest says `cleartext = true`, and the setup screen says
  so.
- **One engine runs every plugin** (`totem-plugin-host`). It owns discovery, polling (identical
  requests in one tick sent once), retries with backoff, confirm-after-write, late-reply
  fencing, `availability@1`, deduplication and the private store, and serves a request ahead of
  any poll in flight. Its UDP broker takes addresses only (no DNS), drops stale datagrams before
  each send, and only takes replies from the device asked.

## What it costs

- The engine is trusted code on the hub, and every plugin depends on it behaving. It is covered
  by `crates/totem-plugin-host/tests/` against fakes of five real integrations.
- A plugin can only do what a manifest can say. A protocol that needs something the engine does
  not offer (push, TCP, OAuth) waits for the engine to learn it.
- The earlier server-side WASM plugin crates (`totem-wasm-host`, `totem-wasm-guest-sdk` and
  `wit/`) were removed once codecs moved to PsychoScript.
- New capability kinds mean every exhaustive `match` on `SandboxCapability` needs an arm; the one
  in `totem-media-proxy` now ignores kinds it does not use.