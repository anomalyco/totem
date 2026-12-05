# Remote access

Out of the box your hub cannot be reached from outside your home. It listens on your own computer
(or your home network, if you choose), opens no port on your router, and makes no connection to
any outside service on your behalf.

## What the hub offers today

The hub you install has no remote access setting. To use the app away from home, use one of
these, which you set up and control yourself:

- **A VPN into your home network.** Many routers have one built in. Connect your phone to it and
  open the hub's address on your home network, as if you were at home. This is the simplest and
  safest choice.
- **A reverse proxy with HTTPS** that you run on a machine you trust, in front of the hub's port
  8787. The hub itself speaks plain HTTP, so never expose port 8787 to the internet directly.

Either way, the app still needs an access token, and every token keeps the limits of its role
(see [Security in plain words](security.md)).

## Behind a reverse proxy

The hub answers only to names it knows (see
[Which names the hub answers to](security.md#which-names-the-hub-answers-to)), and refuses
changes sent from pages on any other name. Behind a proxy that means:

- **List the name people type.** If the app is opened at `https://hub.example.com`, add it:

  ```toml
  [daemon]
  allowed_hosts = ["hub.example.com"]
  ```

  This is needed whether or not the proxy passes that name on. When it does (Caddy does by
  default; nginx with `proxy_set_header Host $host;`), the hub checks the name itself. When the
  proxy sends its own name for the hub instead, such as `127.0.0.1:8787`, every request looks
  local to the hub, and the listed name is still what lets the app's own changes through: the
  browser marks each change with the page's address, and the hub compares it with this list.
- **The proxy answers the outside world.** Make it serve only your name, and refuse requests
  for any other. A proxy that forwards whatever name it is sent, while rewriting it to
  `127.0.0.1`, would undo the hub's own check.
- **The proxy does the HTTPS.** The hub speaks plain HTTP. Run the proxy on the same machine, or
  keep the hop between them on a network you trust, and keep `bind_addr` on `127.0.0.1` when
  they share a machine.
- **Leave the hub's headers alone.** The hub sends its own framing, content security and
  caching headers. Do not add CORS headers such as `Access-Control-Allow-Origin` in the proxy:
  they would let other websites read your hub's answers.
- **Event streams stay open.** The app keeps one live connection for updates. Turn off response
  buffering for `/v1/events` (in nginx, `proxy_buffering off;`) and allow long reads.
- **The hub's limits still apply.** Every request through the proxy arrives on the proxy's
  connections, which count towards the hub's limit of 512 open connections.

## How the opt-in relay works

The Totem source also contains a relay (`crates/totem-relay`) for reaching a hub from outside
without opening a port. The hub you install does not include it, so you cannot turn it on. This is
how it works, so you know what it would and would not do:

- **Off unless you turn it on.** The hub would make no relay connection by default, and every
  person's remote access would be off until an admin allowed it for that person.
- **The hub dials out.** Your hub keeps one outgoing connection to a relay server that you host.
  Your phone connects to the same relay, which passes messages between the two. Nothing in your
  home accepts incoming connections.
- **End-to-end encrypted.** The phone and the hub encrypt everything between themselves. The relay
  cannot read your commands or your devices' states. It does see when you connect, from where, and
  how much you send.
- **Same rules as at home.** A request through the relay is checked against the same access
  token and role as one made in your living room.
- **Invites.** An admin can invite a family member with a single-use link or QR code that expires.
