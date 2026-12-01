# Ingress and remote access for a home box behind NAT

## Summary

- A home box has no inbound path by default, and carrier-grade NAT removes the port-forward workaround [13]. Every working option is a hole (port forward), an overlay (Tailscale, WireGuard), an outbound tunnel to a relay that lends the box a public name, or a cloud collector that forwards inward [12][17][19].
- A webhook address is a bearer credential. Home Assistant's docs say a webhook needs no password or token and that anyone who knows the ID can call it [3]. What separates a real sender from an anonymous one is a signature over the body, checked where the body is readable [22].
- OAuth against a local server works cleanly only when the browser is on that machine: the loopback redirect is `http://127.0.0.1:{port}` and the authorization server must accept any port [1]. A headless box needs the device flow, which requires only outbound HTTPS [2], or a public redirect that sees the authorization code [11].
- Relays divide into pass-through and terminating. Tailscale's DERP relays and Funnel, and Nabu Casa's remote UI proxy, forward bytes they cannot decrypt [7][12][15]. Cloudflare Tunnel and a default ngrok HTTPS endpoint terminate TLS at the edge and can read the request [17][21].
- Push from a car is the hardest case: Tesla requires the Fleet Telemetry server to be exposed to the public internet [24], the vehicle opens a WebSocket to it [25], and mTLS is terminated on that service [25]. A home box therefore needs a level-4 path, or a cloud collector that forwards to it outbound.

## How it works

### The box has no address

A home router NATs outbound connections and drops unsolicited inbound ones, so a service on the LAN is reachable only by something that already has a mapping [13]. The traditional answer was a port forward plus a name that follows the ISP address. Carrier-grade NAT breaks that: the ISP applies a second layer of NAT, and as Tailscale's NAT write-up puts it, "you can't reconfigure the ISP's CGNAT" [13]. A related Tailscale post notes that UPnP port mapping "rarely works" [14]. A public name therefore needs either a machine with a public address willing to forward, or a connection the box itself opens outward. Home Assistant's remote-access page lists the same four families — cloud, VPN, reverse proxy and port forwarding — and notes that the cloud option needs no ports opened on the router [9].

That distinction — who dials first — is the whole design space. The table below is the short version; the rest of this section explains each row.

| Shape | Who dials first | Public name | TLS ends at | Works behind CGNAT |
| --- | --- | --- | --- | --- |
| Port forward + DNS | the sender | yours | the box | no [13] |
| Overlay (Tailscale) | the box, to peers and relays | tailnet address only | the box | yes [12][13] |
| Level-4 tunnel | the box, to the relay | the relay's | the box | yes [7][15] |
| HTTP tunnel | the box, to the relay | the relay's, or yours | the relay's edge | yes [17][19] |
| Cloud collector | the provider, then the collector to the box | the collector's | the collector | yes |

### Webhooks: the URL is the password

Home Assistant's webhook trigger puts a hard-to-guess ID in the path: `/api/webhook/{id}`. The docs are blunt about the security model — "A webhook doesn't need a password or a token. Anyone who knows the webhook ID can send a request to it" — and they advise treating the ID like a password, not using webhooks for locks or garage doors, and keeping the local-only flag on unless internet access is needed [3]. Two details are worth copying. First, the endpoint answers `200 OK` even when the ID does not exist, "so that nobody can find out whether a webhook ID exists" [3]. Second, the local-only flag is a source check: when a request arrives through Home Assistant Cloud it "doesn't count as local", so a relayed call needs that flag off [3]. Any ingress that rewrites the peer address breaks IP allowlists for the same reason.

Where the sender supports it, the body carries a signature. GitHub's model is a shared secret and an HMAC over the payload, checked before the delivery is processed, which protects against forged deliveries and tampering in transit [22]. GitHub also documents the deployment shape this topic is about: deliver to a private system through a reverse proxy, restrict the proxy to GitHub's published webhook ranges, and perform payload validation "either on the reverse proxy or on your private system" [23]. That last sentence is the trust decision in miniature. A proxy that validates has to read the body; a proxy that only forwards cannot validate.

### OAuth on a local server

The OAuth native-app best practice, RFC 8252, allows a client that can open a loopback port to receive the redirect there. The redirect URI is `http://127.0.0.1:{port}/{path}` (or the IPv6 literal), the authorization server "MUST allow any port to be specified at the time of the request", and `localhost` is explicitly not recommended, because the IP literal avoids inadvertently listening on interfaces other than the loopback one [1]. Plain HTTP is acceptable on loopback because "the HTTP request never leaves the device" [1]. Registration is exact: apart from the loopback port, the redirect URI must match what was registered [1].

This works because the browser and the server are the same machine. If the user approves the app on a phone while the server sits in a cupboard, the redirect lands on the phone and the server never sees the code (inference from the redirect mechanics). Two designs get around that:

1. **Device authorization grant (RFC 8628).** The device needs to be online, able to make outbound HTTPS requests, able to show a URI and a code, and the user needs a second device. The client then polls the authorization server until the user approves [2]. No inbound request is required, which is exactly the shape of a box behind NAT.
2. **A fixed public redirect.** Home Assistant runs one: its My Home Assistant redirect service [10] exposes an "OAuth2 Authorize Callback" page at `my.home-assistant.io/redirect/oauth` that hands the callback to the user's instance [11]. The advantage is a single redirect URI that can be registered once with every provider. The cost is that the redirect service is in the path and the authorization code is in the URL it receives; that is what a redirect carries (inference).

### Home Assistant Cloud (being renamed Home Assistant Link)

Home Assistant Cloud is Nabu Casa's subscription for remote access, voice integrations, webhooks and backups [4]. The documentation says the service is "planned to be renamed to Home Assistant Link on December 2nd, 2026" [5], and Nabu Casa's site already presents it as "Home Assistant Link, formerly Home Assistant Cloud" [6].

The remote UI is a TCP proxy, not an HTTP one. Nabu Casa's own deep dive says the local instance "connects to one of our custom-built UI proxy servers", that those servers "operate at the TCP level, forwarding all encrypted data", that routing uses the TLS SNI extension, and that the local instance demultiplexes, decrypts "using the SSL certificate", and only then hands the request to its HTTP component [7]. So the operator sees the hostname, the addresses and the traffic volume, but not the requests. That is a materially stronger position than an HTTP reverse proxy, and it is documented rather than merely claimed.

Webhooks are a separate feature. A webhook gets a public address, the automation must have "Only accessible from the local network" turned off, and the address is managed under the cloud settings [3][8]. The support article shows the public URL being used with `curl` but does not say where TLS terminates for that path [8]. I could not verify whether the webhook front end reads the body; treat that as unverified and assume it can.

### Tailscale, WireGuard and Funnel

WireGuard is a peer-to-peer tunnel keyed by public keys. It roams between addresses, but a peer behind NAT only stays reachable if it sends periodic keepalives to hold the mapping open — the documented default is off, with 25 seconds suggested when it is needed [16]. WireGuard itself does not find the peer; something has to know an endpoint.

Tailscale supplies that something. A coordination server distributes public keys and addresses, and the data plane is a WireGuard mesh [14]. When a direct path cannot be found — hard NAT, UDP blocked, CGNAT — traffic falls back to DERP relays, which forward already-encrypted WireGuard packets; Tailscale states that private keys never leave the device and "it's impossible for a DERP server to decrypt your traffic" [12].

Funnel goes further and publishes a local service on the public internet. Public DNS resolves the Funnel name to a Funnel relay, the relay opens a TCP proxy to the device over Tailscale, and "Funnel relay servers do not decrypt the traffic"; the Tailscale daemon on the device "terminates the TLS connection and passes the decrypted request to the local service" [15]. It is in beta, TLS-only, limited to ports 443, 8443 and 10000, and limited to names in the tailnet's own domain [15]. Two consequences matter for Totem: TLS terminates on the device, and it terminates in the Tailscale daemon rather than in the service behind it.

### Cloudflare Tunnel and ngrok

Cloudflare Tunnel inverts the connection. `cloudflared` runs next to the service and "establishes outbound, post-quantum encrypted connections to Cloudflare — no inbound ports or firewall changes required"; a public hostname maps to a local service such as `http://localhost:8080`, and each tunnel keeps four long-lived connections to two Cloudflare data centres [17]. The visitor's TLS ends at Cloudflare's edge, and a separate setting decides whether the leg from Cloudflare to the origin is encrypted — in Flexible mode it is plain HTTP [18]. Because the edge is applying WAF and bot rules to that request [17], the request is readable there: the documented example hands the origin a plain-HTTP URL, so the plaintext exists at the edge before it is forwarded.

ngrok is the same shape with the trade-off stated plainly. The agent "connects to ngrok's global service via secure, outbound persistent TLS connections", and requests to the public URL travel back over that connection [19]. By default the public URL is HTTPS and "ngrok terminates TLS for HTTPS URLs", so "it can read requests as it routes them" [20][21]. ngrok also documents the alternative: when TLS terminates at the agent or at the upstream service, "the traffic is end-to-end encrypted" and ngrok sees only connection metadata such as the client IP address and hostname [21].

### What a relay can see

| Relay | Terminates TLS | Can read the payload | Metadata it can see |
| --- | --- | --- | --- |
| Tailscale DERP | no, WireGuard end to end [12] | no [12] | addresses, timing, volume |
| Tailscale Funnel | on the device, in the Tailscale daemon [15] | no [15] | addresses, hostname, timing |
| Nabu Casa remote UI | in the local instance [7] | no [7] | SNI hostname, addresses, volume |
| Cloudflare Tunnel (HTTP hostname) | at the edge [18] | yes [17][18] | full request metadata |
| ngrok `https://` (default) | at the edge [21] | yes [21] | request metadata in Traffic Inspector [21] |
| ngrok with TLS at the agent | at the agent [21] | no [21] | client IP, hostname, connection data [21] |

Every relay sees the metadata it needs to forward: who connected, which name they asked for, when, and how much. ngrok states this explicitly for its end-to-end mode [21]; for the others it follows from being a relay (inference). End-to-end encryption here means the payload is opaque to the operator. It does not mean the operator learns nothing.

The design rule that falls out: a relay can only be end-to-end if it routes on something it can see without decrypting — an IP address, a port, or the TLS SNI name. As soon as routing needs the HTTP path, a header, a cookie or a signature check, the relay must terminate TLS, and the payload is readable. That is why Nabu Casa's UI proxy can route on SNI alone [7], while a webhook front end that serves many hooks from one address has to look further into the request (inference from [8]).

### Cars: Tesla Fleet Telemetry

Tesla's telemetry push replaces polling `vehicle_data`, which wakes the car and drains the battery [24]. The requirements are stated without ambiguity: "The Fleet Telemetry server must be running on a server exposed to the public internet" [24]. Once configured, "devices establish a WebSocket connection to push configurable telemetry records" [25], the default port is 443, an FQDN is required, and "mTLS connections are terminated on the Fleet Telemetry service" [25].

The vehicle side is built for unreliable links. Telemetry is batched in 500 ms buckets, the vehicle buffers 5,000 messages (at least 2,500 seconds of data) across a disconnection, and it reconnects with exponential backoff capped at 30 seconds [24]. Configuration is signed and cannot be edited by Tesla, and a vehicle can stream to five third-party applications at a time [24].

For a home box this is the awkward case. The car will only dial a public name, so a purely local server is not an option; and because mTLS terminates at the telemetry service, any ingress that terminates TLS earlier — an HTTP tunnel at the edge, or a device-level terminator that forwards a decrypted request — breaks the client-certificate handshake (inference from [15][25]). The workable shapes are a level-4 path that carries the TLS session through to the box (WireGuard to a small public host, a TCP forwarder on a VPS), or running the collector in the cloud and having it forward events to the box over an outbound connection.

## What it means for Totem

Ingress is an adapter, and it is the only part of the system that should ever listen on a public interface. Everything else in this topic maps onto the existing primitives:

- **Adapter.** `ingress.http` owns a subtree such as `/ingress/github` and emits a generic `http.request@1` for each accepted call. A tunnel is a second adapter with no things of its own: it accepts an `expose.request@1` naming a local listener, and emits `link.up@1` and `link.down@1`. Neither belongs in the core, and either can be removed.
- **Path.** The public hostname is an alias mounted on the ingress adapter's id, not the identity (invariant 1). Swapping Cloudflare for Funnel changes the alias; grants, routes and history pinned to the adapter's id survive.
- **Thing.** A public endpoint is itself a thing with parameters — public name, relay, reachable, last request — not a special "webhook" object. Principle 6 applies to ingress too: the core has no endpoint type, and a dashboard renders it from parameters like any bulb.
- **Schema.** `http.request@1` carries method, path, headers and a body handle. Provider-specific shapes (`github.push@1`, `tesla.telemetry@1`) are separate schemas emitted by small adapters stacked on the generic one, so the core never learns what a webhook is.
- **Grant.** A webhook secret is a selector for a grant, not a token checked by the core. The grant names the path and the schemas the caller may emit, a rate limit (invariant 3), and `external_untrusted` provenance (invariant 9). This is the piece that makes a public URL safe to hand out: the URL can only ever produce the events its grant allows.
- **Route.** "Everything under `/ingress/github` goes to the flow engine" is an ordinary route. A webhook trigger is not a special case in the flow model.
- **Event.** Link state is worth emitting on its own (principle 3): a box that has lost its tunnel is a fact, whether or not a flow reacts. Retained `link@1` gives the UI and agents the current answer without storage.
- **Push and pull.** A webhook ingress and a poller are interchangeable at the flow boundary (principle 5). A provider with no webhook gets a poller that emits the same schema later; flows do not change.
- **Storage and secrets.** The ingress adapter holds the certificate and the tunnel credential; the vault adapter holds OAuth refresh tokens (decision 6). The core routes events and stores nothing (principle 8).
- **Clients.** The HTTP API is an adapter like any other (principle 1), so exposing it remotely is the same problem as exposing a webhook: pick a tunnel, mount it, done. No separate remote-access code path.
- **OAuth codes are ephemeral.** An authorization code in flight is exactly the kind of event invariant 11 covers: deliverable to the vault adapter, never to storage or an LLM adapter.

The car case reduces cleanly if the collector is allowed to be a cloud adapter: it owns `/cars/<id>` in the cloud Totem, and a federation adapter forwards those events to the home bus over an outbound connection. That is the same "adapters stack" story as a Hue bridge, one layer further out.

## Design implications

1. **Bind the core to loopback and give the socket to an ingress adapter.** No core component should know whether it is reachable, and the ingress adapter's manifest should carry bind address, TLS mode and the route table from public suffix to grant.
2. **Make TLS termination an explicit property of the manifest.** `tls: terminate` or `tls: passthrough`, plus whether client certificates are required. The supervisor should refuse to mount a terminating tunnel in front of an adapter that declares passthrough, which covers Tesla telemetry and anything else doing mTLS.
3. **Map every public name to a grant, never to a global token.** A webhook URL should resolve to one principal, one path pattern, one set of schemas and a rate limit. Rotating the URL rotates the grant; there is nothing else to revoke.
4. **Verify signatures at the adapter, not at the relay.** Accept the body, check the HMAC against a secret only the adapter holds, reject replays, and answer `200` for unknown IDs so the endpoint cannot be enumerated [3][22]. Only let a relay verify if the user has explicitly accepted that the relay reads the body [23].
5. **Order the OAuth options: device flow, then loopback, then a hosted redirect.** Device flow needs no inbound path at all [2]; loopback is the best experience when the browser is local [1]; a public redirect is a third party in the authorization path and should be labelled as one [11].
6. **Emit link state as first-class events.** `link.up@1`, `link.down@1` and a retained `link@1` with the public name, the relay and the last change. A flow that acts on a car or a lock needs to know the path is gone before it treats a missing reading as a device fault.
7. **Do not treat the peer address as a security boundary.** Every relay rewrites it, and Home Assistant documents the same effect for its cloud [3]. Grants and signatures are the controls; IP allowlists are at most defence in depth at the relay [23].
8. **Keep the relay out of the core, and describe its trust position in the install flow.** "Cloudflare can read this" and "Nabu Casa cannot" are different products, and the adapter manifest is the natural place to say which one the user is installing [7][21].

## Open questions

1. **Does Totem ship a relay?** Options: none (users choose Tailscale, Cloudflare, ngrok or a VPS), a self-hostable relay, or a hosted service like Nabu Casa's. Recommendation: none in v1. Document the supported paths and their trust positions, and revisit a relay only when webhook ingress for CGNAT users becomes the blocking case — a hosted relay is a company, a compliance surface and an uptime obligation, not a feature.
2. **Is end-to-end encryption a hard requirement for the API and UI?** If yes, HTTP-terminating tunnels are acceptable only for webhooks that opt in, and the default recommendation becomes Funnel, a VPS TCP forward, or an overlay. Recommendation: yes for the API and UI. The API carries everything the box knows; a relay that can read it is a second server.
3. **Should Totem host an OAuth redirect?** That would make one redirect URI registerable everywhere, at the cost of Totem seeing every authorization code. Recommendation: no in v1; device flow covers the headless case and loopback covers the desktop. If it is added later, it belongs in the same trust statement as a relay.
4. **What happens to unsigned webhooks?** Some providers sign, some do not. Options: refuse unsigned ingress, accept it only into schemas that cannot actuate, or accept it behind an `ask` grant. Recommendation: accept only into non-actuating schemas, and never let an unsigned webhook reach a lock, a garage or an HVAC request.
5. **Who owns the certificate for a public name?** If the box terminates TLS, swapping relays is free and the identity stays with the box; if the relay terminates, the certificate and the name belong to the vendor. Recommendation: the box, in a small TLS adapter, with the relay reduced to a name and a forwarding rule.
6. **Should the relay see the request path?** Hostname-only routing keeps paths private and allows a TCP-level proxy [7]; path-based routing is more flexible but requires an HTTP front end. Recommendation: hostname per adapter, path routing at the box.

## Sources

1. RFC 8252, *OAuth 2.0 for Native Apps* (October 2017) — https://www.rfc-editor.org/rfc/rfc8252.txt
2. RFC 8628, *OAuth 2.0 Device Authorization Grant* (August 2019) — https://www.rfc-editor.org/rfc/rfc8628.txt
3. Home Assistant, *Webhook trigger* (docs version 2026.11.3) — https://www.home-assistant.io/integrations/webhook/
4. Home Assistant, *Home Assistant Cloud* integration — https://www.home-assistant.io/integrations/cloud/
5. Home Assistant, *Home Assistant Cloud* overview — https://www.home-assistant.io/cloud/
6. Nabu Casa, *Home Assistant Link* — https://www.nabucasa.com/
7. Nabu Casa Support, *Remote access - Deep dive* (last updated 27 November 2026) — https://support.nabucasa.com/hc/en-us/articles/25619268678557-Remote-access-Deep-dive
8. Nabu Casa Support, *Triggering an automation with a webhook trigger* (last updated 30 November 2026) — https://support.nabucasa.com/hc/en-us/articles/25619382358685-Triggering-an-automation-with-a-webhook-trigger
9. Home Assistant, *Remote access to Home Assistant* — https://www.home-assistant.io/docs/configuration/remote/
10. Home Assistant, *My Home Assistant* integration — https://www.home-assistant.io/integrations/my/
11. My Home Assistant, *OAuth2 Authorize Callback* — https://my.home-assistant.io/redirect/oauth
12. Tailscale, *DERP servers* — https://tailscale.com/kb/1232/derp-servers
13. Tailscale, *How NAT traversal works* — https://tailscale.com/blog/how-nat-traversal-works
14. Tailscale, *How Tailscale works* — https://tailscale.com/blog/how-tailscale-works
15. Tailscale, *Tailscale Funnel* (last validated 20 January 2026) — https://tailscale.com/kb/1223/funnel
16. WireGuard, *Quick Start* — https://www.wireguard.com/quickstart/
17. Cloudflare, *Cloudflare Tunnel* — https://developers.cloudflare.com/tunnel/
18. Cloudflare, *Flexible SSL/TLS encryption mode* — https://developers.cloudflare.com/ssl/origin-configuration/ssl-modes/flexible/
19. ngrok, *How does ngrok's Gateway work?* — https://ngrok.com/docs/gateway/how-it-works/
20. ngrok, *How sharing localhost works* — https://ngrok.com/docs/share-localhost/tunnels/
21. ngrok, *What data can ngrok see?* — https://ngrok.com/docs/gateway/security-dev-productivity/what-data-ngrok-can-see/
22. GitHub Docs, *Validating webhook deliveries* — https://docs.github.com/en/webhooks/using-webhooks/validating-webhook-deliveries
23. GitHub Docs, *Delivering webhooks to private systems* — https://docs.github.com/en/webhooks/using-webhooks/delivering-webhooks-to-private-systems
24. Tesla, *Fleet Telemetry* — https://developer.tesla.com/docs/fleet-api/fleet-telemetry
25. Tesla, *fleet-telemetry* reference server README — https://github.com/teslamotors/fleet-telemetry
