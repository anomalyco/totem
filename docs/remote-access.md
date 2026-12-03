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
