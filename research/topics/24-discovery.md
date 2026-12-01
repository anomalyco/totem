# Discovery: mDNS/DNS-SD, SSDP/UPnP, DHCP, Bluetooth, USB and Matter

## Summary

- Six local discovery paths matter for Totem: mDNS/DNS-SD, SSDP/UPnP, DHCP observation, BLE advertisements, USB enumeration, and Matter's commissioning discovery, which is built on mDNS and BLE [1][3][4][6][8][21].
- None of them authenticates the device: mDNS assumes cooperating participants and cannot rule out antagonistic hosts on the link without signatures [1], SSDP carries no authentication fields [3], and BLE advertisements reach any scanner in range [6]. Discovery is evidence, not trust.
- Home Assistant's shape is the same for the sources above: matchers in the integration manifest, one shared scanner per transport, and a matching device starts `async_step_<source>` on the config flow, which must set a unique id, abort if configured, ask the user, and never create an entry by itself [11][12][13].
- HA's matchers live in each integration's manifest [12]; the scanner knows service types, not what a device could become.
- For Totem, discovery is a family of input adapters that emit one schema, `discovery.candidate@1`. A candidate is not a thing and not a seventh primitive: a protocol adapter claims it, and only the claim creates a thing.

## How it works

### mDNS and DNS-SD

Multicast DNS resolves names ending in `.local.` by sending queries to UDP port 5353 at 224.0.0.251, or `[FF02::FB]:5353` over IPv6, and every host on the link may answer [1]. DNS-Based Service Discovery layers service enumeration on top: a PTR query for `<Service>.<Domain>` returns service instance names, and SRV and TXT records for each instance give the target host, port and key-value attributes [2].

A service instance name is `<Instance>.<Service>.<Domain>`, where the service is a pair of labels such as `_ipp._tcp` and the domain is usually `local.` [2]. The instance part is user-facing Unicode text, and the RFC asks for it to avoid MAC addresses or serial numbers as names [2]. Subtypes (`_sub`) narrow a browse, and a PTR query for `_services._dns-sd._udp.<Domain>` enumerates the service types present on the link [2].

Records have transport-defined lifetimes: 120 seconds for records whose name or target is a host name (A, AAAA, SRV), and 75 minutes for other records such as PTR and TXT [1]. A clean shutdown may send a goodbye packet with TTL zero [1].

Home Assistant runs exactly one mDNS implementation, python-zeroconf, and shares it; the documentation tells integrations never to start their own because several responders on one host are not recommended [14]. It binds to the interfaces the user enabled in the Network integration, and the code disables dual-stack sockets on macOS and FreeBSD because those platforms cannot join an IPv4 group on an IPv6 socket [14][18].

### SSDP and UPnP

SSDP is HTTP over UDP. Devices multicast `NOTIFY` to 239.255.255.250:1900 (IPv6 `[FF02::C]:1900`) with `NTS: ssdp:alive`, `ssdp:byebye` or `ssdp:update`, and control points multicast `M-SEARCH` with `MAN: "ssdp:discover"`, an `MX` delay of one to five seconds, and a search target such as `ssdp:all`, `upnp:rootdevice`, a UUID or a device-type URN [3]. The spec asks for a configurable IP TTL that defaults to 2 to limit network congestion, and notes that a TTL above 1 can carry multicast messages across routers, so hosts on non-AutoIP addresses must join the multicast group for routers to forward their messages [3]. The IPv6 side also defines a site scope, `[FF05::C]:1900` [3].

An advertisement carries `USN` (a unique service name), `NT` (notification type), `LOCATION` and `CACHE-CONTROL: max-age` [3]. `LOCATION` is an absolute URL chosen by the device vendor that points at the device description XML; the control point fetches it to learn the manufacturer, model and service list [3]. That URL is therefore attacker-controlled input to any control point that follows it.

Home Assistant's SSDP scanner keeps a cache, listens for advertisements, issues multicast and broadcast searches on a timer, and matches on the `st`, `usn`, `ext` and `server` headers plus fields from the fetched description [12][14][19].

### DHCP

DHCP clients identify themselves with several options: 55 is the parameter request list, an ordered list of the option codes the client wants; 60 is the vendor class identifier; 61 is the client identifier; and 12 is the host name [4]. DHCP fingerprinting reads those values passively and classifies the client by the combination and ordering of options, chiefly 55, 60 and 77 (user class), across DHCPDISCOVER and DHCPREQUEST; DHCPv6 uses SOLICIT and REQUEST with a different option set [5]. The fingerprinting server never participates in address assignment [5].

Home Assistant's `dhcp` integration captures DHCP packets with `aiodhcpwatcher`, and also learns addresses from router-based device trackers and ARP plus PTR lookups [16][20]. It exposes only IP address, host name and MAC address to integrations, matches lowercased host names and uppercased MAC prefixes with shell-style patterns, and offers a `registered_devices` matcher for devices already in the registry [11][12]. It does not match on options 55 or 60, so HA's "DHCP discovery" is arrival detection, not fingerprinting.

That distinction matters because the MAC address is a weak key. Android has randomised Wi-Fi MAC addresses by default since Android 10, generated per SSID and persistent for that network [31]. Apple gives each network a different private Wi-Fi address, and since iOS 18 the user can choose Off, Fixed or Rotating [30].

### Bluetooth LE advertisements

A legacy advertising PDU is 37 octets: a 6-octet header and at most 31 octets of advertising data, transmitted on the three primary advertising channels 37, 38 and 39 [6]. Bluetooth 5 extended advertising raises the maximum host advertising data to 1,650 bytes, sent as a small primary-channel header pointing at auxiliary packets on the general-purpose channels [6]. Advertising intervals run from 20 milliseconds to 10.24 seconds [6].

Advertising data is a sequence of AD elements, each a length byte, an AD type byte and that many bytes of data: flags, service UUIDs, a local name, and often manufacturer or service data, which is what HA's matchers key on [33][12].

Addresses are either public or random. A resolvable private address can only be correlated by a device holding the identity resolving key exchanged at pairing, which is the point: an outside observer cannot link the address to a device [7]. The controller rotates it on a timer whose default is 900 seconds and whose range is 1 to 3600 seconds [7]. A candidate built on a BLE address alone therefore expires.

Home Assistant runs one Bluetooth scanner stack, including remote ESPHome proxies, and integrations never start their own scanner [15]. Its matchers are the advertised local name (wildcards allowed after the first three characters), a 128-bit service or service-data UUID, manufacturer id plus optional leading bytes, and a `connectable` flag [12]. Advertisements are replayed to new subscribers, and data from different packets is merged into one object [15]. Availability is learned from the device's advertising interval and can take up to five minutes to report a device gone [15]. Scanners in automatic mode listen passively and open short active-scan windows, by default ten seconds every five minutes [15].

### USB

A USB device descriptor carries a 16-bit `idVendor` assigned by the USB-IF, a 16-bit `idProduct` assigned by the manufacturer, a device release number, and string-descriptor indices for manufacturer, product and serial number [8]. The class code triple says what kind of device it is; base class E0h covers wireless controllers including Bluetooth [9].

VID and PID identify a model, not a unit. The CP2102 USB-to-serial chip appears as VID 10C4, PID EA60, and Home Assistant's manifest documentation warns that this pair is used by many unrelated devices and must be narrowed with a description match [12]; the public `usb.ids` database lists 10C4 as Silicon Labs and EA60 as the CP210x UART bridge [10]. The serial-number string is optional and not guaranteed unique; HA added a check for non-unique serial numbers, and on macOS it filters a duplicate CP2102N port that does not work [17].

HA's USB discovery enumerates serial ports, matches on VID, PID, serial, manufacturer and description, and watches for hot-plug events through inotify, falling back to polling when inotify is unavailable [17]. It understands `/dev/serial/by-id/` links and can find a port that moved [17].

### Matter commissioning discovery

Matter has three DNS-SD service types. `_matterc._udp` advertises a commissionable node, `_matterd._udp` advertises a commissioner, and `_matter._tcp` advertises an operational node [21]. The commissionable advertisement carries a 12-bit discriminator, which is mandatory, plus optional vendor id, product id and vendor-defined extended data [21]. The DNS-SD record carries a superset of that in its TXT keys `D` (discriminator), `VP` (vendor and product), `CM` (commissioning mode), `DT` (device type), `DN` (device name), `RI` (rotating device id), `PH` and `PI` (pairing hint and instructions), with subtypes `_S<dd>`, `_L<dddd>`, `_V<ddddd>`, `_T<dddddddddd>` and `_CM` for filtering [25][26].

Over BLE the device advertises the Matter service UUID 0xFFF6 and puts the discriminator, vendor id, product id and advertisement version in the service data [27][28]. It advertises fast (20 to 60 milliseconds) for the first 30 seconds, then slowly (150 to 1500 milliseconds), and stops when it joins its first fabric [21]. Commissioners scan passively on channels 37, 38 and 39 [21].

Commissioning itself is not discovery. The commissioner matches the discriminator, uses the passcode from the onboarding payload to run Passcode Authenticated Session Establishment, verifies attestation, installs a Node Operational Certificate, provisions the network, and re-finds the node operationally before a CASE session [22]. An operational instance name is the compressed fabric id and node id joined by a hyphen [21]. A commissionable node may keep advertising outside its commissioning window, a behaviour called extended discovery, so a `_matterc` sighting is not proof that the device is ready to commission [21].

Thread devices do not multicast DNS-SD themselves. They register with a Service Registration Protocol server on a Thread Border Router, which advertises on their behalf; SRP carries DNS updates over unicast instead of multicast [29][21]. Matter 1.6, released on 17 June 2026, added commissioning over NFC, building on the NFC tag payload introduced in 1.4.1 [24]; the current release listed by the Matter Handbook is 1.6.0 [23].

### How Home Assistant turns discovery into config flows

An integration does not scan. It declares matchers in `manifest.json`, HA runs the discovery integrations, and a match starts the integration's config flow at the step named after the source: `async_step_zeroconf`, `async_step_ssdp`, `async_step_dhcp`, `async_step_usb`, `async_step_bluetooth`, `async_step_homekit`, or `async_step_integration_discovery` when another integration found the device [11].

The step receives a typed service-info object: host, port, hostname, name, type and TXT properties for zeroconf; SSDP headers and the parsed UPnP description; IP, hostname and MAC for DHCP; device path, VID, PID, serial, manufacturer and description for USB; the full advertisement object for Bluetooth [11]. The step sets a unique id, aborts if that id is already configured, and otherwise shows a confirmation form; the documentation is explicit that a discovery step must never create an entry by itself [13].

Dedupe happens at two levels. HA does not start a second flow with the same discovery data while one is in progress, and an integration whose device can be found several ways can implement `is_matching` so two in-flight flows for the same device collapse into one [11][13]. When a user ignores a discovered device, HA writes an ignored config entry keyed by the unique id and stops offering it [11]. A known device that reappears at a new address updates the existing entry instead of creating a new one [11].

Zabbix's low-level discovery has the same shape: a rule returns rows, and item, trigger, graph and host prototypes decide which objects get created [32].

## What it means for Totem

Discovery is not a core concern. Every path above is a protocol with its own socket, radio or bus, lifetime rules and failure modes, which is what an adapter is for. The core needs no discovery type, no matcher registry and no scanner: it needs a schema, and the existing bus does the rest.

The shape is two families of adapter. **Transport adapters** own one discovery mechanism and emit candidates: `mdns`, `ssdp`, `dhcp`, `ble`, `usb`. **Protocol adapters** consume candidates and, if the user agrees, claim them: `hue`, `matter`, `esphome`, and anything third parties add. A protocol adapter may sit above a transport adapter and own child adapters in turn; that is principle 2's stacking applied to discovery.

| Discovery idea | Totem shape |
| --- | --- |
| a scanner | an adapter with a capability grant and `discovery.candidate@1` outputs |
| a matcher | a route on `discovery.candidate@1` with a predicate, owned by the protocol adapter |
| a config flow's discovery step | a handler for `discovery.claim.request@1` on the protocol adapter |
| a discovered device | a candidate event, not a thing |
| a configured device | a thing with a path and a stable id, created by the claiming adapter |
| an ignored device | a record in a policy or storage adapter, not in the core |
| a rescan | a `discovery.probe.request@1` event into the scanner adapter |

A candidate is an event with no path of its own and no identity. It says that an adapter observed something at a time, on an interface, with these attributes, and that the observation expires at a stated time. It carries the observer's path, not a thing path.

A worked example. The `mdns` adapter sees `_hue._tcp.local` and emits a candidate whose TXT hints include the bridge id. The `hue` adapter has a route for that service type, asks the user to press the link button (an `ask` grant), and only after the bridge answers does it create the bridge thing and its child light adapters. In the same second, the `mdns` adapter sees `_matterc._udp`, and the `matter` adapter matches on the `D` discriminator, asks for the setup code, runs PASE, and creates a node thing only when commissioning completes. Neither the `mdns` adapter nor the core knows what a bridge or a Matter node is.

This also settles push versus pull. mDNS announces and answers queries, SSDP notifies and answers searches, DHCP is captured passively or polled from leases, BLE is scanned passively or actively, USB is enumerated and watched for hot-plug, Matter is queried and later resolved. All of them produce the same candidate schema, so a flow never learns which mechanism noticed a thing.

Flows get two shapes for free. A flow can subscribe to `discovery.candidate@1` and notify a person, which is the aggregate-first behaviour of principle 7. Or a flow can emit a claim request when a candidate matches its own rules, which is the "anything drives anything" end state, subject to the same grants as any other request.

## Design implications

1. **Add one schema, not one primitive.** Define `discovery.candidate@1` and `discovery.candidate.gone@1`. A candidate carries `transport`, `observer` (the adapter path), `scope` (interface, radio or bus), `fingerprint`, `first_seen`, `last_seen`, `expires_at`, `locator` (address and port, device node, BLE address, URL), `hints` (TXT, headers, AD elements, VID/PID/serial, discriminator), an optional display `name`, and `confidence` (`observed` or `inferred`). Nothing about it is a thing id or a path.

2. **Keep transports and protocols in separate adapters.** `mdns` should not know what Hue is, and `hue` should not open a multicast socket. Protocol adapters declare routes on candidate fields and stack on the transport adapters they need. Matter, Hue and ESPHome can then reuse the same `mdns` candidates without touching it.

3. **Allow one scanner instance per transport and scope, by configuration, not by privilege.** Several mDNS responders on one host are a known problem [14], and a radio is one resource. Ship one `mdns`, one `ble` per radio and one `ssdp` per interface, and let other adapters stack on them through candidate routes. This is configuration, not a privileged code path: any adapter with the grant may take the socket, and a second instance should warn rather than fail.

4. **Scope every scanner with a grant, and make the invasive modes separate grants.** An mDNS or SSDP adapter gets specific interfaces; a BLE adapter gets a specific radio and passive scanning by default; active scanning, DHCP packet capture and USB enumeration are separate capabilities. Active BLE scanning transmits, DHCP capture reads other people's traffic, and USB enumeration sees every device on the bus, so none of them should arrive with a generic "network" grant.

5. **Fingerprint for dedupe, never for identity.** The fingerprint should be a hash of the fields the transport offers, scoped to the observer and interface, and treated as disposable. It collapses re-announcements and correlates a candidate with its own `gone` event. The thing id is minted by the claiming adapter after it has read something the protocol considers stable, such as a Matter node id and fabric, a bridge id, or a serial number that passed a uniqueness check [17]. This keeps identity separate from the path, so a swapped device does not inherit the old one's grants.

6. **Give every candidate an expiry, and emit the end.** Use the transport's own lifetime where it has one: mDNS TTLs and goodbye packets [1], SSDP max-age and byebye [3], BLE's learned advertising interval [15], USB removal [17]. Where the transport has no presence signal, such as DHCP, say so in `confidence` and expire on a short policy window. A single missed advertisement is not an absence; HA needs up to five minutes and a learned interval to decide a BLE device is gone [15].

7. **Coalesce at the adapter and use the `latest` delivery class.** Emit on first sight, on a material change (address, TXT, AD bytes, commissioning mode) and on expiry, not on every packet. Candidates are not history and should not be recorded by default; an mDNS-rich network produces a steady stream of re-announcements and cache maintenance queries [1]. A recorder that wants them can subscribe explicitly, and a storage adapter that keeps them is a privacy decision, not a default.

8. **Make the claim a request event with a deadline.** `discovery.claim.request@1` should reference the candidate by observer and fingerprint, optionally name an existing thing for a rebind, and be answered by the claiming adapter with a result event. If no adapter has a route, the bus's existing `no_route` rejection tells the caller that nobody knows how to claim it (PRIMITIVES.md, invariant 6). Anything that needs a secret or has a physical effect goes through an `ask` grant; nothing about discovery bypasses the normal permission path.

9. **Keep secrets out of candidates and out of storage.** A Matter setup code, a Wi-Fi passphrase and a pairing PIN are not discovery data. They belong in an `ephemeral` schema on the claim request, never in `hints`, never in the event log, and never delivered to a storage or LLM adapter, following invariant 11 of the primitives draft. Re-commissioning means asking the user again unless a vault adapter is installed with explicit consent.

10. **Treat every candidate field as hostile text.** Instance names, TXT values, SSDP description fields and BLE local names are attacker-controlled strings on an unauthenticated link [1][3]. Mark candidates `external_untrusted` in the provenance envelope, never interpolate a device name into a path, a prompt or a shell command, and never let an LLM-derived request act on a candidate without a human grant. The SSDP `LOCATION` URL deserves its own rule: fetch it only through the granted egress path, only to LAN destinations, with redirects and body size capped [3].

11. **Make manual add the same path, and keep discovery removable.** A user typing an address, a serial port or a Matter setup code should produce the same claim request a candidate would. That keeps principle 8 true when every discovery adapter is removed, and it makes discovery an optimisation rather than a lifecycle stage: bank feeds, calendars and LLMs have nothing to discover and must not be forced through it.

## Open questions

1. **Which discovery adapters ship enabled by default?** Options: none (the user adds them), the three local ones (mDNS, SSDP, USB), or all five. Recommendation: enable `mdns` and `ssdp` on user-enabled LAN interfaces and `usb` for serial devices, and leave `dhcp` and `ble` off until granted. The first three are local by default: `mdns` sends queries and announcements on those interfaces, `ssdp` sends M-SEARCH and NOTIFY on them, and `usb` enumerates devices on the host bus. `dhcp` captures other people's traffic and `ble` can transmit over the air, so both wait for a grant.

2. **Should a claim ever happen without a person?** Options: always confirm, as HA does [13]; auto-claim for adapters that declare it and for devices with no secret and no physical effect; or an agent proposes and a person approves. Recommendation: confirm in v1, then allow per-adapter auto-claim as an explicit manifest capability with the same grant check. Principle 10 argues for automation, but silently claiming a neighbour's device is hard to undo.

3. **Where does the live candidate table live?** Options: retained `discovery.candidate@1` events, a built-in index adapter, or nothing (subscribers keep their own). Retained events reuse invariant 5 but are keyed by thing id, and a candidate has no thing id. Recommendation: a removable `discovery.index` adapter that holds the current table in memory, with candidates themselves as `latest` events. That keeps the core storage-free and gives agents one place to query.

4. **How long are candidates kept, and who can see them?** Device names and BLE addresses reveal people and rooms. Options: memory only, a short rolling history, or full retention. Recommendation: memory only by default, with retention and agent visibility behind a grant. This follows principle 8 and avoids building a movement log by accident.

5. **Do we keep a Matter setup code for re-commissioning?** Options: never, ask every time; keep it in the vault adapter; keep it in the Matter adapter. Recommendation: never by default. The code is a bearer secret, and re-entry is rare.

6. **What about devices on another VLAN or subnet?** mDNS is link-local by design [1]; SSDP is normally confined to the local network, but that is not guaranteed: its TTL is configurable and the spec defines a site scope, so multicast routing can carry it across subnets [3]. A relay or reflector would be a new adapter with its own trust issues. Recommendation: out of scope for v1; if it is added, make it an explicit `mdns-relay` adapter with per-interface grants rather than a core feature.

7. **Is "candidate" allowed as a new word?** It is a schema name, not a primitive, but it is still a noun people will use. Options: keep `candidate`, call it `discovery.offer`, or avoid naming it in user-facing copy. Recommendation: keep `candidate` in schemas and adapter code, and let clients say "found" or "available" to people. No seventh primitive is needed.

## Sources

1. RFC 6762, Multicast DNS — https://www.rfc-editor.org/rfc/rfc6762.txt
2. RFC 6763, DNS-Based Service Discovery — https://www.rfc-editor.org/rfc/rfc6763.txt
3. UPnP Device Architecture 2.0 (17 April 2020) — https://openconnectivity.org/upnp-specs/UPnP-arch-DeviceArchitecture-v2.0-20200417.pdf
4. RFC 2132, DHCP Options and BOOTP Vendor Extensions — https://www.rfc-editor.org/rfc/rfc2132.txt
5. Juniper Networks, DHCP Fingerprint Forwarding — https://www.juniper.net/documentation/us/en/software/junos/dhcp/topics/topic-map/dhcp-fingerprint-forwarding.html
6. Bluetooth SIG, The Bluetooth LE Primer — https://www.bluetooth.com/bluetooth-le-primer/
7. Bluetooth SIG, Enhancing device privacy with Bluetooth Randomized RPA Updates (14 May 2025) — https://www.bluetooth.com/blog/enhancing-device-privacy-and-energy-efficiency-with-bluetooth-randomized-rpa-updates/
8. USB 2.0 Specification (June 2025 download, USB-IF) — https://www.usb.org/sites/default/files/usb_20_20250603.zip
9. USB-IF, Defined Class Codes (last updated 22 September 2023) — https://www.usb.org/defined-class-codes
10. usb.ids, Linux USB ID database — http://www.linux-usb.org/usb.ids
11. Home Assistant Contributors, Discovery — https://contributors.home-assistant.io/core/integrations/discovery/
12. Home Assistant Contributors, The integration manifest — https://contributors.home-assistant.io/core/integrations/manifest/
13. Home Assistant Contributors, Config flow — https://contributors.home-assistant.io/core/integrations/config-flow/
14. Home Assistant Contributors, Network discovery — https://contributors.home-assistant.io/core/integrations/network-discovery/
15. Home Assistant Contributors, Bluetooth integrations — https://contributors.home-assistant.io/core/integrations/bluetooth/
16. Home Assistant core, `components/dhcp/__init__.py` — https://github.com/home-assistant/core/blob/dev/homeassistant/components/dhcp/__init__.py
17. Home Assistant core, `components/usb/__init__.py` — https://github.com/home-assistant/core/blob/dev/homeassistant/components/usb/__init__.py
18. Home Assistant core, `components/zeroconf/__init__.py` — https://github.com/home-assistant/core/blob/dev/homeassistant/components/zeroconf/__init__.py
19. Home Assistant core, `components/ssdp/scanner.py` — https://github.com/home-assistant/core/blob/dev/homeassistant/components/ssdp/scanner.py
20. Home Assistant, DHCP integration — https://www.home-assistant.io/integrations/dhcp/
21. Matter Handbook, Discovery — https://handbook.buildwithmatter.com/how-it-works/discovery/
22. Matter Handbook, Commissioning — https://handbook.buildwithmatter.com/how-it-works/commisioning/
23. Matter Handbook, Specification (latest release) — https://handbook.buildwithmatter.com/specification/
24. Connectivity Standards Alliance, Matter 1.6 release (17 June 2026) — https://csa-iot.org/newsroom/matter-1-6-enables-more-intuitive-setup-multi-ecosystem-experiences-and-context-driven-control/
25. connectedhomeip, `src/lib/dnssd/Constants.h` — https://github.com/project-chip/connectedhomeip/blob/master/src/lib/dnssd/Constants.h
26. connectedhomeip, `src/lib/dnssd/TxtFields.h` — https://github.com/project-chip/connectedhomeip/blob/master/src/lib/dnssd/TxtFields.h
27. connectedhomeip, `src/ble/BleUUID.h` — https://github.com/project-chip/connectedhomeip/blob/master/src/ble/BleUUID.h
28. connectedhomeip, `src/ble/CHIPBleServiceData.h` — https://github.com/project-chip/connectedhomeip/blob/master/src/ble/CHIPBleServiceData.h
29. RFC 9665, Service Registration Protocol for DNS-Based Service Discovery (June 2025) — https://www.rfc-editor.org/rfc/rfc9665.txt
30. Apple Support, Use private Wi-Fi addresses on Apple devices — https://support.apple.com/en-us/102509
31. Android Open Source Project, Implement MAC randomization — https://source.android.com/docs/core/connect/wifi-mac-randomization
32. Zabbix documentation, Low-level discovery — https://www.zabbix.com/documentation/current/en/manual/discovery/low_level_discovery
33. Silicon Labs, Advertising Data Basics — https://docs.silabs.com/bluetooth/latest/bluetooth-fundamentals-advertising-scanning/advertising-data-basics
