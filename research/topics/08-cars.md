# Cars: Tesla Fleet, Smartcar, OEM APIs and OBD-II

## Summary

- A car reaches Totem by one of four routes: an OEM cloud API, an aggregator, the OBD-II port through an ELM327-class dongle, or the in-vehicle CAN bus. They differ in authority, latency, cost and safety.
- Tesla is the most documented: OAuth scopes, a P-256 virtual key, signed commands through a local proxy, paid polling, and optional push telemetry over a public mTLS WebSocket [1][4][6][7].
- Smartcar normalises 37 brands and 90+ signals and commands behind one REST API, but it holds the OEM credentials, charges per vehicle, and still inherits Tesla virtual keys and Rivian Bluetooth pairing [13][18][20][22][23].
- Home Assistant shows the ceiling of cloud polling: Tesla every 10 minutes while awake, Volvo every 1 to 30 minutes, many entities but no real-time events, and explicit wake and sleep caveats [32][33].
- For Totem the car is not a type. It is a thing with generic parameters (position, level, locked, charging, climate) supplied by an adapter stack, with waking, commands and privacy handled by the adapter and the permission layer.

## How it works

### Tesla Fleet API

Tesla's Fleet API is a data and command service for Tesla vehicles and energy devices. A developer registers an application, chooses OAuth scopes, publishes an EC P-256 public key at a fixed well-known path on its domain, and registers in each region [1][5][9]. Scopes separate device data, location, commands, charging commands and energy settings, with some reserved for partner tokens [2]. China uses a separate developer account, application and base URL [9]. All use is governed by the Fleet API Agreement, and Tesla says violating accounts are banned without notice [12].

Commands are authorised twice. Tesla's servers require a valid OAuth token, and the vehicle requires the command to be signed by a private key whose public key is in its keychain [10]. Pairing is user-in-the-loop: the owner approves the application's domain in the Tesla app, and the key is installed on the car [5]. A car supports at most 20 keys [3]. The owner revokes access by deleting the key on the car's Locks screen [5]. The same key is required before a car accepts a Fleet Telemetry configuration [6].

The signed-command proxy. Tesla's Vehicle Command Proxy exposes the same REST command endpoints and signs each request with the application's private key before forwarding it; a command that is not signed is rejected by the car and performs no action [4]. The reference implementation is `tesla-http-proxy` in Tesla's vehicle-command repository: it takes an OAuth bearer token from the client, keeps the private key, terminates TLS (which cannot be disabled), and usually runs beside the client [10]. A Go library signs directly [10]. Pre-2021 Model S and Model X do not support the protocol and do not need the proxy [4][10].

Data paths. `vehicle_data` makes a live call to the car, and Tesla says it should not be polled regularly [3]. `vehicle_data_cached` returns the last data Tesla has, works while the car is asleep or offline, never wakes it, omits drive, location and media data, and may be hours old [3]. `wake_up` wakes the car [3]. `fleet_status` reports whether the car requires the command protocol, how many keys it has, and which telemetry client it runs [3]. Tesla says a wake can take 10 to 60 seconds, and that applications should check connectivity before paid reads, commands or wakes [8].

Fleet Telemetry. Instead of polling, the car opens a WebSocket to a server the developer hosts on the public internet, authenticated with mutual TLS [6][11]. The developer signs a field list through the command proxy; Tesla cannot edit it, and the car removes it if the granting scope is revoked [6]. The car batches fields into 500 ms buckets and sends a field only when its interval has elapsed and its value has changed. It buffers 5,000 messages while offline [6]. Telemetry is not a full replacement for `vehicle_data`, requires firmware 2024.26 or later when configured through the proxy, and a car can stream to five third-party applications [6].

Money and limits. Fleet API is pay-per-use with a $10 monthly discount. The default billing limit is 0, and an application without a payment method is disabled, and every response below HTTP 500 is billable [7]. Tesla's own example prices 1,211 commands at $1.21 [7]. Limits are tracked per device and per account and are shared across an account's applications: 60 realtime-data requests per minute, 60 cached-data requests per minute, 3 wakes per minute and 30 device commands per minute [7]. Authentication requests should stay below 20 per second [8].

### Smartcar

Smartcar is an aggregator. The owner goes through Smartcar Connect, logs into the OEM account and grants permissions; the application gets a Smartcar vehicle ID and uses an application-level token, valid for one hour, plus an `sc-user-id` header on commands [13][15]. Its Vehicle API lives at `https://vehicle.api.smartcar.com/v3`, and a separate Management API handles webhooks [13]. Permissions are OAuth-style scopes such as `read_battery`, `read_location`, `control_security` and `control_charge`; Smartcar recommends deriving the minimum scopes from the signals an application needs [14].

Data and commands. Smartcar publishes a signal schema with 19 groups, including Charge, Climate, Closure, Diagnostics, Location and TractionBattery, and its compatibility page lists 37 brands with 90+ signals and commands (checked 2026-12-01) [18][25]. Commands cover charging, charge limit, charge port, lock and unlock, navigation destination and charge schedules [15]. A command can return HTTP 202 even after waiting. The default wait is 60 seconds; `Prefer: wait` can raise it to 150. A 202 is not a failure: the body carries a pending execution and the client polls the execution URL until SUCCESS, FAILURE or EXPIRED. Commands do not return updated vehicle state, and a conflicting command returns 409 until the first finishes [15].

Webhooks. Smartcar recommends webhooks over polling. A subscription names trigger and subscribed signals; when a trigger changes, the delivery includes every subscribed signal plus a `triggers` array, and a first delivery establishes a baseline [16][17]. Deliveries are signed with HMAC-SHA256, must be answered within 15 seconds, and are retried three times; `eventId` is stable across retries and is the deduplication key [26].

Commercials and limits. The free plan includes one connected vehicle. The Build plan starts at $1.99 per vehicle per application per month and includes 100 commands per month across all vehicles [20]. Rate limits come in two kinds: an application-level 429, and a per-vehicle throttle that returns `Retry-After`. Smartcar says the per-vehicle limit exists to prevent 12 V battery drain and upstream rate-limit errors [21].

OEM setup still leaks through. Tesla commands need a virtual key; some 2020-and-earlier Model S and X instead use an in-car streaming toggle, and without it data refreshes only every five minutes while the car is awake [22]. Rivian commands need the owner's phone paired to the car over Bluetooth, with a maximum of four paired devices, and only lock/unlock, start/stop charge and set charge limit are supported [23].

Privacy. Smartcar describes itself as the processor and the developer as the controller. It says it does not store vehicle information processed through the platform for longer than 90 days, and that API server logs are deleted within 90 days [24].

### Other OEM APIs

| OEM | Interface | Access | What the docs expose | Notes |
| --- | --- | --- | --- | --- |
| Ford | Ford developer marketplace and telematics APIs [27][28] | An active developer account; the API pages are not public [27] | Token auth, vehicle metadata, a status endpoint with a `signalFilter`, historical signals, and health alerts with DTCs [28] | Fleet-oriented signal list rather than a car object [28] |
| GM | GM developer APIs and OnStar API plans [29][30] | Approved customers and partners [29] | OnStar plans; the higher tiers add location, vehicle access and remote commands [30] | Fleet-first packaging, not a consumer tier [30] |
| Volvo | Connected Vehicle API with OAuth2 [31] | Volvo developer portal application [31] | Vehicle data and commands [31][33] | Home Assistant reports a 10,000 requests/day cap per application [33] |
| Rivian | No public developer API found; the mobile app's GraphQL API is documented unofficially [35][36] | Community documentation only [35][36] | Vehicle state, charging and controls through GraphQL, with protobuf "Parallax" messages over WebSocket [35] | Rivian does not maintain the documentation [35] |

### Home Assistant

Home Assistant's Tesla Fleet integration was introduced in 2024.8 and is cloud polling. It polls each vehicle every 10 minutes while the car is awake, to stay inside Tesla's $10 monthly credit. It generates a private key in its config directory, requires the matching public key on the user's domain and installed on each car, and exposes binary sensors, buttons, climate, covers, a device tracker, locks, a media player, numbers, selects, sensors, switches and an update entity [32]. The entity list includes a Wake button, which makes waking visible rather than a hidden side effect [32]. Home Assistant notes that constant polling prevents most pre-2021 Model S and X cars from sleeping, and pauses polling after 15 minutes of inactivity on those models [32].

Home Assistant's Volvo integration was introduced in 2025.8 and is also cloud polling, with different intervals per data class: every 30 minutes for connectivity, diagnostics, tyres and warnings; every 15 minutes for brakes, engine warnings, location and odometer; every 2 minutes for energy, engine, fuel and statistics; and every minute for doors, lock and windows [33]. It warns that the maximum is 10,000 requests per day, that one poll is about a dozen calls, that it cannot start or stop charging (use the charger integration), that honk and flash have caused 12 V drain, and that the official Volvo app has a richer API [33].

The rest is uneven: BMW's page is marked removed [34], and FordPass, OnStar, Mercedes-Benz, Rivian and Smartcar have no core page on the slugs I checked, with community integrations filling some gaps [47][48][49]. Home Assistant turns each car into dozens of entities and a sampled cloud state, not one thing with events.

### OBD-II and ELM327

OBD-II is a legislated diagnostic interface, not a car API. It standardises the connector, the protocols, the message format and a candidate list of parameters, but only emissions-related data is required to be available [37]. The connector sits near the steering wheel, pin 16 often supplies battery power even with the ignition off, and on CAN cars pins 6 and 14 are typically CAN-H and CAN-L [39]. Since 2008, CAN has been the mandatory lower-layer protocol for OBD-II in cars sold in the United States, at 250 or 500 kbit/s, with 11-bit or 29-bit identifiers and 8-byte diagnostic frames [39]. Requests normally go to the functional identifier 0x7DF, and responses come from 0x7E8 to 0x7EF [39].

SAE J1979 defines ten diagnostic services, usually called modes. Mode 01 is current live data, mode 03 reads stored diagnostic trouble codes, and mode 09 returns vehicle information including the VIN [37][38][39]. Each mode has parameter IDs, each PID has a scaling formula, and a vehicle need not support every PID; manufacturers may add proprietary ones [37][39]. Almost no modern EV answers the standard OBD-II requests; EVs mostly use OEM-specific UDS instead [39]. In many newer cars a gateway blocks proprietary CAN traffic at the OBD port and exposes only OBD-II [39].

ELM327 is a microcontroller that translates OBD to a serial interface. It speaks a Hayes-like AT command set, detects the OBD protocol automatically, and supports J1850 PWM and VPW, ISO 9141-2, KWP, ISO 15765-4 CAN and J1939 [40][41]. ELM Electronics announced in June 2020 that it would close in June 2022, so a current "ELM327" dongle is usually a third-party implementation or clone, not the original chip [40]. A dongle is a small computer on the diagnostic bus with Bluetooth, Wi-Fi or USB; a USENIX study treated wireless OBD-II dongles as a new over-the-air attack surface [45].

### CAN bus

CAN is a differential, multi-master bus. Every node hears every frame; the 11-bit or 29-bit identifier doubles as priority, and arbitration is lossless, so the lowest identifier wins [43]. A classic frame carries up to 8 data bytes; CAN FD raises that to 64 and can switch to a faster data phase [43]. Conventional CAN does not authenticate senders, as OWASP's automotive guidance states, and it recommends AUTOSAR Secure Onboard Communication where the platform supports it [44]. OEM CAN traffic is typically 1,000 to 2,000 frames per second, and it is proprietary: without the OEM's database or reverse engineering, the bytes are opaque [39].

On Linux, SocketCAN exposes CAN as network interfaces. A raw CAN socket receives frames directly, and the interface is configured with a bitrate [42]. A car's OBD port usually gives only the diagnostic bus, not the body or powertrain buses behind the gateway [39].

### Waking and privacy

A sleeping car draws less power; waking it costs energy, time and sometimes money. Tesla limits wakes to 3 per minute, bills them, and says a wake can take 10 to 60 seconds [3][7][8]. The live `vehicle_data` call reaches the car, while the cached endpoint never wakes it [3]. Home Assistant pauses polling for pre-2021 Model S and X because polling prevents sleep [32]. Smartcar throttles per vehicle specifically to avoid 12 V drain [21]. Volvo's Home Assistant integration warns that honk and flash have caused 12 V drain [33]. A read is not free.

A car API exposes location, driving behaviour and charging, and Smartcar can also return the connected account's email and phone [2][14]; trips, home and work are inferences from location, not separate fields. Tesla separates location from device data and commands, and a vehicle share marked `hide_private` cannot receive location even if the location scope is granted [2][3]. The virtual key is a strong control because it is approved in the car and revoked in the car [5]. Tesla puts privacy-law compliance on the developer and says keys belong in a KMS or HSM and should not be transmitted unencrypted [8]. Its telemetry README adds that telemetry can reveal driver behaviour even without location, so collect only what you need and allowlist VINs [11]. Smartcar's 90-day retention and processor/controller split is a different model: the aggregator holds the pipe, and the developer is the controller [24]. OBD and CAN are the opposite: the data stays local, but the dongle is an attack surface and CAN has no authentication [44][45].

## What it means for Totem

Adapters. A Tesla adapter is a stack: an account adapter holds the OAuth refresh token and the P-256 key; a vehicle adapter per VIN exposes the thing; a transport adapter is cloud polling, Fleet Telemetry or Bluetooth LE; a signer adapter holds the key and signs commands. Smartcar is a second stack with the same shape but a different credential model: the account adapter holds a Smartcar application token, and the OEM login lives inside Smartcar. An OBD adapter is a local stack of serial transport, ELM327 command interpreter and PID decoder. A CAN adapter is lower still and should be separate from OBD because its risk is different. None of this belongs in the core.

Things. The car thing should have parameters, not a car class. Illustratively: `position`, `locked`, `battery.level`, `charging.state`, `climate.inside_temperature`, `distance.total`, `tyre.pressure.*` and `online`, plus native namespaced extras such as `tesla.charge.amps`. `position` is the same primitive as a phone's; `locked` is the same as a door lock; `battery.level` is the same as a laptop's. That is what lets a car drive a porch light without the core knowing what a car is. Adapters may expose COVESA VSS-style paths as parameter names, because VSS is an open data model for vehicle signals, but the core should not require it [46].

Events. Every poll, telemetry record and command result becomes an event: `thing.state.changed`, `connectivity.changed`, `command.requested`, `command.accepted`, `command.rejected`, `command.completed`, `wake.started`, `wake.finished` and `quota.exceeded`. A derived `trip.started` or `trip.ended` can come from a flow or an adapter, not the core. Events carry source, timestamp, thing, parameter, old and new value, and confidence; a cached read is marked as cached and aged [3].

Flows. A calendar event at 08:00 preheats the car at 07:40; solar surplus starts charging or raises the limit; the last person leaving home locks the car; the car entering the home geofence turns on the porch light; an agent asks "is it plugged in and what is the range?" and gets a cached read without a wake. Commands are asynchronous: a flow emits a command request, the adapter emits accepted, and a later state event proves the car changed. A flow must not treat HTTP 200 as proof [8][15]. A Tesla telemetry adapter and a Tesla polling adapter should emit the same events, as should a Smartcar webhook adapter and a Smartcar REST adapter; the differences are cost, latency and completeness, not flow-visible types.

## Design implications

1. **No car type in the core.** Define a small parameter vocabulary and let adapters map into it, keeping native names and units alongside. If a car needs a parameter the vocabulary lacks, add a generic one, not a car-specific branch.
2. **Make wake an explicit capability with a cost and latency estimate.** Never let a read wake a car implicitly. Default reads to cached state, expose `online` and `asleep` as first-class state, give each car a wake budget, and emit an event when it is spent [3][7].
3. **Model commands as request, acknowledgement and completion events.** Give every command an idempotency key, record actor, intent, parameters, provider response and observed outcome, and reconcile by reading state. Treat a timeout as unknown, not as failure [8][15].
4. **Keep credentials and signing in the adapter.** Use distinct credential types for OAuth refresh tokens, P-256 signing keys and mTLS certificates. Use per-installation keys, not one shared Totem key: one Tesla key can command every car that paired it, and a car holds at most 20 keys [3][5].
5. **Put the signer behind its own least-privilege boundary.** The command proxy holds a private key and terminates TLS [10]. If Totem runs one, it should be loopback-only, per-installation, and unable to read the rest of the adapter's state. Flows call `lock`, never `signed_command`.
6. **Enforce provider quotas at the adapter edge.** Give each thing and provider a budget, respect documented intervals and `Retry-After`, and emit `quota.exceeded`. Tesla's ceiling is 60 realtime requests per minute and 3 wakes per minute [7]; Volvo's is 10,000 requests per day per application [33].
7. **Discover capabilities instead of assuming them.** Tesla's `fleet_status` reports protocol requirement, key count and telemetry version [3]. Smartcar's compatibility API reports support by make, model, year, region and powertrain, is updated daily, and is best cached for 24 hours [19]. Volvo's support varies by model and year [33].
8. **Treat OBD and CAN as read-only in v1.** OBD is a small, standard window that often excludes EVs [39]; raw CAN is proprietary, unauthenticated and safety-critical [39][44]. Use separate OBD and CAN adapters, require an explicit high-risk permission for any write, and never let a flow inject arbitrary frames.
9. **Make location a protected parameter.** Require a per-consumer grant for location, default to no history, redact VIN and coordinates in logs, and let a storage adapter enforce retention. Tesla's `hide_private` flag and Smartcar's `read_location` scope show that a provider can enforce some of this, but not all [3][14].
10. **Prefer official APIs; make unofficial adapters visibly unofficial.** Rivian's app API is community-documented and can change without notice [35][36]. An adapter that depends on it should be installable, flagged and disabled by default, not shipped as a supported path.
11. **Link duplicate cars, do not merge them.** The same VIN can arrive through Tesla direct and Smartcar; keep a `same_as` link and let the user choose the primary.

## Open questions

1. **Who owns the Tesla developer app and signing key?** Options: each installation registers its own Tesla app and key; Totem runs one shared app and key; or Totem hosts an app per user. Per-installation keys keep a Totem breach from commanding every user's car, and they fit the principle that the adapter holds the connection, but onboarding needs a domain and a public key. A shared app is easiest and worst. Recommendation: per-installation apps with a setup helper, and no shared key.
2. **Where does Fleet Telemetry terminate?** Options: poll only; each installation hosts a public mTLS endpoint; or Totem operates a relay. Polling is simplest but sampled and pays per poll. Self-hosting gives real push but needs a public endpoint and certificates at home. A relay gives push without home hosting but makes Totem a data processor with plaintext vehicle data. Recommendation: polling first, then an optional self-hosted telemetry adapter, and a relay only with explicit opt-in and a clear retention policy.
3. **Do we support unofficial OEM APIs?** Options: never; community-only; first-class. Recommendation: community-only, flagged and disabled by default. The Rivian app API is undocumented by Rivian and the Tesla Owner API is being displaced by signed commands [10][35].
4. **Do we ever write to CAN?** Options: never; only through a dedicated adapter with per-action approval; general write access. Recommendation: never in v1, and only the middle option later. The bus has no sender authentication and carries safety functions [44].
5. **Do we adopt a standard vehicle vocabulary?** Options: free-form parameter names; an optional VSS mapping; VSS as the required schema. Recommendation: the middle. Adapters may expose COVESA VSS paths, but the core stays generic and does not require VSS [46].
6. **What is the default wake policy?** Options: never wake automatically; wake for any command; wake on a schedule. Recommendation: never automatically; wake only for an explicit command or an explicit refresh, with a per-car daily budget and a visible estimate [7][8].

## Sources

1. Tesla Fleet API, "What is Fleet API?" — https://developer.tesla.com/docs/fleet-api/getting-started/what-is-fleet-api
2. Tesla Fleet API, "Authentication" — https://developer.tesla.com/docs/fleet-api/authentication/overview
3. Tesla Fleet API, "Vehicle Endpoints" — https://developer.tesla.com/docs/fleet-api/endpoints/vehicle-endpoints
4. Tesla Fleet API, "Vehicle Commands" — https://developer.tesla.com/docs/fleet-api/endpoints/vehicle-commands
5. Tesla Fleet API, "Developer's Guide to Virtual Keys" — https://developer.tesla.com/docs/fleet-api/virtual-keys/developer-guide
6. Tesla Fleet API, "Fleet Telemetry" — https://developer.tesla.com/docs/fleet-api/fleet-telemetry
7. Tesla Fleet API, "Billing and Limits" — https://developer.tesla.com/docs/fleet-api/billing-and-limits
8. Tesla Fleet API, "Best Practices" — https://developer.tesla.com/docs/fleet-api/getting-started/best-practices
9. Tesla Fleet API, "Regions and Countries" — https://developer.tesla.com/docs/fleet-api/getting-started/regions-countries
10. teslamotors/vehicle-command, README — https://github.com/teslamotors/vehicle-command
11. teslamotors/fleet-telemetry, README — https://github.com/teslamotors/fleet-telemetry
12. Tesla Fleet API, "Legal" — https://developer.tesla.com/docs/fleet-api/getting-started/legal
13. Smartcar, "Smartcar API Overview" — https://smartcar.com/docs/api-reference/intro
14. Smartcar, "Permissions" — https://smartcar.com/docs/api-reference/permissions
15. Smartcar, "Commands Overview" — https://smartcar.com/docs/api-reference/commands/overview
16. Smartcar, "Webhooks Overview" — https://smartcar.com/docs/integrations/webhooks/overview
17. Smartcar, "VEHICLE_STATE Event" — https://smartcar.com/docs/api-reference/webhooks/events/vehicle-state
18. Smartcar, "Compatible Brands" — https://smartcar.com/product/compatible-vehicles
19. Smartcar, "Compatible Vehicles" (Compatibility API) — https://smartcar.com/docs/api-reference/compatible-vehicles
20. Smartcar, "Pricing" — https://smartcar.com/pricing
21. Smartcar, "Rate Limit Errors" — https://smartcar.com/docs/errors/api-errors/rate-limit-errors
22. Smartcar, "Tesla Virtual Keys" — https://smartcar.com/docs/connect/other-actions/tesla-virtual-key
23. Smartcar, "Rivian Bluetooth Pairing" — https://smartcar.com/docs/connect/other-actions/rivian-bluetooth-pairing
24. Smartcar, "End User Privacy Policy" — https://smartcar.com/legal/end-user-privacy
25. Smartcar, "Signals and Attributes Overview" — https://smartcar.com/docs/api-reference/signals/schema
26. Smartcar, "Webhook Delivery Behavior" — https://smartcar.com/docs/api-reference/webhooks/delivery-behavior
27. Ford Developer Marketplace, "APIs" — https://developer.ford.com/apis
28. Ford Developer, "Telematics example usage" — https://developerportal.ford.com/documentation-v2/Telematics/Getting%20Started/Example%20Usage.md
29. GM Developers, "Explore APIs" — https://developer.gm.com/explore-apis
30. GM Fleet, "OnStar API Services" — https://www.gmfleet.com/onstar/api-data-services
31. volvo-cars/developer-portal-api-samples, README — https://github.com/volvo-cars/developer-portal-api-samples
32. Home Assistant, "Tesla Fleet" — https://www.home-assistant.io/integrations/tesla_fleet/
33. Home Assistant, "Volvo" — https://www.home-assistant.io/integrations/volvo/
34. Home Assistant, "Removed integration" (BMW Connected Drive) — https://www.home-assistant.io/integrations/bmw_connected_drive/
35. RivDocs, "Unofficial Rivian API Documentation" — https://rivian-api.kaedenb.org/
36. kaedenbrinkman/rivian-api — https://github.com/kaedenbrinkman/rivian-api
37. Wikipedia, "On-board diagnostics" — https://en.wikipedia.org/wiki/On-board_diagnostics
38. Wikipedia, "OBD-II PIDs" — https://en.wikipedia.org/wiki/OBD-II_PIDs
39. CSS Electronics, "OBD2 explained" — https://www.csselectronics.com/pages/obd2-explained-simple-intro
40. Wikipedia, "ELM327" — https://en.wikipedia.org/wiki/ELM327
41. ELM Electronics, "ELM327 OBD to RS232 Interpreter" datasheet — https://www.cds.caltech.edu/~murray/dgc05/upload/a/a9/ELM327DS.pdf
42. Linux kernel documentation, "SocketCAN" — https://docs.kernel.org/networking/can.html
43. Wikipedia, "CAN bus" — https://en.wikipedia.org/wiki/CAN_bus
44. OWASP, "Automotive Security Cheat Sheet" — https://cheatsheetseries.owasp.org/cheatsheets/Automotive_Security_Cheat_Sheet.html
45. USENIX Security 2020, "Plug-N-Pwned: Comprehensive Vulnerability Analysis of OBD-II Dongles" — https://www.usenix.org/conference/usenixsecurity20/presentation/wen
46. COVESA, "Vehicle Signal Specification" — https://covesa.global/project/vehicle-signal-specification/
47. alandtse/tesla, README — https://github.com/alandtse/tesla
48. wbyoung/smartcar, README — https://github.com/wbyoung/smartcar
49. marq24/ha-fordpass, README — https://github.com/marq24/ha-fordpass
