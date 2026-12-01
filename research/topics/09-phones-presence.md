# Phones and presence

## Summary

- The Home Assistant companion app is the most complete public phone adapter: it registers as a device, posts sensor and location updates to a per-device webhook, and receives notifications over a local WebSocket or a cloud push service [1][11].
- Phone presence is slow and lossy by design: iOS reports significant location changes at 500 m or more and no more than every five minutes, and throttles background pushes; Android batches sensor uploads on a 15-minute worker that Doze can defer [25][28][1][31].
- Home Assistant merges trackers into one `person` with a precedence rule: connection trackers (router, BLE) win at home, position trackers (GPS) win away [12].
- Indoor BLE presence fingerprints advertisements — iBeacon identifiers or IRK-resolved private addresses — and smooths RSSI into distance or room estimates [19][18][23][24].
- Wi-Fi presence is a link signal, not a location: routers time a client out (UniFi defaults to 300 s) and fail when the phone randomises its MAC [21][14].

## How it works

### Registration and transport

The companion apps talk to Home Assistant through the `mobile_app` integration, documented as a public API any app can use [11]. The flow is: discover the instance, log in with OAuth 2, register the device, and receive a webhook ID and optionally an encryption secret [11]. From then on the app posts sensor and location updates to that webhook; the webhook ID is the credential and no bearer token travels with it [11]. Notifications go the other way over the WebSocket or a push service [11].

That is the split Totem can copy: one transport, one credential, typed requests; the integration ships enabled by default [16]. Home Assistant names the handful of files behind it — registration endpoint, webhook, encryption helpers, WebSocket push, notify — so the surface is small enough to specify [11].

Onboarding expects iOS 16.4 or later, or Android 6 or later, and asks for background location during setup [15]. On Android 11 and later the first prompt only offers "while using the app"; the user must then allow "all the time" in system settings [15].

### Sensors and the update budget

The app exposes "several additional sensors" beyond location, and the list differs by platform [1]. iOS reports battery, Wi-Fi SSID and BSSID, connection type, activity, steps, focus, and a `last_update_trigger` sensor; Android adds doze and interactive state, notification and app-usage sensors, and Bluetooth sensors including an iBeacon transmitter and beacon monitor [1].

- iOS sensors update when location changes, periodically in the foreground, on pull-to-refresh, in the background "at a rate determined by iOS", and on demand via a shortcut or push notification [1]; longer refreshes are system-scheduled tasks of up to 30 seconds [27].
- Android sensors update on a 15-minute interval, with a low-priority foreground notification held during each interval so the system does not stop the worker; the user can choose Normal, Fast While Charging, or Fast Always, the last running every minute [1].
- Since 2025.5 not every sensor is enabled by default, and each sensor can be sent to some servers and not others [1].

Android's guidance is to use WorkManager for deferrable work and foreground services only for work the user expects immediately; a background app generally cannot launch a foreground service [30]. A phone adapter is therefore a scheduler as much as a reporter: its cadence is a user-visible setting, its background work is a privilege the OS can revoke, and its data arrives in batches whose observation times matter more than their arrival times.

### Location and geofencing

Location can arrive from entering or leaving a zone, an iBeacon, the app opening, a background fetch, a special notification, a URL handler, an X-Callback-URL, a significant location change, a manual refresh, or an Android intent [2]. The app exposes the cause as `sensor.last_update_trigger` [2].

- **Geofences.** At launch the iOS app sets up a geofence per zone and sends enter/exit events [2]. Android creates geofences from the same zones through Google's location service, which the docs describe as faster and more battery-friendly than polling [2]. Android apps may register at most 100 geofences per app per device user [32]; Home Assistant says it only creates geofences for the first 100 zones, and a zone with a trigger range creates two [2].
- **Significant location changes.** Outside the geofences, iOS delivers updates when the device moves 500 m or more, and apps "should not expect notifications more frequently than once every five minutes" [25]. If the app was terminated, the system relaunches it into the background on a new event, and the app must reconfigure monitoring on relaunch [25].

Apple limits region monitoring to 20 conditions of any type per app at once [26]. Home Assistant does not say what it does past that ceiling while claiming a geofence per zone [2]; the behaviour is unverified.

Two Apple documents give different bounds: the API reference says no more often than every five minutes [25], while Home Assistant quotes Apple's Energy Efficiency Guide as saying the system wakes the app at least every 15 minutes even when nothing moved [2]. A maximum rate and a minimum wake can both be true; either way the phone is a low-frequency, high-latency source.

Android's background location sensor uses Google's Fused Location API, typically delivering every 1–3 minutes and as often as every 30 seconds during navigation [2]. High-accuracy mode drops to a 5-second GPS update with a documented battery cost, and can be constrained to specific Bluetooth devices or zones [2]. Required accuracy is configurable per sensor, defaulting to 200 m [2].

Privacy is a setting, not a filter applied later: since core 2022.2 the app can send exact coordinates, zone name only, or nothing, per server [2]. Zone-name-only mode considers only that server's zones, and since core 2026.6.0 all matching zones are reported, including passive ones [2].

### Notifications, including actionable ones

Home Assistant models a notifier as a service (`notify.mobile_app_<device_id>`) and now also as an entity whose state is the last-send timestamp [3][17]. Payloads cover grouping, replacement by tag, clearing, colour, sticky and persistent flags, Android channels with importance and vibration, timeouts, attachments, and a URL to open on tap [3].

Actionable notifications are the interesting part. A notification carries an `actions` array; each action has an identifier and a title, and may request text input, require device unlock, or open a URI [4]. On tap, the app fires a `mobile_app_notification_action` event with the action identifier, any reply text, optional `action_data` on iOS, and the notification tag on Android [4]. Android allows three actions; iOS shows around ten before the system UI starts to scroll badly [4].

Home Assistant's guidance for request/response flows is to build a unique action identifier per run from the trigger context, then `wait_for_trigger` on an event filtered by it, because actions are otherwise shared across notifications and concurrent runs cross-fire [4]. The same docs list the failure modes: "single" mode blocks re-entry, "restart" orphans the older notification, and a timeout leaves a dangling notification [4].

Delivery is not free. Home Assistant Cloud push is limited to 500 notifications per day per device, resetting at midnight UTC; failed sends, critical alerts, and notification commands do not count [6]. Local Push over the WebSocket does not count at all, but works only on the internal URL with configured SSIDs, and on iOS only while the app is running [8]. iOS critical alerts bypass Do Not Disturb and the rate limit, and are the only notifications CarPlay will show [7]. Notification commands are a second channel: the message body is a command such as `request_location_update`, `command_ble_transmitter`, `command_dnd`, or `command_update_sensors` [5].

### Widgets

Widgets are a client surface with a hard refresh budget, and the platforms enforce it differently.

Android updates widgets every 30 minutes by default while the screen is on; real-time updates require the user to grant notification access, at some battery cost [9]. Widgets cover actions, entity state, media, cameras, templates, and to-do lists, and since Home Assistant 2025.12 an entity's more-info dialog can add one directly [9].

iOS lets WidgetKit decide: each widget gets a 24-hour budget based on how often it is visible, and a frequently viewed one typically gets 40 to 70 refreshes a day, roughly every 15 to 60 minutes [29]. Home Assistant tells users to expect "roughly every 15 minutes at best" and offers a silent `update_widgets` push, which iOS may still refuse [10]. Widgets require iOS 17, iPadOS 17, or macOS 14 [10].

### BLE presence

Bluetooth presence comes in two shapes: a beacon announcing a fixed identity, and a phone that does not want to be tracked.

The iBeacon format carries a UUID, a major, a minor, and a MAC address [19]. Home Assistant estimates distance from RSSI using the adapter with the best signal; the estimate assumes line of sight and is only useful for "immediate, near, far" judgements [19]. Beacons are not marked away immediately — it can take several minutes — and beacons with unstable major/minor values are removed once ten or more values have been seen for the same UUID [19].

Phones are harder because modern devices rotate their Bluetooth addresses. Home Assistant's Private BLE Device integration takes the device's Identity Resolving Key (IRK), resolves which rotating addresses belong to it, and reports presence, estimated distance, and signal strength [18]. Getting the IRK is the awkward part and is documented per platform: Keychain Access on macOS, a rooted Android config file or an HCI snoop log, and the registry on Windows [18].

- **Bermuda** uses ESPHome Bluetooth proxies and Shelly Gen2+ devices as receivers, does area-level presence rather than coordinates, supports iBeacon devices with randomised MACs, and supports IRK tracking through Private BLE Device [23]. It creates `device_tracker` entities that can be attached to a person [23].
- **ESPresense** is an ESP32 node reporting to Home Assistant through `mqtt_room` or its own companion [24]. Its docs say the two modes are not interchangeable: one node per room for room-level automations, or five to eight nodes per floor for X/Y coordinates [24]. It supports IRK enrolment and filters distance with a median pre-filter and a 1Euro filter [24].

The Android app can also be a beacon: an iBeacon transmitter sensor broadcasts every second, and a beacon monitor reports beacons in range with distances, holding a notification while scanning so background scanning stays reliable [1]. That makes the phone a moving beacon as well as a receiver.

### Wi-Fi and router presence

Router integrations infer presence from association. UniFi marks clients away 300 seconds after they were last seen by default, and its documentation is blunt about two failure modes: presence detection is incompatible with client MAC randomisation, which is on by default on most modern phones, and 802.11r fast roaming can leave clients stuck as "home" [21]. The integration can ignore clients with private MAC addresses rather than creating broken entities [21].

Scanning the network directly has the same problem: Home Assistant's Nmap tracker warns that phones usually turn Wi-Fi off when idle [22].

Home Assistant's device tracker model draws the distinction that matters. A tracker is either a **position** tracker, which reports coordinates, or a **connection** tracker, which reports whether a device is attached to a fixed thing and assumes the device is in that thing's associated zone, by default home [14]. The state is the name of the smallest zone the device is in, or `not_home`; `in_zones` lists every zone, smallest first [14]. Legacy trackers without those attributes are scheduled for removal in the first half of 2027 [14].

### Person and zone model

A zone is a circle: latitude, longitude, and a radius defaulting to 100 m [13]. The home zone cannot be deleted, always carries the installation's name, and cannot be passive; a passive zone is hidden from the frontend and excluded from tracker state but still usable in automations [13]. A zone's state is the number of persons in it, and zones provide entered, left, occupancy-detected, and occupancy-cleared triggers [13].

A person links a name, an optional user account, a picture, and a list of device trackers [12]. The rule for picking a person's state:

- if one or more connection trackers are connected, the most recently updated one wins;
- otherwise the most recently updated position tracker wins;
- otherwise the latest tracker with state `not_home` is used [12].

The person copies latitude, longitude, gps_accuracy, and `in_zones` from the winner [12]. The rule encodes real-world knowledge — a router says "home" more reliably than a stale GPS fix — but it is a heuristic, not a measurement, and it discards the losing trackers' evidence.

### What the platforms allow

| Surface | Practical limit | Source |
| --- | --- | --- |
| iOS location | 500 m and ≥5 min for significant change; 20 monitored conditions | [25][26] |
| Android location | 1–3 min typical; 5 s in high accuracy; 100 geofences | [2][32] |
| iOS widgets | 40–70 reloads per day, ≥5 min apart | [29] |
| Android widgets | 30 min unless notification access is granted | [9] |

## What it means for Totem

The phone breaks the easy assumptions: unreliable sources, unstable identities, a user who is not the device, and an interesting event ("she arrived") that is not the event that arrives (an advertisement 2.1 m from the kitchen proxy).

### Adapters

The phone should be a **bridge adapter**, like a Philips bridge: one instance owns the connection and the credential, and exposes child things. The companion app's handshake is the model — register, receive a credential, declare what you can report [11]. A Totem phone adapter would own a transport (webhook, WebSocket, or MQTT topic) and its credential, a manifest of things (the device, each sensor, the notifier), and a schedule, because cadence belongs to the adapter, not the core.

Presence should be a second adapter stacked on top: it consumes observations from any number of source adapters and emits presence events for one thing (a person, a pet, a car). Put the merge policy there, not in the core: it is still an adapter, one that ships in the box, so a household can replace Home Assistant's heuristic.

BLE is the clearest example of stacking in the system:

1. a radio adapter (ESPHome proxy, Shelly, USB dongle) reports advertisements with RSSI and a receiver id [23][20];
2. a decoder adapter parses iBeacon or BLE advertisement fields [19];
3. an identity adapter resolves a rotating address to a stable thing, using an IRK or a beacon's UUID/major/minor [18][19];
4. a range adapter turns RSSI into a distance or room, with calibration and filtering [24];
5. the presence adapter consumes those observations.

Each layer is independently replaceable, and none needs the core to know what a phone is.

Notifications are an output on the phone adapter, but not fire-and-forget: an actionable notification produces an inbound event when tapped [4]. The notifier is bidirectional, which principle 4 already allows.

### Flows

Flows should subscribe to **derived** presence events, not raw observations. A flow that says "when Ada arrives home, unlock the door" should not care whether the arrival came from a geofence, a router, or a BLE proxy. That is principle 5 applied at the right layer: the flow sees one event type and the adapter stack absorbs the difference.

The notification reply is the interesting flow primitive. Home Assistant's answer is a global event plus a unique action id, then a wait filtered on that id, with documented problems when runs overlap [4]. Totem can make the pair explicit: a step that sends a notification and suspends on a correlation id with a timeout, so the runtime — not the author — handles concurrency, cancellation, and dangling notifications.

A worked example:

1. A BLE proxy reports an advertisement; the identity adapter resolves it to Ada's watch; the range adapter places it in the hall.
2. The presence adapter merges that with a geofence exit from ten minutes ago and the router's link state, and emits `presence.arrived` for `person:ada` at `place:home`.
3. A flow turns on the hall light and sends a notification with two actions, "Unlock" and "Not now".
4. The user taps "Unlock"; the app emits `notification.action` with the correlation id; the flow resumes and unlocks the door.
5. If no answer arrives in two minutes, the runtime cancels the step and records the timeout instead of leaving the flow parked.

### Events

Presence needs three event families, and they should not be collapsed:

- **Observations** — what a source saw: a position fix, an RSSI sample, a link up or down, with accuracy, source, and the time the device observed it.
- **Presence transitions** — `presence.arrived`, `presence.left`, `presence.entered_place`, `presence.left_place`. These are derived and stable enough for flows.
- **Occupancy** — `place.occupancy_changed`, the count of people in a place, which Home Assistant exposes as the zone state [13].

Notifications add `notification.sent`, `notification.action`, and `notification.dismissed`; delivery receipts exist only where the platform reports them [4].

Every observation should carry `observed_at` (device clock), `received_at` (server clock), `source` (adapter and receiver), `accuracy`, and `stale_after`. Without those, a 15-minute-old Android batch looks identical to a live geofence event, and no merge can be correct.

### Things

| Home Assistant construct | Totem shape | Why |
| --- | --- | --- |
| `mobile_app` device | adapter instance with child things | one credential, one transport, many things [11] |
| `sensor.*` from the app | thing with parameters | same as any other sensor [1] |
| `device_tracker` | thing with place/position observations | state is a projection, not the data [14] |
| `person` | thing produced by a presence adapter | merge policy is adapter logic [12] |
| `zone` | place thing with geometry, radius, passive flag | zones are data other adapters reference [13] |
| notify service | output on the phone adapter | plus an inbound reply event [3][4] |
| widget | client subscription with a budget | a view over the stream [29] |

Three identities must stay separate: the adapter instance, the thing (this phone), and the person (Ada). Home Assistant ties them together through a user account and a person's tracker list [12]; Totem should make the links explicit rather than deriving them from names.

## Design implications

1. **Make the phone a bridge adapter with a manifest.** Registration returns a credential and the list of things the adapter exposes; the core stores nothing about phones. Sensor enablement, cadence, and per-server routing are adapter configuration, mirroring the app's settings [1].

2. **Ship presence as an adapter with ordered, inspectable rules.** Encode Home Assistant's precedence as data — connection trackers first at home, position trackers first away — plus hysteresis and a dwell time [12]. Publish which source won, so a wrong "away" is debuggable.

3. **Standardise an observation envelope.** Require `observed_at`, `received_at`, `source`, `accuracy`, and `stale_after` on every presence event. Order by observation time and accept late arrivals that revise state; never assume arrival order matches occurrence order.

4. **Separate link presence from location.** Model router and BLE-proxy sightings as `link.connected` / `link.disconnected` bound to a place, and only position fixes as coordinates. This is Home Assistant's position/connection split [14], and it prevents fake coordinates for devices that never reported any.

5. **Make places things, and geofences a per-device plan.** A place has geometry, a radius, and a passive flag [13]. The server computes which places a device watches, publishes the plan in its state, and respects platform ceilings: 20 conditions on iOS [26], 100 geofences on Android [32]. When the plan is truncated, say so rather than dropping zones silently.

6. **Give notifications a correlation id and the runtime an await primitive.** A notification action is a reply to a specific request, not a global event [4]. The flow engine should own the pending-request table, timeouts, and cancellation, so authors do not rebuild Home Assistant's context-id trick and its documented concurrency problems [4].

7. **Enforce location privacy in the adapter, by emitting two event types.** Emit coarse zone membership always, and coordinates only to subscribers holding an explicit grant, so the core routes generic events and learns nothing (principle 8). Home Assistant's exact / zone-only / never setting per server shows users want this granularity [2].

8. **Treat client surfaces as budgeted subscribers.** Widgets, watches, and lock screens should receive a coalesced snapshot with an `as_of` timestamp and small deltas: 40–70 reloads a day on iOS [29], 30 minutes by default on Android without notification access [9]. Always render staleness; a two-hour-old state shown silently is worse than one that says so.

9. **Resolve identity in its own adapter.** IRK resolution for rotating BLE addresses [18], iBeacon UUID/major/minor for beacons [19], MAC for routers where randomisation is off [21]. Without this layer, presence is per-address and forgets who anyone is when the phone rotates.

10. **Do not build a phone app or BLE firmware first.** Consume what exists: ESPHome proxies and Shelly devices as radios [23][20], ESPresense over MQTT for room positioning [24], router APIs for link presence [21], and an HA `mobile_app`-compatible endpoint so the existing app can report to Totem. Build an app only when compatibility blocks what the product needs, such as correlated replies.

## Open questions

- **Is a person a thing or a principal?** Options: (a) a thing with an explicit link to an auth principal; (b) a core identity concept. Recommendation: (a). Presence and authentication change for different reasons, and principle 6 says a person is a thing with parameters. The link must still be first-class so an agent can answer "who is this acting for".
- **Where does the merge policy live?** Options: (a) a shipped presence adapter; (b) a user-authored flow; (c) core. Recommendation: (a). It is stateful, needs history, and is exactly the policy principle 1 says should be replaceable.
- **Keep Home Assistant's "smallest zone wins" collapse?** Options: (a) publish set membership and derive a single state; (b) publish only the smallest zone, as Home Assistant does [14]. Recommendation: (a) internally, with an HA-compatible state for flows that want one. Overlapping zones (a garden inside the home zone) are normal, and the collapse loses information [14].
- **Principle 5 says push and pull must not matter. Presence says it does.** A geofence transition and a 15-minute poll are not equivalent evidence [2][25]. Options: (a) keep it at the flow layer — flows see derived presence only — and expose provenance as attributes; (b) let flows branch on source. Recommendation: (a), with (b) for adapters and explicitly advanced flows, recorded as a deliberate reading of the principle.
- **Own app, Home Assistant compatibility endpoint, or both?** Options: (a) implement the documented `mobile_app` registration and webhook protocol so the existing app works [11]; (b) write a Totem app. Recommendation: (a) first. It is a small surface and makes the platform usable on day one without an app-store cycle.
- **Push relay: ship one or require user credentials?** Home Assistant's 500-per-day limit exists because its relay is a shared cost [6]. Options: (a) per-user APNs/FCM credentials in a push adapter; (b) a Totem-hosted relay with quotas. Recommendation: (a) for the core; (b) is a hosted product decision.
- **How should "unknown" differ from "away"?** Home Assistant has `unknown` and `unavailable` states as well as `not_home` [14]. Totem should decide whether a person with no fresh observation is `unknown`, and after how long, rather than collapsing silence into absence. Unresolved because the right timeout is a product choice.

## Sources

1. https://companion.home-assistant.io/docs/core/sensors
2. https://companion.home-assistant.io/docs/core/location
3. https://companion.home-assistant.io/docs/notifications/notifications-basic
4. https://companion.home-assistant.io/docs/notifications/actionable-notifications
5. https://companion.home-assistant.io/docs/notifications/notification-commands
6. https://companion.home-assistant.io/docs/notifications/notification-details
7. https://companion.home-assistant.io/docs/notifications/critical-notifications
8. https://companion.home-assistant.io/docs/notifications/notification-local
9. https://companion.home-assistant.io/docs/integrations/android-widgets
10. https://companion.home-assistant.io/docs/integrations/ios-widgets
11. https://developers.home-assistant.io/docs/api/native-app-integration/
12. https://www.home-assistant.io/integrations/person/
13. https://www.home-assistant.io/integrations/zone/
14. https://www.home-assistant.io/integrations/device_tracker/
15. https://www.home-assistant.io/getting-started/presence-detection/
16. https://www.home-assistant.io/integrations/mobile_app/
17. https://www.home-assistant.io/integrations/notify/
18. https://www.home-assistant.io/integrations/private_ble_device/
19. https://www.home-assistant.io/integrations/ibeacon/
20. https://www.home-assistant.io/integrations/bluetooth/
21. https://www.home-assistant.io/integrations/unifi/
22. https://www.home-assistant.io/integrations/nmap_tracker/
23. https://github.com/agittins/bermuda
24. https://espresense.com/
25. https://developer.apple.com/documentation/corelocation/cllocationmanager/startmonitoringsignificantlocationchanges()
26. https://developer.apple.com/documentation/corelocation/monitoring-the-user-s-proximity-to-geographic-regions
27. https://developer.apple.com/documentation/backgroundtasks/choosing-background-strategies-for-your-app
28. https://developer.apple.com/documentation/usernotifications/pushing-background-updates-to-your-app
29. https://developer.apple.com/documentation/widgetkit/keeping-a-widget-up-to-date
30. https://developer.android.com/develop/background-work/background-tasks
31. https://developer.android.com/training/monitoring-device-state/doze-standby
32. https://developer.android.com/develop/sensors-and-location/location/geofencing
