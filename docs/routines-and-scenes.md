# Routines and scenes

A **routine** does something on its own when something happens: a door opens, the sun sets, a
sensor reads a value. A **scene** is a saved set of device states, like "evening": living room
lamps at 40%, blinds closed, that you can bring back with one action.

The app's Routines section shows the routines and scenes on your hub. In the demo home it shows
samples.

## Save a scene

In the app, open **Routines**, then **Scenes**. **Capture current state** saves how your devices
are set right now. **Activate** brings that scene back.

## Write a routine in the configuration file

Routines in the configuration file are loaded when the hub starts. This one turns on the hallway
light when the front door opens:

```toml
[flows]
enabled = true

[[flows.definitions]]
id = "hallway-light-when-door-opens"

[flows.definitions.trigger_route]
filter = { target = { kind = "path_glob", value = "/zigbee/front-door-sensor/**" }, schema = { kind = "exact", value = "contact@1" } }
delivery = { class = "latest", capacity = 16 }

[[flows.definitions.filter_predicates]]
op = "field_equals"
pointer = "/open"
value = true

[[flows.definitions.emit_actions]]
kind = "emit_request"
target_path = "/hue/rooms/hallway/ceiling"
schema = "switch@1"
payload_override = { on = true }
```

The parts:

- `trigger_route` says what to listen to: which devices (`/zigbee/front-door-sensor/**`) and which
  kind of reading (`contact@1`, a door or window contact).
- `filter_predicates` are conditions. Here: the door reports `open` as `true`. Other conditions
  compare numbers (`greater_than`, `less_than`) or check the time of day (`time_of_day`).
- `emit_actions` are what to do. Here: turn the hallway ceiling light on.

Device names like `/hue/rooms/hallway/ceiling` are the hub's full names for devices. List them
with the API:

```sh
curl -s -H "Authorization: Bearer $(totemd token | awk '/Access token/ {print $3}')" http://127.0.0.1:8787/v1/devices
```

Each device's `path` field is the name to use.

Run `totemd check` after editing, then restart the hub.

## Timetables and helpers

For "every weekday at 7:00" style routines, the [Schedules](integrations.md#schedules)
integration is simpler. [Helpers](integrations.md#helpers) adds switches such as "Guest mode"
that routines can check, and groups that act as one device.
