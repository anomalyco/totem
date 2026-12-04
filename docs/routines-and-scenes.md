# Routines and scenes

A **routine** does something on its own when something happens: the sun sets, a door opens, a
time of day comes round. A **scene** is a saved set of device states, like "Evening": living
room lamps at 40%, kitchen pendants off, that you bring back with one action.

Routines and scenes run on the hub, so they keep working when the app is closed.

## Make a routine in the app

Open **Routines** and select **New routine**. A routine has three parts: **When**, **Only if**
and **Then**.

![Editing a routine that runs on weekdays at 6:45](images/routines-dark.png)

*Editing a routine in the demo home.*

You can also type what you want in plain words, such as "At sunset on weekdays, turn on the
patio lights", and select **Fill in**. The app fills in the steps for you to check before you
save. It reads the sentence on your own device; no assistant is involved.

### When

Pick what starts the routine:

- **Sunset** or **Sunrise**, exactly, or up to two hours before or an hour after. These need
  [Sunrise and sunset](integrations.md#sunrise-and-sunset) added to your hub.
- **Time of day**.
- **A device changes**: a door or window sensor opens, a switch turns on, a leak or smoke sensor
  goes off, a temperature crosses a value, or a person or everyone comes home.
- **Motion** in a room, or **When vacant** after a room has been empty for a while.

For sun and time routines, choose the days: **Every day**, **Weekdays**, **Weekends**, or any
days you pick.

### Only if

The hub checks conditions right before the routine acts. If one is not met, the routine does
nothing that time.

- **Time window**: only between two times.
- **Daytime** or **Dark**: whether the sun is up.
- **A device**: another device's state, such as a light being on, a temperature above or below a
  value, someone being home, or a particular person being home.

A device the hub has no reading for never counts as meeting a condition.

![The Only if part of a routine, with three conditions](images/routine-conditions-dark.png)

*Conditions in the demo home.*

### Then

Add one or more actions, in order:

- **Device**: anything Home can do to it, such as on or off, a brightness, warm, neutral or cool
  white, a color, a thermostat mode, or a lock.
- **Scene**: set a saved scene. The routine follows the scene if you rename it.
- **Wait**: pause before the next action.
- **Notify**: send a notification, when the hub has
  [Notifications](integrations.md#notifications) set up.

Select **Add routine**. The switch beside each routine turns it on and off.

### Run a routine now

Each routine has **Run now**, which runs its actions straight away, waits included. A routine
with conditions also has **Run if conditions met**, which checks them first and does nothing if
one is not met. A routine that is switched off can still be run this way.

From a terminal, name the routine. Add `--check-conditions` to run it only if its conditions
are met:

```sh
totem routines run weekday sunrise
totem routines run weekday sunrise --check-conditions
```

```text
Ran Weekday Sunrise 1.
Weekday Sunrise 1 didn't run: it only runs when it's daytime, and right now that isn't so.
```

### Test a routine

**Routines > Test** replays what recently happened at home through a routine and shows what it
would have done, without touching a device.

### Locks, garage doors and the alarm

A routine that unlocks a door, moves a garage door or changes the alarm waits for your approval
every time, however it was started: by its trigger, by **Run now** or through a scene. The app
shows the request at the top of Home. See [Security in plain words](security.md#approvals).

## Scenes

Open **Routines > Scenes**.

- **New scene** saves how your devices are set right now, under a name you give it.
- **Activate** brings it back.
- Select a scene to see what it sets. **Rename** changes only its name. **Update from your home
  now** saves the current settings in its place and keeps the name. **Delete** removes it.

From a terminal:

```sh
totem scenes
totem scenes activate "movie night"
totem scenes rename "movie night" --to "Film night"
```

## Limits in this version

- **Scenes are kept while the hub runs.** After the hub restarts, save your scenes again. A
  routine that sets a scene that is gone does nothing for that step.
- **Conditions and triggers on locks, garage doors, covers, valves and the alarm do not work on
  a hub yet.** A routine can save one, but the hub cannot read those devices for routines, so
  the condition is never met and the trigger never fires. Actions on them work, with approval.
- A routine that starts before sunrise or sunset could run twice if the hub restarts in the two
  minutes before it.
- **Fill in** understands day names written in full ("Monday", "weekdays", "Monday to
  Friday"), not short forms like "Mon". When it cannot build a routine from a sentence, it says
  so.

## Write a routine in the configuration file

Routines in the configuration file are loaded when the hub starts. Use this when you want a
routine kept with the rest of your configuration. The configuration the hub writes on first
start has `definitions = []` under `[flows]`; delete that line first, then add each routine as
its own `[[flows.definitions]]` entry.

This one turns on the hallway light when the front door opens:

```toml
[[flows.definitions]]
id = "hallway-light-when-door-opens"
name = "Hallway light when the door opens"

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
with:

```sh
totem --json devices
```

Each device's `path` field is the name to use.

Run `totemd check` after editing, then restart the hub.

## Timetables and helpers

For weekly timetables with several changes a day, the [Schedules](integrations.md#schedules)
integration is simpler. [Helpers](integrations.md#helpers) adds switches such as "Guest mode"
that routines can check, and groups that act as one device.
