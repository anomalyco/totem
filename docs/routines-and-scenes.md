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

From a terminal, `wrath routines add` reads a sentence the same way and shows the steps. In a
terminal you type at, it asks before it saves; anywhere else (a script, a pipe) it saves
nothing until you run it again with `--yes`. `wrath routines off`, `on`, `rename` and `remove`
change one later. See [The command line](cli.md#routines-and-scenes).

```sh
wrath routines add "At sunset on weekdays, turn on the patio lights"
wrath routines rename "Patio lights at sunset" --to "Evening patio"
```

A renamed routine is the same routine: what it does, whether it is on, and its history stay as
they were.

### When

Pick what starts the routine:

- **Sunset** or **Sunrise**, exactly, or up to two hours before or an hour after. These need
  [Sunrise and sunset](integrations.md#sunrise-and-sunset) added to your hub.
- **Time of day**.
- **A device changes**: a door or window sensor opens, a switch turns on, a leak or smoke sensor
  goes off, a temperature crosses a value, or a person or everyone comes home.
- **Motion** in a room, or **When vacant** after a room has been empty for a while. Rooms are
  the ones you set (see [Rooms and device names](rooms.md)).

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

Each routine has **Run now**, which runs its actions straight away, waits included. Open a
routine with conditions to choose **Run if conditions met**. This checks them first and does
nothing if one is not met. A routine that is switched off can still be run this way.

From a terminal, name the routine. Add `--check-conditions` to run it only if its conditions
are met:

```sh
wrath routines run weekday sunrise
wrath routines run weekday sunrise --check-conditions
```

```text
Ran Weekday Sunrise 1.
Weekday Sunrise 1 didn't run: it only runs when it's daytime, and right now that isn't so.
```

### Test a routine

Open a saved routine and select **Dry run**. Wrath replays recent activity against the saved
version and shows what it would have done, without touching a device.

### Locks, garage doors and the alarm

A routine that unlocks a door, moves a garage door, a cover or a blind, opens a valve or changes
the alarm on its own trigger waits for your approval every time. Run by hand with **Run now**,
or through a scene, it acts for whoever started it: a family member's change waits for your
approval, and yours goes straight to the device. The app shows the request at the top of Home.
See [Security in plain words](security.md#approvals).

## Scenes

Open **Routines > Scenes**.

- **New scene** saves how your devices are set right now, under a name you give it.
- **Activate** brings it back.
- Select a scene to see what it sets. **Rename** changes only its name. **Update from your home
  now** saves the current settings in its place and keeps the name. **Delete** removes it.

From a terminal:

```sh
wrath scenes
wrath scenes activate "movie night"
wrath scenes rename "movie night" --to "Film night"
```

## When routines run

### The home's time zone

"At 7 AM", weekdays and **only between** are read in the home's time zone, and so are the days in
Activity and in `wrath`. It is the zone of the computer the hub runs on, unless you set
`time_zone` under `[daemon]` (see [Configuration](configuration.md#hub)). `wrath status` shows
it:

```text
Time zone     Europe/Amsterdam (UTC+01:00)
```

### When the hub starts

Routines wait until the hub has finished starting: every integration has had its first try at
starting, or 35 seconds have passed. Nothing a routine does is sent before then, so a routine is
never left asking for a device whose integration is still starting.

A routine whose device is still not in the hub when it runs does not finish. It says so where
you see routines (the **Last run** column of `wrath routines`) and in Activity:

```text
Didn't finish at 7:00 AM: a device it changes is not in the hub (/helpers/porch), so that step was not done.
```

A routine one of whose changes is refused does not finish either, and says why. A routine set
off by something an assistant did never reaches a lock, garage door, cover, valve or the alarm
(see [security](security.md)), so its last run reads:

```text
Didn't finish: the change to Garden valve was refused, because it follows from something an assistant did and only a person may allow it.
```

A device that does not answer (switched off, unplugged or off the network) does not do the
change, so the run does not finish either. Each names the device as the device list does:

```text
Didn't finish: Desk strip did not answer.
```

A scene with a device that does not answer sets the others and says which did not answer.

A routine that waits between its actions has its last run once its last action is done.
Renaming it while it waits changes nothing about that run. Changing what it does, removing it,
or stopping the hub while it waits stops the run there, so the actions after the wait are not
done. `wrath routines remove` says so, and a changed routine's last run says so, as does a
stopped one's as soon as the hub starts again:

```text
Didn't finish: the hub stopped while it ran, so its steps after that were not done.
```

Routines that set each other off, one turning a switch on and another turning it off again, are
stopped by the hub after a few rounds. The routine whose change was not made says so:

```text
Didn't finish: routines set each other off, so the hub stopped the chain here and did not change Guest mode.
```

### A time that came while the hub was down

A routine at a time of day whose time came while the hub was stopped or starting:

- **Runs late** when the hub is back within 15 minutes of that time, its conditions checked
  then: `Ran at 7:04 AM instead of 7:00 AM: the hub was not running at 7:00 AM.`
- **Is recorded as missed** when the hub is back later than that, and does not run:
  `Didn't run at 7:00 AM: the hub was not running then. It runs at its next time.`

Only its latest missed time is told, from the past 8 days. A routine never runs twice for one
time: the hub keeps the last time each one was due (see
[Configuration](configuration.md#routines-and-scenes)), so a hub restarted in the minute a
routine ran does not run it again. On the first start with nothing kept, no time counts as
missed.

A sunrise or sunset routine whose moment came while the hub was down does not run late. One
that starts before sunrise or sunset could run twice if the hub restarts in the two minutes
before it.

### Clocks going forward or back

For a routine at a time that the clock change touches, such as 2:30 AM:

- On the night the clocks **go forward** past it (2:00 becomes 3:00), 2:30 does not happen. The
  routine runs once, at the moment the clocks jump (3:00 AM), and says so:
  `Ran at 3:00 AM: 2:30 AM did not happen today because the clocks went forward.`
- On the night the clocks **go back** (3:00 becomes 2:00), 2:30 happens twice. The routine runs
  once, the first time.

**Only between** follows the clock on the wall: on the night the clocks go back, 1:00 to 3:00
lasts three hours.

### Sunrise and sunset

A routine at sunrise or sunset runs on the first clock tick (each minute) at or after the next
sunrise or sunset the sun device shows.

Far enough north or south, the sun can stay up or down all day. The sun device then says
"no sunset today" or "no sunrise today", and a routine at (or before or after) the sunrise or
sunset that does not happen is recorded once that day as not running, with why:
`Won't run today: the sun does not rise here today.`

### Where you see it

- `wrath routines` has a **Last run** column once a routine has been due since the hub started.
- Activity shows a routine that ran late, was missed, did not finish or will not run today, under
  the routine's name. `wrath watch` shows the same as a `Routine` line.

## Limits in this version

- **Fill in** understands day names in full or short ("Monday" or "Mon", "weekdays",
  "weekends", "Monday to Friday"). When it cannot build a routine from a sentence, it says so
  and saves nothing.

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
wrath --json devices
```

Each device's `path` field is the name to use.

Run `wrathd check` after editing, then restart the hub.

## Timetables and helpers

For weekly timetables with several changes a day, the [Schedules](integrations.md#schedules)
integration is simpler. [Helpers](integrations.md#helpers) adds switches such as "Guest mode"
that routines can check, and groups that act as one device.
