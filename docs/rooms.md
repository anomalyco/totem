# Rooms and device names

Put each device in the room it is in, and give a device the name you call it. The app, `totem`,
routines and assistants all use the same rooms and names.

## Where a device is

A device is in at most one room. Its room comes from, in this order:

1. **The room you put it in.** You can also take a device out of every room; it then stays in
   no room until you move it.
2. **The room its integration knows.** Some integrations already keep devices by room, and the
   hub starts with their rooms:
   - Home Assistant: the area of each device, when it has one.
   - Philips Hue: the rooms you set up in the Hue app.
   - Lutron Caseta: the bridge's areas, with `friendly_paths = true`.
   - Room presence: each room's occupancy sensor.
   - Devices you named yourself in the configuration file under `/home/<room>/`, for example
     `/home/kitchen/pendants`.
3. Otherwise the device is in **No room**.

An integration is never a room. Switches from Helpers, the sun and the weather are in No room
until you move them, not in rooms called Helpers, Astronomy or Weather. A device kept under
`/home/<integration>/<room>/` is in that room, and a folder an integration keeps for devices
without one (Home Assistant's `unassigned`) is never a room.

A room you make stays until you remove it, even with no devices in it. A room an integration
knows is listed while a device is in it. Renaming such a room, or moving a device into it, keeps
it as one of your rooms.

## Make, rename and remove rooms

```sh
totem rooms
totem rooms add Dining room
totem rooms rename dining room --to Kitchen
totem rooms remove kitchen
```

```text
Room     Devices
Office   2
Kitchen  1
No room  3
```

Your rooms are listed in the order you made them, then the rooms integrations know, by name.
A room name is 1 to 40 characters and different from every other room's name, whatever the
letter case. Renaming a room keeps everything in it.

Removing a room puts its devices in No room. When the room has devices, `totem` asks first;
`--yes` skips the question:

```text
Kitchen has 1 device in it; removing the room puts it in no room. To remove it, run: totem rooms remove "Kitchen" --yes
```

A device you take out of a room stays in No room, even when its integration knows a room for
it, until you move it again.

## Move and rename a device

```sh
totem devices move guest mode --to Office
totem devices move guest mode --no-room
totem devices rename guest mode --to Visitors
totem devices rename visitors --own-name
```

```text
Moved Guest Mode to Office.
Guest Mode is now in no room.
Renamed Guest Mode to Visitors.
Visitors is called Guest Mode again.
```

After a move or a rename, name the device by its new room and name: `Office/Visitors`, or
`visitors`. Its own name still finds it when no other device has that name. `--own-name` gives
a device back the name its integration gave it.

```sh
totem devices --room office
totem devices --room "No room"
```

## Rooms in routines

Routines read rooms the same way. "When motion is detected in the office, turn on visitors"
watches the motion sensor you put in Office and turns on the switch you renamed Visitors. See
[Routines and scenes](routines-and-scenes.md).

A routine keeps watching the same sensor whatever happens to its room. Rename Office to Study
and the routine reads "Motion in Study". Remove the room and the sensor is in No room, so the
routine names the sensor instead ("Motion in Hall Motion") and still runs on it.

## Who can change rooms

The hub's own access token and people with the `admin` or `family` role can make, rename and
remove rooms, move devices and rename them. `guest` and `agent` tokens can see rooms but not
change them. See [Security in plain words](security.md#access-for-other-people-and-apps).

## Where rooms are kept

The hub keeps your rooms, where you put each device and the names you gave devices in
`rooms.toml`, in the `config` folder inside the data folder (or the folder set in
[`[config] root`](configuration.md#home-layout-files)). Each change is saved as a numbered
revision first, so a half-written change never sticks. They survive a restart, are included in
[backups](backup-and-restore.md) and are restored from them.

For scripts and other apps, the same changes are in [the HTTP API](api.md#rooms).
