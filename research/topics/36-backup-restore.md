# Backup and restore for a home platform

## Summary

- The hard part of a home backup is that it spans stores that fail independently: the
  radio's network identity, the application's device records, the authority model, and
  history [7][10][12][19][21].
- Home Assistant's unit is one encrypted tar of configuration and apps [1][3]. Zigbee
  splits the coordinator backup from the application database [7][8][10]; Z-Wave keeps the
  mesh on the stick and metadata elsewhere [12]; Thread keeps credentials above the radio
  [18]; Matter keeps fabric keys in the controller's app data [21]; openHAB zips conf and
  userdata with no documented encryption [15][17].
- Radio and fabric keys are the part that cannot be rebuilt from events: Zigbee network
  and link keys, Z-Wave network keys, Thread's network key, and Matter's fabric keys and
  certificates [8][12][19][21].
- Backup encryption protects a copy, not the live system. Home Assistant generates a key,
  hands it to the user as an emergency kit, keeps it in its own storage, and Nabu Casa does
  not hold it [2][5].
- For Totem the unit should be a snapshot manifest plus per-adapter opaque state, cut at a
  bus barrier, with ids and generations as the join key. History is separate and id-keyed,
  and the snapshot key never travels inside the snapshot.

## How it works

### Home Assistant: one archive, encrypted by default

Home Assistant 2025.1 introduced automatic encrypted backups, retention and pluggable
backup locations [4]. A backup is a compressed tar stored locally, on a network share, or
in Home Assistant Cloud [1]. On Home Assistant OS it can contain settings (the config folder
and `ssl`), history, media, the share folder, local apps and installed apps [1]. Settings are
the minimum needed to restore, and automatic backups always include them [1]. History is
stored in the default database; an external MariaDB or PostgreSQL database is not in the
backup [1]. Logs, caches, older backups and damaged files are always excluded [1][6]. The
recommended setup backs up daily except media, share and local apps, keeping three [1]. A
restore reinstalls Core and every app, and can take about 45 minutes [1].

The archive format is SecureTar. From Home Assistant 2026.4 (1 April 2026), backups use
version 3: Argon2id derives the key, libsodium's secretstream provides XChaCha20-Poly1305
authenticated encryption with a 256-bit key, and separate sub-keys are derived per backup
part [3]. Version 3 also detects a modified or incomplete archive [2]. Older v1 and v2
backups used AES-128 and remain restorable [2][3]. An independent Trail of Bits audit
followed; its three findings were resolved [3]. Name, date and Home Assistant version stay
unencrypted so the UI can list a backup without the key [2]. Backups often
contain configurations, passwords and API keys [3].

Key custody is deliberately human. The key is generated at setup and downloadable as a text
"emergency kit" that also records the instance name, address and download date [2]. It can
be shown again from the UI while the instance is alive [2]. If the user rotates it, the old
key is still required for backups made before the rotation [2]. Nabu Casa does not store the
key and cannot recover an encrypted backup without it [2]. Internally, the backup store
persists the automatic backup password in plaintext and marks the store private [5]; the
protection is the file mode and the machine, not a second encryption layer.

Settings also carry authority. The auth store sits in `.storage`, is written private, and
serialises users and refresh tokens, including the token string and JWT key [25]. Restoring
settings therefore restores the tokens that were valid when the backup was made, long-lived
ones included [1][25].

### Zigbee: coordinator keys plus a device table

ZHA backs up the coordinator as part of a Home Assistant backup [22] and manually from its
network settings [7]. ZHA can restore a backup of its own network, and can migrate to a new
coordinator only if the backup was made inside ZHA and the source radio is Silicon Labs
EZSP, Texas Instruments ZNP, or ConBee/RaspBee [7]. Migration can
overwrite the new radio's IEEE address with the old one; both adapters then share an address,
and the old one must not be operated nearby [7]. After migration the old adapter is reset
and devices have to rejoin, normally within an hour [7].

The interchange format is the Open ZigBee Coordinator Backup Format, a JSON document
adopted by zigpy (ZHA) and zigbee-herdsman (Zigbee2MQTT) [8]. It carries the coordinator
IEEE address, PAN ID, extended PAN ID, channel and channel mask, security level, network
update id, the network key with its sequence number and frame counter, and a device array
with each device's IEEE address, short address, child flag and optional APS link key [8].
Z-Stack backups additionally carry a trust-centre link-key seed from which per-device link
keys are derived [8]. The network key and link keys are hex strings in a plain JSON file
[8]; the file's confidentiality is whatever wraps it.

zigpy decides whether a backup is compatible by comparing the coordinator's short address,
logical type, IEEE address, PAN ID, extended PAN ID, network update id, manager id, channel,
security level, trust-centre link key and network key, ignoring frame counters [9]. A
restore writes the network and node information back and, by default, advances the network
key's transmit counter by 10,000 before writing it [9]. That matters: the frame counter is
part of the key's security state.

Zigbee2MQTT keeps the radio layer in `coordinator_backup.json` for supported adapters, and
keeps the application layer in its `data` directory [10][11]. Its backup request returns a
base64 zip of that directory without logs [11]. Migration requires backup and restore
support, which the project documents only for its zstack and ember adapter types and says is
not supported for ConBee, EZSP, ZBOSS or ZiGate [10]. Within the same supported stack,
re-pairing is not required; between zstack and ember it may work but is not officially
supported, and CC2530/CC2531 to CC2652/CC1352 does require it [10]. In the no-re-pairing
path, the old IEEE address is copied to the new adapter [10].

The unit has two layers. The coordinator backup holds the network identity and keys; the
application database holds names, groups, bindings and the device records that make those
keys useful [8][10]. ZHA users get both in a Home Assistant backup; Zigbee2MQTT users get
both only if the data directory and coordinator file travel together [1][10].

### Z-Wave: an NVM image plus metadata that lives elsewhere

Home Assistant's Z-Wave backup downloads the adapter's non-volatile memory as a binary file;
the NVM contains the network information, including paired devices [12]. Restoring it brings
the paired devices back [12]. The mesh is permanently stored on the adapter; the metadata is
not: after a fresh start, Z-Wave JS interviews the whole network again [12]. Names, areas,
automations and the node cache are therefore a second store, not part of the stick.

The Z-Wave JS API exposes a raw NVM read and a restore that converts between NVM formats
when the target layout is supported [13]. During the operation the radio is switched off
[13]. Options choose whether application data, SUC entries, routes and neighbours are
preserved; dropping routes and neighbours can suit different RF hardware [13]. A failed
restore may brick the controller [13].

Hardware generation sets a hard boundary. A 500-series NVM cannot be restored onto a 700 or
800-series controller, because the layouts and SDKs differ; devices must be excluded and
included again [14]. A 700-series NVM is 48 KB split into protocol and application sections,
while an 800-series NVM is 40 KB with both in one section; Z-Wave JS parses the source
layout and rewrites it for the target, which is why a 700-to-800 move works through Z-Wave JS
but not through a raw NVM writer [14]. Network security keys are separate enough that Home
Assistant tells users to copy them somewhere safe when setting up Z-Wave, and to re-enter
the old S0 key if the adapter was already paired with secure devices [12].

### Thread and Matter: credentials live above the radio

A Thread network's configuration is an Operational Dataset. The Active Operational Dataset
contains the active timestamp, channel, channel mask, extended PAN ID, mesh-local prefix,
network name, PAN ID, PSKc and security policy, and the network key [19]. Only the network
key is required for a device to attach; after attaching, the device retrieves the complete
dataset [19]. That makes the dataset the restorable credential: lose it and the devices are
still running a network nobody can administer.

Home Assistant's Thread integration tracks Thread networks and manages their credentials
"similar to a Wi-Fi password" [18]. Its documentation is explicit that the Thread network is
managed by Home Assistant and is not stored on the adapter; swapping the adapter only
changes which radio Home Assistant uses, and the network survives [18]. A Thread border
router is therefore replaceable in a way a Zigbee coordinator is not, because the keys were
never on the radio.

Matter is the opposite case. Each Matter network is a fabric, and each controller that
controls devices has its own fabric; a device can be added to Home Assistant's fabric
directly or shared from another fabric such as Google or Apple [20]. In Home Assistant the
Matter controller runs as a separate app connected over WebSocket [20]. The Matter Server
migration guide describes the controller's state as two files: `chip.json`, "the global
configuration of your Matter fabric, including IDs, keys, and certificates for secure
communication", and a long-numbered JSON file holding all nodes in the fabric and their
latest data [21]. It warns never to run two servers on the same data files at once, because
both would act as the same controller on the same fabric and send conflicting requests [21].
No separate fabric-export format is documented in the material I read; the two files are
the unit.

This is a sharp edge in Home Assistant's backup model. Apps are optional in a backup
[1], and the Matter controller is an app [20]. A backup that includes Home Assistant
settings but not apps can leave the Matter integration configured while the fabric keys are
absent, and the devices still hold a fabric entry for a controller that no longer exists.
ZHA, by contrast, is part of Home Assistant Core, so its coordinator backup is inside
"settings" [1][22].

### openHAB: a zip of configuration and userdata

openHAB ships backup and restore scripts, exposed as `openhab-cli backup` and
`openhab-cli restore` on Linux packages [15]. The backup is a zip of the configuration
directory and the userdata directory; a `--full` backup additionally includes the temporary
and cache directories and the Piper, Vosk and Whisper voice models that are normally
excluded for size [17]. Restore can be limited to text configuration or to UI configuration
[24]. The docs say they cover text and UI configuration, and only openHAB, not external
services [16]. JsonDB — things, items and links created through the UI — lives under
`userdata/jsondb` [23], so it travels in the zip.

The documented procedure has no encryption step: the script produces a zip, and the
documentation describes storing it, not protecting it [15][17]. Encrypting an openHAB backup
therefore means encrypting the zip outside openHAB.

### What each system treats as the unit

| System | Restorable unit | Where the secrets are | Archive encryption |
| --- | --- | --- | --- |
| Home Assistant | Tar of config, apps, optional history/media/share [1] | Backup key in Home Assistant's own store; user-held kit [2][5] | SecureTar v3, XChaCha20-Poly1305, Argon2id [3] |
| ZHA | Coordinator backup + config folder [7][22] | Network key, trust-centre key and per-device link keys in the backup JSON [8] | Only the surrounding Home Assistant archive [1] |
| Zigbee2MQTT | `data` directory including `coordinator_backup.json` [10][11] | Network and link keys in the backup JSON [8][10] | Whatever encrypts the file or volume |
| Z-Wave JS | NVM binary + Home Assistant config + re-interviewed metadata [12] | NVM plus network security keys the user is told to keep [12] | Only the surrounding Home Assistant archive [1] |
| Thread | Operational Dataset [19] | Network key (and PSKc) in the dataset, held by Home Assistant [18][19] | Only the surrounding Home Assistant archive [1] |
| Matter | `chip.json` fabric state + node file in the Matter app [21] | Fabric IDs, keys and certificates in `chip.json` [21] | Only the surrounding Home Assistant archive [1] |
| openHAB | Zip of `conf` and `userdata` [15][17] | Unverified; whatever the bindings store in those trees | None documented [15][17] |

## What it means for Totem

**The unit is a cut, not a folder.** Every system above keeps state in more than one place: a
Zigbee coordinator backup and a device database [8][10], a Z-Wave NVM and a node cache [12],
a Matter fabric file and a node file [21]. Restoring one without the other produces a system
that is either unreachable or unrecognisable. Totem's event stream gives it a natural way to
define the cut: a barrier event, with every adapter reporting the last event id it applied.
The snapshot manifest then records one point in the stream, not one point in wall-clock time.

**Adapters own their state; the core owns the join.** This follows from principle 1 and
principle 8. A Zigbee adapter is the only component that can read a coordinator's NVM; a
Matter adapter is the only one that can export a fabric; a bank adapter is the only one that
knows its cursor. The core should not parse radio keys or vendor formats. It should define
what a snapshot is, ask every adapter for its section, and record the ids, generations and
schema versions those sections belong to.

**Keys are facts, not derived state.** PRIMITIVES.md says state is derived from events, and
for sensor values that is true. It is not true for a Zigbee network key, a Z-Wave home id, a
Thread dataset or a Matter fabric key: none of them can be recomputed from the event log.
That is why replay alone is not a backup strategy, and why an event-sourced core still needs
a snapshot mechanism.

**Two classes of state.** Some state is authoritative and small: network identity, link
keys, device identity mapping, user names, flow definitions, grants. Some is rebuildable and
large: interview caches, capability databases, routing tables, entity registries derived
from a device interview. A backup should carry the first and may omit the second, provided
the adapter can rebuild it and the ids stay stable. Zigbee's coordinator backup is
authoritative; its device interview is rebuildable [8][10], and Z-Wave's re-interview is the
same distinction [12].

**Ids are what make a restore safe.** PRIMITIVES.md invariant 1 says identity is not the path,
and grants, routes and history pin to the id. A restore that renumbers things silently hands
old grants to new hardware. The snapshot must therefore record each thing's id and
generation, and an import that would change either must be refused or explicitly confirmed
as an identity migration. A Zigbee IEEE address survives an address change; a Totem id is
the equivalent, if the adapter preserves it across a restore.

**Grants and history are part of the cut, but not the same section.** A flow definition that
references a thing id is useless if the grant that let the flow act on it is gone. But
history is append-only and can be restored later without changing authority. Snapshotting
grants is a privilege rollback: a token revoked after the snapshot becomes valid again if the
whole authority store is restored. The snapshot needs an explicit policy, not an
accident of which files were included.

**Secrets should be sealed at the source.** The credentials decision in PRIMITIVES.md already
says the core never holds or routes a secret, and that a vault adapter does the sealing. The
same rule applies to backups: an adapter should encrypt its section with a snapshot data key
before handing it to the backup adapter, so the backup adapter never sees a Zigbee network
key in the clear. That separates an encrypted archive full of plaintext keys from a snapshot
whose sections are sealed.

## Design implications

1. **Define a snapshot manifest as a core schema, and make the snapshot an adapter.**
   `snapshot.manifest@1` records the barrier event id, creation time, Totem version, schema
   registry version, and one entry per adapter section with its adapter id, generation,
   schema names, digest, byte length and whether the section is authoritative or rebuildable.
   The backup adapter owns `/system/snapshots`; the core only defines the shape.

2. **Give every adapter an export/import request contract.** Export and import are request
   events with a correlation id and a deadline, but they are long jobs, so each returns an
   accepted event immediately and then progress and a terminal event. Export must be
   idempotent and must fail per section, with the manifest recording the failure rather than
   producing a silently partial snapshot.

3. **Cut at a barrier.** Emit a `snapshot.barrier@1` event, have each adapter report the last
   event id it applied, and only then ask for exports. Record the minimum acknowledged id as
   the cut. This stops a device added mid-backup from appearing in one section but not
   another.

4. **Publish which sections are authoritative and which are rebuildable.** A backup that
   omits rebuildable state is valid; one that omits authoritative state is not. The adapter
   manifest should declare this, so a restore can say "this snapshot has no Matter fabric
   section" instead of discovering it when the first command times out.

5. **Key the manifest by id and generation, and refuse mismatches.** An import that would
   attach an old section to a new generation must fail closed. Replacing a bulb or a radio
   mints a new id unless the user explicitly migrates the old one (invariant 1). Adapters
   that can reprogram hardware identity, as ZHA does with the IEEE address, should expose
   that as an explicit migration operation, not as a side effect of restore [7].

6. **Snapshot grants, but restore them with an epoch bump and a human.** A restore is a
   destructive action and should be provenance `human` and grant `ask`, never
   `llm_derived`. Bump the grant epoch on import so capabilities minted before the restore
   cannot be replayed, and show the user a diff of grants that would come back. The
   alternative — restoring topology but re-deriving grants — is safer but does not recover a
   dead box; offer both as explicit modes.

7. **Keep history in a separate, id-keyed section.** History should be append-only,
   deduplicated by event id, and restorable after topology. Restoring an old history segment
   into a live system must never overwrite newer events; it should fill gaps and reject
   overlaps. This also lets a user restore a configuration without carrying years of sensor
   data, as Home Assistant already allows [1].

8. **Seal each adapter section with a per-snapshot data key.** The adapter encrypts its own
   section; the backup adapter wraps the data key with the installation key and never sees
   the plaintext. This keeps radio keys out of the backup process's memory and makes a
   section-level restore possible without decrypting everything.

9. **Keep the installation key outside the snapshot, and rotate by wrapping.** A home box is
   the thing that fails, so a key held only there is not a recovery plan. Generate a
   high-entropy key, present it as an emergency kit, and require it during onboarding
   restore. Wrap per-snapshot data keys with it; a new installation key wraps new snapshots
   while old ones stay readable with the old key, as Home Assistant does [2]. Re-wrapping old
   snapshots is a maintenance job, not part of restore.

10. **Make restore exclusive and verified.** No two writers may own the same Zigbee network,
    Z-Wave home id or Matter fabric at once; the Matter server documentation warns that two
    controllers on one fabric send conflicting requests [21]. Quiesce flows, stop the old
    instance, import, wait for every adapter to report readiness and re-emit its current
    state, then resume. A restore that cannot get readiness from an adapter should stay
    degraded and read-only rather than pretend to be complete.

11. **Treat backup targets as adapters, in both directions.** A local disk, a NAS and an
    object store are output adapters; the same adapter can be a restore source, which is
    principle 4 applied to backup. A schedule is a route on clock ticks. Retention belongs to
    the target adapter, not the core, and the default install can ship a local target with a
    rolling window, as principle 8 permits.

## Open questions

1. **Is a snapshot a primitive or an adapter?** Recommendation: an adapter, with the
   manifest schema in the core. A seventh primitive would need to earn its place; the
   manifest is data and the lifecycle is events.

2. **What does restoring grants mean?** Options: (a) restore the authority store exactly,
   which recovers a dead box but revives revoked tokens and permissions; (b) restore
   topology only and require the user to re-approve grants; (c) restore exactly, but bump the
   grant epoch and force re-authentication of every client. Recommendation: (c) for disaster
   recovery, (b) for migration to new hardware, chosen explicitly in the restore flow.

3. **Is history part of the unit?** Recommendation: no, but the manifest should link to
   history segments by id and time range so a full restore can offer them. Home Assistant
   already treats history as optional and excludes external databases [1].

4. **Where does the installation key live when the box is alive?** Options: OS keychain,
   vault adapter, or only the user's kit. Recommendation: vault adapter for operation, kit as
   the recovery path, and a documented statement of which one the install used. A key in
   the OS keychain dies with the machine.

5. **How does a restore cross radio hardware?** ZHA can rewrite the IEEE address [7]; Z-Wave
   cannot cross 500 to 700/800 [14]; Thread does not need to because the credentials are
   above the radio [18]. Recommendation: each adapter declares whether it supports identity
   migration, and the restore UI shows "devices will rejoin" versus "devices keep working"
   before the user commits.

6. **Unverified in this research.** What Home Assistant must carry on its own side when a
   fabric is moved by copying `chip.json` and the node file into a data directory, which the
   server migrates into its own storage [21], is not documented: the integration is pointed
   at the server by URL at setup [20], and no source says whether a config entry and its
   entities come back with the fabric. Whether Z-Wave S2 keys live in the NVM, the
   integration config, or both is not stated precisely [12]; openHAB's documentation does
   not describe encrypting its zip [15][17]; and the internal format of Zigbee2MQTT's
   `database.db` is not documented on the pages I read [10][11]. Test them before relying on
   them.

## Sources

All sources were read on 2026-12-01; versions or dates are as published.

1. Home Assistant, "Backups", docs version 2026.11.3.
   https://www.home-assistant.io/common-tasks/general/backups/
2. Home Assistant, "Backup emergency kit", docs version 2026.11.3.
   https://www.home-assistant.io/more-info/backup-emergency-kit/
3. Erik Montnémery and Stefan Agner, "Modernizing encryption of Home Assistant backups",
   2026-03-26. https://www.home-assistant.io/blog/2026/03/26/modernizing-encryption-of-home-assistant-backups/
4. Paulus Schoutsen, "3…2…1… Backup", 2025-01-03.
   https://www.home-assistant.io/blog/2025/01/03/3-2-1-backup/
5. Home Assistant Core, backup store, `dev` branch.
   https://raw.githubusercontent.com/home-assistant/core/dev/homeassistant/components/backup/store.py
6. Home Assistant Core, backup constants, `dev` branch.
   https://raw.githubusercontent.com/home-assistant/core/dev/homeassistant/components/backup/const.py
7. Home Assistant, "Zigbee Home Automation", docs version 2026.11.3.
   https://www.home-assistant.io/integrations/zha/
8. zigpy, "Open ZigBee Coordinator Backup Format".
   https://github.com/zigpy/open-coordinator-backup
9. zigpy, `zigpy/backups.py`, `dev` branch.
   https://raw.githubusercontent.com/zigpy/zigpy/dev/zigpy/backups.py
10. Zigbee2MQTT, "FAQ". https://www.zigbee2mqtt.io/guide/faq/
11. Zigbee2MQTT, "MQTT Topics and Messages".
    https://www.zigbee2mqtt.io/guide/usage/mqtt_topics_and_messages.html
12. Home Assistant, "Z-Wave", docs version 2026.11.3.
    https://www.home-assistant.io/integrations/zwave_js/
13. Z-Wave JS, "Controller", `master` branch.
    https://raw.githubusercontent.com/zwave-js/zwave-js/master/docs/api/controller.md
14. Zooz, "How to Perform an NVM Backup for Your ZST10 700 & ZST39 800 Z-Wave Stick on Home
    Assistant".
    https://www.support.getzooz.com/kb/article/1999-how-to-perform-an-nvm-backup-for-your-zst10-700-zst39-800-z-wave-stick-on-home-assistant/
15. openHAB, "openHAB on Linux".
    https://www.openhab.org/docs/installation/linux.html
16. openHAB, "Tips and Tricks".
    https://www.openhab.org/docs/tutorial/tips-and-tricks.html
17. openHAB, `bin/backup` script, `main` branch.
    https://raw.githubusercontent.com/openhab/openhab-distro/main/distributions/openhab/src/main/resources/bin/backup
18. Home Assistant, "Thread", docs version 2026.11.3.
    https://www.home-assistant.io/integrations/thread/
19. OpenThread, "CLI — Operational Datasets", `main` branch.
    https://raw.githubusercontent.com/openthread/openthread/main/src/cli/README_DATASET.md
20. Home Assistant, "Matter", docs version 2026.11.3.
    https://www.home-assistant.io/integrations/matter/
21. Open Home Foundation Matter Server, "Migrating from the Python Matter Server", `main`
    branch.
    https://raw.githubusercontent.com/matter-js/matterjs-server/main/docs/migration.md
22. Home Assistant Core, ZHA backup platform, `dev` branch.
    https://raw.githubusercontent.com/home-assistant/core/dev/homeassistant/components/zha/backup.py
23. openHAB, "JsonDB Storage".
    https://www.openhab.org/docs/administration/jsondb.html
24. openHAB, `openhab-cli` wrapper, `main` branch.
    https://raw.githubusercontent.com/openhab/openhab-linuxpkg/main/resources/usr/bin/openhab-cli
25. Home Assistant Core, auth store, `dev` branch.
    https://raw.githubusercontent.com/home-assistant/core/dev/homeassistant/auth/auth_store.py
