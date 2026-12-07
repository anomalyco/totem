# 0014, A protected device is known by its kind, not its schema's name

Status: proposed, needs both founders

Records a change to `crates/totem-core/src/kernel.rs` (`KernelGrantState` keeps a set of
protected kinds, and a request on one of them meets the rules for Critical Things),
`crates/totem-core/src/grant.rs` (`GrantTable::set_protected_kinds`,
`GrantTable::is_protected_kind`), `AdapterContext::is_protected_schema`, and the hub's list,
`totem_adapter_sdk::schemas::PROTECTED_DEVICE_KINDS`. Commit `9d20ce7`.

## Problem

`docs/security.md` promises that a family member's change to a lock, garage door, cover, valve or
the alarm waits for the owner's approval, and that a guest or an assistant never makes one. The
kernel kept that promise only for a request whose schema is registered as
`SafetyClass::Critical`. One kind of device reaches the hub under several schemas, and not all of
them are Critical: a HomeKit or Tuya blind is `blind@1`, which is Standard on purpose (a blind
behind an approval on every add gains nothing), HomeKit reports `door@1`, `window@1` and
`garage_door@1`, and MQTT's lock takes `lock.command.request@1`. A family member could move any
of them at once, and a guest's role, which hides these kinds by name, said one thing while the
kernel did another. Whether a door waited for the owner depended on which integration it came
from and how that integration spelled its schema.

## Options

1. **Make every such schema Critical.** Simple, and the rule follows. But Critical also means the
   newly mounted protection: every new blind would wait for an approval before anyone may read
   it, and each new integration must remember to mark its spellings. A missed one is silent.
2. **Name every protected schema in each role's rules.** The roles already name kinds for guests.
   Rejected: one list per role, each to keep in step with every integration, and the kernel still
   decides by safety class.
3. **Let the host name the protected kinds, and decide by the kind.** Chosen: a kind is the first
   word of a schema family (`lock`, `lock.state`, `lock.command.request` are all `lock`), so one
   short list covers every spelling an integration uses, now and later.

## Chosen

- The host gives the kernel a list of kinds with `GrantTable::set_protected_kinds`. The hub and
  the simulated home both give `PROTECTED_DEVICE_KINDS`: lock, cover, blind, door, window,
  garage, garage_door, gate, valve, irrigation, alarm, security, security_system and printer3d.
  No grant, manifest or adapter can change it.
- A request on a schema whose kind is on the list is decided as a request on a Critical Thing,
  whatever the schema's safety class: a member with `CriticalRule::AskFirst` waits for an
  approval, one with `CriticalRule::Never` is refused, and a principal with no rule keeps its
  grants. `AdapterContext::is_protected_schema` answers the same way, so integrations that ask
  agree with the kernel.
- The kind is the whole first word, never a prefix: `doorbell.ring@1`, `locksmith@1` and
  `windows_update@1` stay everyday requests.
- The list governs who may act, nothing else. The newly mounted protection, reading and every
  other use of `SafetyClass` stay as they were, so a new blind is still readable at once.
- A guest's hidden kinds (`GUEST_UNSEEN_BASES`) gain `garage`, `garage_door` and `gate`, so what
  a guest may not see and what a guest may not move are the same devices.

## What it costs

- A new kind of protected device needs its first word added to `PROTECTED_DEVICE_KINDS`, or it is
  decided by its safety class alone, as before. The list is in one place and tested by
  `crates/totem-core/tests/protected_devices.rs` and
  `crates/totem-daemon/tests/household_access_e2e.rs`.
- A family member's change to a blind now waits for the owner, from every integration. That is
  what `docs/security.md` says, and the point of the change.
- A future everyday schema that happens to start with a protected word (a `door` kind that is
  not a door) is protected too, until it is named differently. Too careful, never too loose.