# Households and multiple people: roles, guests, shared devices and presence

## Summary

- The four platforms studied all reduce household access to named roles: Apple Home has an owner plus Resident and Guest, Google Home Admin and Member, SmartThings Owner and Member, and Home Assistant Owner, Administrator and non-administrator [1][2][4][10][12].
- Only Apple scopes a role to individual accessories: Guests get local-only access to chosen doors, locks and security accessories on a schedule; Residents get everything [1][2].
- SmartThings Members are near-owners; Google Members can control devices and live-view cameras but need Settings for device settings and Activity for history; Home Assistant's per-view visibility is display-only [10][5][14].
- Presence mainly drives automations: Google builds home/away from members' phones and shows each person only their own arrival history; the location conditions on authority are network-based, not room presence [8][1][12].
- At the device layer, access is per controller fabric, not per person: Matter ACLs are fabric-scoped [16], and Apple warns a removal may not revoke access held in another app [1].

## How it works

### Apple Home: Owner, Resident, Guest

Apple Home distinguishes the home's owner from two invitable roles. A **Resident** has local and optional remote access to all accessories in the home at any time. A **Guest** has local-only access to specific doors, locks and other security-related accessories on a set schedule: anytime, specific dates, or specific days and times [1][2]. Guest access requires iOS 18 or later and a home hub, and the Guest role cannot be selected if the home has no security-related accessories in the Home app [1][2].

Two per-person toggles refine a Resident. **Control Accessories Remotely** off means the person can control accessories only while at the home and connected to its Wi-Fi; **Add and Edit Accessories** on lets them add and remove accessories, scenes, automations and other users [1]. Camera access is also set per person [3]. Only the owner can add a HomePod, Apple TV or AirPlay-compatible TV to the home [1].

Removal is not a complete revocation. Apple's support article warns that a removed person "might still be able to control accessories" if they have permission in a separate accessory app, and says to remove that permission in the accessory's own app [1].

### Google Home: Admin and Member

Google's invite flow asks for **Admin** or **Member**. For a Member, the inviter can turn **Activity** and **Settings** permissions on or off [4]. The permission table is explicit [5]:

| Permission | Admin | Member |
| --- | --- | --- |
| Add, manage and remove people | yes | no |
| Delete the home | yes | no |
| Add and remove devices | yes | no |
| Share devices and data with partner services | yes | no |
| Link a subscription | yes | no |
| Home-wide presence sensing settings | yes | no |
| Full device control and device settings | yes | only with Settings access |
| Home-wide settings: routines, addresses, network, Premium | yes | only with Settings access |
| Check device and home history | yes | only with Activity access |
| Delete any history in the home | yes | no |
| Basic device controls, including camera live view | yes | yes |
| Personal settings: Voice Match, linked media, personal presence | yes | yes |
| Enable Gemini for Home | yes | no |

A Member can control devices and watch cameras live, but needs Activity for history and Settings for device or home settings; people, devices and subscriptions remain admin-only [5]. The flow cannot add a Workspace account, and a child under 13 needs a Parent in a Family Link group [4]. It also offers a Family Group of up to six [4]. Parental controls are separate: only home admins can create or manage Downtime schedules [9].

Removing a person is entangled with ownership: devices they set up may be removed, and video history or thermostat settings may be permanently deleted, while some device classes remain [4]. Google's table has no per-accessory scoping [5].

**Guest Mode** on speakers and displays deletes audio recordings and assistant activity from the owner's account and suppresses personal results, and anyone in the home, including a guest, can turn it on or off by voice [6]. Without Guest Mode, an unrecognised guest's interactions may be stored in the owner's Google Account, and the owner can view and delete them [7]. A person who sets up their own account with Voice Match stores activity there [7]. Personal results can also be switched off device by device, so a bedroom display can expose less than a kitchen one [7]. For cameras, Google offers a per-camera live-stream link with an optional password that does not grant access to the rest of the home [18].

### SmartThings: Owner and near-owner Member

SmartThings documents two designations, **Owner** and **Member**. Members have "almost the same permissions on the Location as the owner", with two exceptions: they cannot add or remove members, and cannot delete a Location; they can leave it and relinquish access [10]. Invitations go by Samsung Account or QR code, both owners and members can see the member list, and only the Owner can remove a Member [10].

The article documents no per-device scoping and no guest role [10]. The Location's geofence covers the owner and shared members, and presence drives location-based routines [11]. "Linked places", which let routines react to someone arriving at or leaving another geofence, work only for users and shared members with Galaxy devices [11].

### Home Assistant: person, user, owner, administrator

Home Assistant separates a **person** from a **user**. A person is for presence: trackers, map, zones and presence automations; a user is a login account. They are linked only when the same individual needs both, by turning on "Allow login" for the person [12]. A person without a user cannot sign in but can still be tracked and used in automations; the docs name children whose phone is tracked without giving them a login as the example [12]. A user without a person can be a wall tablet, service account or guest login that does not appear in presence [12].

The owner account is created at first start, has the highest access, cannot be deleted, and is always an administrator. Only the owner can change usernames and other users' passwords [12]. Below it are two levels: administrators, who configure integrations, devices and system settings and manage users; and non-administrators, who can use Home Assistant and see their own dashboards but cannot reach configuration or system settings [12]. A user can be limited to local-network access only, which blocks Home Assistant Cloud and direct remote access [12].

Deletion is split. An administrator can delete only the user account and keep the person, which revokes sign-in while preserving presence tracking [12].

Home Assistant's per-user display controls are not an authorization boundary. A view can be hidden from specific users, but the docs say this "is only for the display of the tabs. The URL path is still accessible" [14]. A dashboard can be marked admin-only [17], but the documented model has two access levels and display visibility, not per-entity grants [12][14]. Presence comes from the Person integration, which merges one or more device trackers: connection trackers win at home, position trackers win away, and the person's state is the smallest zone it is in [13].

### Shared devices: Matter fabrics and ACLs

Matter checks every read, write, subscribe and command against an access control list. A failure returns `0x7E Access Denied` [16]. An ACL entry has four fields: **privilege**, **auth mode**, **subjects** and **targets** [16].

- Privileges are **View**, **Operate**, **Manage** and **Administer**. View is required by default to read attributes or events, Operate to write attributes or invoke commands, and a higher privilege subsumes the lower ones [16].
- Auth mode is CASE (a node identity) or Group. Subjects are node IDs for CASE or group IDs for Group; targets are a cluster, an endpoint or a device type [16].
- ACLs are fabric-scoped. Each fabric's administrator writes its own ACL through the Access Control Cluster, and commissioning installs an Administer entry for the commissioner's node or a CAT [16].
- The spec requires at least 3 ACLs per fabric, 4 subjects per ACL and 3 targets per ACL; an implementation is not obliged to support more [16].

A device can join more than one fabric: Home Assistant's Matter documentation says every controller has its own fabric, and a device added to Apple Home or Google Home can be shared into Home Assistant's fabric and controlled from both [15]. Per-person ACLs are therefore not a general answer: the ACL authorizes a controller node or group, not a household member, and a device may support only a handful of entries [16].

### Presence and privacy between members

Apple and Home Assistant both make network location part of authorization: with remote access off, a Resident can control accessories only at the home on its Wi-Fi, a Guest is local-only, and a local-access-only Home Assistant user cannot sign in remotely [1][2][12]. Google's presence sensing is an automation input: each member can enable their own phone, "Everyone's away" works only when every relevant phone is enabled, and the home's presence history includes every member's data and is kept for 60 days [8]. A member can see only their own arrival and departure history, but other members can see when someone manually changes the home mode [8]. Home Assistant's person entities and zones drive automations the same way [13], and SmartThings' geofence covers all shared members [11].

Privacy between members is mostly a display and retention problem, not authorization:

- Apple limits a Guest to selected accessories and can set camera access per person, but a Resident sees everything [1][3].
- Google Members can live-view cameras but need Activity for history, and Guest Mode erases assistant activity although anyone can turn it off [5][6].
- SmartThings gives Members the whole Location [10], and Home Assistant's hidden views remain reachable by URL [14].
- Matter ACLs can restrict a controller's View or Operate rights, but cannot distinguish two people using the same controller [16].

| Platform | Roles | Per-thing scoping | Time or presence limit | Who can remove |
| --- | --- | --- | --- | --- |
| Apple Home | Owner, Resident, Guest [1][2] | Guest: chosen doors, locks, security accessories; Resident: all [1][2] | Guest: local only, anytime / dates / days and times [2] | Owner, and a Resident granted Add and Edit Accessories [1] |
| Google Home | Admin, Member [5] | None; Member can control all devices [5] | None by role; presence drives automations [8] | Admin; last Admin can delete the home [4][5] |
| SmartThings | Owner, Member [10] | None; Member is near-owner [10] | None; geofence is shared [11] | Only Owner; Member can leave [10] |
| Home Assistant | Owner, Administrator, non-administrator [12] | None documented; views are display-only [14] | Local-access-only toggle [12] | Administrator can delete the user and keep the person [12] |
| Matter device | Fabric administrator, ACL subjects [16] | Cluster, endpoint or device type [16] | None built in [16] | Fabric administrator writes the ACL; other fabrics unaffected [16] |

## What it means for Totem

**A household is data, not a core type.** A household is a thing at `/households/home-1` with `member@1` relations to person things. Roles such as admin, adult, child and guest are named grant bundles held by the policy adapter and compiled into the grant table. The core never needs the word "guest"; principle 6 keeps fixed types out of the core.

**Person, principal and account are three different things.** Home Assistant's split between a person and a user is the right shape: a child's phone can emit presence without the child holding a login [12]. An identity adapter maps Apple, Google and Samsung account identifiers onto person things, and grants pin to the person's stable id, not to the external account or a mutable path [PRIMITIVES.md](../PRIMITIVES.md) invariant 1. A person may have several accounts, a guest none.

**A role is a compiled grant bundle, not a primitive.** The policy adapter stores role templates and memberships, then writes the effective grants. This keeps the core at six primitives and gives one place to answer "what can a Member do?" Defaults can follow the platforms: a member controls devices and sees live state; an adult can also approve; an admin can install adapters and change grants; a child can control their own room but not locks or cameras, and a front-door request goes to `ask` with a parent approver; a guest gets named things until a stated time.

**Guests are expiring principals, not a fourth role.** Apple's Guest is the closest prior art: named accessories, a schedule, local only, and no remote access [1][2]. Totem can express that as a principal under `/guests/guest-1` with per-thing grants and a hard expiry, created by a guest-invitation adapter. A door code belongs to the lock adapter, not the account; Guest Mode is a privacy mode, not a grant.

**Presence can mint grants, but must not be the only lock.** A presence adapter emits `presence@1`; the policy adapter can turn a confirmed presence session into a short-lived grant ("the cleaner is here, the front door may open until 11:30"). The core should not evaluate presence: presence is slow and lossy, and the core stores nothing. The safe shape is a grant with a hard `not_after`, checked by the bus, so a crashed policy adapter cannot leave a stale guest grant open. Presence must never be the only condition for safety or egress: a dead phone must not lock someone in or out (see [phones and presence](09-phones-presence.md)).

**Shared devices have several authorities.** Matter ACLs are per fabric, and each controller has its own fabric [15][16]. If a lock is administered by Apple Home and also shared into Totem, Totem's grants govern what Totem's users can ask Totem to do; they do not revoke Apple's administrator. Apple says so directly about accessory apps [1]. Totem should model a device's other control planes as data and events, not pretend to be the only authority.

**Privacy is retention and query, not just routing.** A grant that stops a child's client from receiving a parent's location does nothing if the recorder stored the event and will answer anyone with `/**` observe. The recorder adapter must apply the caller's grants to query results, and `/**` must mean "may store", not "may serve to everyone". Ephemeral schemas are the blunt tool for precise location; they are all-or-nothing, so the product needs a middle tier for "retained for these principals only" [PRIMITIVES.md](../PRIMITIVES.md) invariant 11.

**Provenance needs a principal, not just "human".** The current provenance values cannot tell a parent from a child from a guest, and a shared wall tablet logged in as one household account makes every request look like the same person. The bus already checks a grant for a principal, so it can stamp the verified `principal_id` and the authentication strength onto the event. An unauthenticated voice input or shared tablet is not human like a PIN-unlocked phone, and should not be treated as such for locks, cameras or money.

**The `ask` verdict needs an approver policy.** [PRIMITIVES.md](../PRIMITIVES.md) says `ask` suspends until "a human principal approves". In a household, that is underspecified: which human, may the requester approve themselves, may a child approve a sibling, what happens at 2am? Both platforms give member management to a specific role or toggle rather than to every human [1][5]; Totem needs an approver pattern, a minimum count, self-approval rules and an expiry, all recorded.

**Audit is a client projection.** "Who opened the front door?" is a query over grants and events, not a core feature. An access-review client should show every principal, its role template, its effective grants, its approvers and the external controllers that also hold the device: a view over the bus, consistent with principle 9.

## Design implications

1. **Keep role names out of the core.** Ship default role templates in the policy adapter (admin, adult, member, child, guest) as data, not as a core enum or a new primitive. A household can rename or add a role without a core change.
2. **Compile high-risk grants to stable thing ids.** Locks, doors, cameras, alarms and money feeds should be granted per thing id, not only by path glob. A path glob on `/house/**` can widen when a new device is mounted under that subtree, and a device with two mounts can be reached through the other one.
3. **Put an optional validity window on every grant.** Add `not_before`, `not_after` and `issued_by` (the policy decision or approval that created it), checked by the core. Cap the TTL for guest and presence grants. This is what makes a crashed policy adapter fail closed without leaving last night's guest grant live.
4. **Let presence issue short-lived grants, never gate safety.** A presence session can grant convenience actions (lights, media, guest Wi-Fi) with a grace period after the last sighting. Do not make door egress, heating or alarm control depend on a phone. Entry should use a time window plus a PIN or an `ask`, not presence alone (see [phones and presence](09-phones-presence.md)).
5. **Stamp the verified principal and auth strength on every event.** The envelope needs `principal_id` and something like `auth: session | device | voice | shared_client | none`, written by the bus or the client adapter, never by the caller. Keep human for authenticated humans only; a shared tablet or an unrecognised voice is `shared_client` or `external_untrusted`.
6. **Give `ask` an approver set.** A grant with `ask` should carry who may approve (a path pattern or role), how many approvals, whether the requester may self-approve, and a timeout. Default: no self-approval, children cannot approve, timeout denies, and the approval is an event linked by `caused_by` to the request.
7. **Make guest invitation an adapter.** One adapter mints the guest principal, the per-thing grants and the expiry; another (the lock adapter) owns door codes. The guest principal gets no camera history, no presence history and no admin. Revocation deletes the grants and expires the principal; the audit trail stays.
8. **Record external control planes.** Matter and cloud adapters should emit what other fabrics or accounts can reach a device (`controller@1` or equivalent). An access-review client can then warn "this lock is also administered by Apple Home" instead of implying that a Totem revocation is complete.
9. **Treat adapter credentials as household property.** An adapter logged in as one person's Google account is a single point of failure: removing that person can remove devices and history [4]. Give credentials a custodian principal, a transfer and recovery path, and a leave-household flow that hands over device custody. Keep at least two administrators; a single owner account that cannot be deleted concentrates control in one login [12].
10. **Filter recorder queries by the caller's grants.** A storage adapter that answers `/**` queries must apply the same observe grants as the live bus. Mark precise location ephemeral by default; retain only the derived `home/away` state unless a principal explicitly opts in.
11. **Rate-limit per thing as well as per grant.** Two adults, a child and an agent each holding a legal grant can still cycle a thermostat or a relay. Put a cooldown on the thing or route, not only on each principal's grant [PRIMITIVES.md](../PRIMITIVES.md) invariant 3.
12. **Build access review and audit as clients.** No UI in the core: a client subscribes to grant events and renders the household's effective permissions, pending `ask` requests and external authorities. That keeps principle 9 and gives one place to answer "who can open what?".

## Open questions

1. **Who is the root human?** [PRIMITIVES.md](../PRIMITIVES.md) says only the root human principal can raise grants, but a two-adult home has two plausible roots. Options: one root plus delegated admins; a root group with two members; multiple roots with a two-person rule for new admins. **Recommendation:** a root group containing at least two adults, with a documented break-glass recovery, because a single root recreates Home Assistant's owner-account single point of failure [12].
2. **Do time bounds belong in the core grant, or only in the policy adapter?** Options: policy-only revocation; a core `not_after` field; a separate lease adapter. **Recommendation:** core `not_after` with a capped TTL, because decision 3 in [PRIMITIVES.md](../PRIMITIVES.md) keeps enforcing a cached table when the policy adapter dies, and a cached guest grant without an expiry would stay open.
3. **How should private events be retained?** Options: ephemeral only; recorder-side filtering by grant; payload encryption to a household group key; a separate bus per person. **Recommendation:** recorder-side filtering plus ephemeral for precise location now, and revisit encryption only if a real threat model needs it. A per-person bus contradicts the single-stream principle.
4. **Does a child get a principal?** Options: presence-only person with no login, like Home Assistant's child example [12]; a restricted principal; a full member with guardrails. **Recommendation:** a restricted principal with no admin, no locks, cameras or money, a parent as approver, and an audit view for the parent. Age and consent are a product and legal decision, not a grant-language one.
5. **Can a Resident delegate admin, as Apple allows with Add and Edit Accessories?** Options: admin is delegable with audit; only the root group can delegate; delegation requires two approvals. **Recommendation:** delegable by an admin, but adding a new admin needs a second admin's approval and is surfaced in access review.
6. **Should Totem write per-person Matter ACLs?** Options: one Totem controller identity per fabric; an ACL subject per person; per-person fabrics. **Recommendation:** one controller identity per Totem fabric, with per-person authority enforced at Totem. Per-person ACLs are not portable: a device may support only 3 ACLs, 4 subjects per ACL and 3 targets per ACL, and an ACL cannot represent people who share a controller [16].
7. **How should a guest's grant behave when their phone dies or presence is lost?** Options: immediate revocation; a fixed grace period; the stated time window only. **Recommendation:** the time window is the authority, presence can only shorten it, and a grace period prevents a dead battery from locking a guest out mid-visit.

## Sources

1. Apple, "Share control of your home", published 2026-03-31 — https://support.apple.com/en-us/102386
2. Apple, iPhone User Guide, "Invite others to control accessories in your home on iPhone" (Guest role requires iOS 18 or later), accessed 2026-12-01 — https://support.apple.com/guide/iphone/invite-others-to-control-accessories-iphcbaf7e8f3/18.0/ios/18.0
3. Apple, Home User Guide, "Share control of Home accessories on Mac", accessed 2026-12-01 — https://support.apple.com/guide/home/share-control-hmeecfab3012/mac
4. Google, "Manage people and permissions in the Google Home app", accessed 2026-12-01 — https://support.google.com/googlehome/answer/9155535?hl=en
5. Google, "Invite a home member" (Admin and Member permission table), accessed 2026-12-01 — https://support.google.com/googlehome/answer/17073845?hl=en
6. Google, "Control your privacy on your shared devices with Guest Mode", accessed 2026-12-01 — https://support.google.com/googlehome/answer/10217706?hl=en
7. Google, "Guests and your Google connected home devices", accessed 2026-12-01 — https://support.google.com/googlehome/answer/7177221?hl=en
8. Google Nest, "Learn about presence signals, presence sensing & how to manage your data", accessed 2026-12-01 — https://support.google.com/googlenest/answer/10000312?hl=en
9. Google Nest, "Set up Parental controls & Digital wellbeing on devices in your home", accessed 2026-12-01 — https://support.google.com/googlenest/answer/16686287?hl=en
10. SmartThings, "Share Control of your Smart Devices", updated 2023-10-04 — https://support.smartthings.com/hc/en-us/articles/360051931312-Share-Control-of-your-Smart-Devices
11. SmartThings, "Locations in the SmartThings App", updated 2023-08-16 — https://support.smartthings.com/hc/en-us/articles/360052389671-Locations-in-the-SmartThings-App
12. Home Assistant, "People and user configuration", documentation version 2026.11.3, accessed 2026-12-01 — https://www.home-assistant.io/docs/configuration/user-configuration/
13. Home Assistant, "Person" integration, accessed 2026-12-01 — https://www.home-assistant.io/integrations/person/
14. Home Assistant, "Dashboard views" (visibility is display-only), accessed 2026-12-01 — https://www.home-assistant.io/dashboards/views/
15. Home Assistant, "Matter" integration (fabric sharing), accessed 2026-12-01 — https://www.home-assistant.io/integrations/matter/
16. Matter SDK (connectedhomeip), "Access Control Guide" (master branch), accessed 2026-12-01 — https://github.com/project-chip/connectedhomeip/blob/master/docs/guides/access-control-guide.md
17. Home Assistant, "Multiple dashboards" (require_admin), accessed 2026-12-01 — https://www.home-assistant.io/dashboards/dashboards/
18. Google Nest, "Learn about Family Accounts and how to share access to your Nest home" (per-camera live link and password), accessed 2026-12-01 — https://support.google.com/googlenest/answer/9304271?hl=en
