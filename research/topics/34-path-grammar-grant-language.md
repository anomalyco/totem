# Path grammar and grant pattern languages

## Summary

- Nine systems separate *matching a name* from *deciding authority*: a small wildcard language matches paths, and a different rule — deny-overrides, ordered policies, or a relation graph — decides who may act. The systems where one string wildcard crosses separators (AWS IAM ARNs, Cedar's `like`) are the failure mode to design out, not the model to copy.
- NATS, Zenoh and MQTT agree on exactly one construct: a wildcard that matches one whole segment. They disagree on the rest — NATS `>` matches one or more trailing tokens, MQTT `#` matches zero or more levels including the parent, Zenoh `**` matches zero or more and may sit anywhere — so Totem's portable subset is `*` plus a trailing `**` meaning zero or more.
- Deny-wins allow/deny entries are the smallest thing that expresses guests, exceptions and "everything except"; ordered first-match (Biscuit) makes the answer depend on authorizer order, and additive-only (Kubernetes RBAC) cannot express an exception at all.
- Guests, rooms and aliases are not pattern problems. A guest is a grant with an expiry; a room is a thing other things are mounted under; an alias is a second mount. Patterns should be anchored to the id named by their longest literal prefix, so a rename or a second mount neither widens nor loses authority.
- The result is one grammar for Path patterns, shared by Route and Grant, with Schema as a separate axis. Folding the schema into the path is what breaks the NATS mapping, because NATS tokens are positional and Totem paths have variable depth.

## How it works

### The three transports

**NATS.** Subjects are dot-separated and case-sensitive; `*` matches exactly one token and `>` matches one or more trailing tokens [1]. A subject may contain any UTF-8 except whitespace, tabs and line breaks, while `.`, `*` and `>` cannot appear inside a token, and `$` prefixes are reserved for the server (`$SYS`, `$JS`, `$KV`, `$SRV`, `_INBOX`) [1]. The documentation recommends about 16 tokens and under 256 characters [1]. Authorization is two independent subject lists, publish and subscribe, each with `allow` and `deny`; deny wins, an allow list closes everything else, and — a trap for any compiler — an empty allow list (`publish: []`) parses as no list at all and is unrestricted, so "block everything" must be written `deny: [">"]` [2].

**Zenoh.** Keys are slash-joined, non-empty UTF-8 chunks; leading and trailing `/` and `//` are forbidden, and a key may not contain `*`, `$`, `?` or `#` [3]. Key expressions add `*` (a whole chunk, and it must be surrounded by `/`), `$*` (a partial chunk) and `**` (anything, including nothing; it may appear at the beginning of an expression or after a `/`, and only `/` may follow it) [3]. Canonical forms are enforced — `**/**` must be written `**`, `**/*` as `*/**`, `$*$*` as `$*`, and a lone `$*` as `*` — so two expressions addressing the same set are the same string [3]. The access-control plugin has rules carrying `permission`, `flows` (ingress, egress), `messages` (put, delete, declare_subscriber, query, reply, …) and `key_exprs`, plus `subjects` matched on interface, certificate common name or username, and a `default_permission`; the configuration cannot be changed at runtime and needs a restart [4].

**MQTT.** Topic levels are separated by `/`; `+` matches one level and must occupy the whole level; `#` matches any number of levels, must be last, and includes the parent (`sport/#` matches `sport`) [5]. Adjacent separators are a legal, distinct zero-length level, and a leading or trailing `/` creates a distinct topic [5]. Topic filters beginning with `+` or `#` never match topic names beginning with `$` [5]. Shared subscriptions use `$share/<ShareName>/<filter>` [5]. A Topic Alias is a per-connection integer that stands in for a long topic name inside one network connection — wire compression, not a name [5]. The specification defines no ACL language: it says implementations *should* provide access controls after CONNECT and *should* consider limiting broad filters such as `#` [5]. Mosquitto is the concrete prior art, with per-user topic ACLs and `pattern` lines where `%u` (username) or `%c` (client id) must occupy a whole level, and every pattern applies to every user [6].

### String wildcards with explicit deny: AWS IAM

An IAM statement has an `Effect` and a `Resource` naming ARNs, and `*` and `?` may appear in any ARN segment except the service segment [7]. Matching is string matching, not hierarchy: `*` replaces everything in a segment *including* `/`, and an asterisk that is the last character of a segment can expand past the colon boundaries [7]. The documentation's own S3 example matches `1/2/test/3/object.jpg` and `1///test///object.jpg` with `bucket/*/test/*` [7]. Evaluation unions identity and resource policies, intersects a permissions boundary, and an explicit deny in either overrides the allow [8].

The lesson is precise: an ARN looks like a path but is matched as a string, so a grant writer cannot tell from the pattern whether it covers one object or a whole subtree.

### Entity hierarchies and conditions: Cedar

Cedar policies are `permit` or `forbid` over a scope of principal, action and resource, with optional `when`/`unless` conditions; scope operators are `==`, `in` and `is`, and templates may use `?principal` or `?resource` [9]. Entities carry an immutable, non-reusable uid, attributes and a `parents` list, so the hierarchy is a DAG and an entity can have several containers [12]. `in` is transitive and reflexive: an entity is always in its own hierarchy [11]. The authorizer is default-deny, `forbid` overrides any `permit`, and a policy that errors is *skipped* rather than denying the request [10].

Cedar also shows the trap inside a modern language: the `like` operator's `*` matches zero or more of *any* character, including `/` — the documentation's `context.location like "s3:*"` matches `s3://bucketA/redTeam/some/thing` [11]. Cedar's hierarchy is the entity graph, never the string. That split — `in` for structure, `like` for text — is the one to copy.

### Relations: Zanzibar and OpenFGA

Zanzibar stores relation tuples and answers checks against a namespace configuration, with decisions that respect the causal ordering of user actions and stay externally consistent [15]. OpenFGA implements the same model: objects are `type:id`, users may be users, objects or usersets (`group:eng#member`), and relation definitions compose other relations with union, intersection and exclusion (`but not`) [13][14]. `X from Y` follows a relation on a related object, so viewers of a document can be defined as viewers of its parent folder, transitively [14]. Type restrictions such as `[user, user:*, team#member]` say which kinds of subject may be written to a relation [14].

Two things matter for Totem. The model is graph-shaped and per-object-type, not tree-shaped: a document has a parent folder, a thing has rooms, and neither is a path prefix. And public access is a first-class subject (`user:*`) rather than a wildcard in a name [14], which is a cleaner way to say "anyone in the household" than `/**`.

### Delegation with datalog: Biscuit

Biscuit is an authorization token built on Datalog: facts, rules, checks and allow/deny policies [17]. All checks must pass; policies are evaluated in the order the authorizer fixes, stopping at the first that matches, so a deny rejects and an allow accepts only if every check passed; no match means reject [17]. The token is attenuated offline by appending a block, and block scoping guarantees that adding a block can only restrict: by default a rule, check or policy trusts facts from the authority block, the authorizer and its own block, and nothing else [17]. Revocation is explicitly out of scope and needs external state [16].

Biscuit is the best existing answer to "an adapter hands a narrower capability to its child": attenuation is cryptographic and the scoping rule is what makes it safe. It is a poor fit for a hot path, because ordered first-match means the answer depends on authorizer configuration rather than on the grants alone.

### Additive, and per-object: Kubernetes RBAC and POSIX ACLs

Kubernetes RBAC rules name `apiGroups`, `resources`, `verbs` and optionally `resourceNames`; `*` is allowed in the first three, `nonResourceURLs` allows a trailing `*` glob, and permissions are purely additive — there are no deny rules [18]. Resource names are exact strings, and a top-level `create` cannot be restricted by name because the name is not known at authorization time [18]. Aggregated ClusterRoles combine other roles by label selector [18].

POSIX ACLs are the opposite extreme: an entry names one user or group on one inode and there is no pattern syntax at all, while a directory's *default* ACL is inherited by objects created inside it [19]. The `ACL_MASK` entry caps what named users, the group entry and named groups may be granted, and the access check tests the owner entry directly, then a named-user entry together with the mask [19].

RBAC shows why additive-only fails a household: "the guest may use the spare room except the safe" has no expression. POSIX ACLs show why per-object entries do not scale: every new thing needs an entry for every principal, and the mask is a per-object cap rather than a policy.

### The nine side by side

| System | Unit matched | Wildcards | Structure | Deny | Relations, conditions |
| --- | --- | --- | --- | --- | --- |
| NATS | subject | `*` one token, `>` one-or-more trailing | dot tokens, `$` reserved | allow and deny, deny wins | none |
| Zenoh | key | `*`, `$*`, `**` zero-or-more, anywhere | slash chunks, canonical forms | allow/deny rules, `default_permission` | none |
| MQTT 5 | topic | `+` one level, `#` zero-or-more trailing | slash levels, empty level distinct | not in the spec; broker-defined | none |
| AWS IAM | ARN string | `*`, `?` in any segment but service, crosses `/` | none | explicit deny wins | condition block |
| Cedar | entity | `like` `*`, text only | entity DAG, `in` | `forbid` wins | `when`/`unless` |
| Zanzibar, OpenFGA | object plus relation | none | relation graph, `X from Y` | exclusion (`but not`) | the model is relations |
| Biscuit | datalog fact | string operators including regex | none | ordered allow/deny, first match | full datalog |
| Kubernetes RBAC | resource plus verb | `*`, suffix `*` for URLs | namespace only | none, additive | none |
| POSIX ACL | inode plus principal | none | default-ACL inheritance | mask intersection | none |

Three patterns run through the table. Every system that stayed usable kept the *name* language small and put the interesting logic elsewhere — relations, conditions, ordered policies. Deny-overrides appears wherever exceptions are expected, and the one system without deny is also the one that cannot express them. Where a wildcard can cross a separator, the documentation has to warn about it (IAM's `///` example, Cedar's `s3:*`), which is a tax Totem can refuse to pay.

## What it means for Totem

**Path.** The grammar is only half the primitive. A path is a slug that can be encoded and matched; the id is identity; the display name ("Kitchen", "Anna's room") is schema or relation data, never a path segment. The draft already says paths are mutable mounts on a stable id [PRIMITIVES.md](../PRIMITIVES.md); the grammar below is the missing encoding rule.

**Event.** An event's path is the readable label; the grant check is against the id that path resolves to, so renaming or re-mounting never silently moves authority [PRIMITIVES.md](../PRIMITIVES.md).

**Route and Grant.** One grammar serves both: a route is a standing pattern, a grant is a pattern plus verbs, schemas and attributes. Because the grammar is a literal prefix, a `*` per segment and a trailing `**`, "does this grant cover this route" is a segment-by-segment comparison rather than general glob intersection, so a flow's routes can be validated against its grant at install.

**Adapter.** A bus adapter is the only component that meets a foreign namespace, and it must reject what it cannot encode rather than mangle it. The NATS and Zenoh adapters are where the mapping is total or not; topic 18 already requires it to be total and reversible ([18-event-bus-storage-rust.md](18-event-bus-storage-rust.md)).

**Flow.** A flow is a principal with its own pattern grant, never the union of its endpoints' grants, so a flow that reads a bank feed and posts to chat is two granted patterns rather than an implicit whole [PRIMITIVES.md](../PRIMITIVES.md).

**Thing.** Rooms and aliases are mounts and relations, not path syntax. A thing mounted twice has two paths and one id, which is what makes the alias cases fall out of the design instead of needing a feature.

### The hard cases

| Case | Pattern | What the pattern does not do |
| --- | --- | --- |
| Guest in the spare room | `allow observe, request on /rooms/spare/**` | expiry, rate limit, `ask`; anchor is the room's id |
| Guest must not reach the safe | `deny request, observe on /rooms/spare/safe/**` | deny must inherit down the subtree and win over any allow |
| Room renamed | unchanged | the grant follows the id, not the slug |
| Light mounted in the hall and the kitchen | `/rooms/hall/light-3` and `/rooms/kitchen/light-3` | one id, two mounts; both patterns reach it |
| "Anything switchable in the room" | `allow request on /rooms/spare/** for schemas {power@1}` | the schema axis does the filtering |
| Read the battery but not the serial | no pattern | needs a schema split, not a wildcard |

**Guests.** A guest grant is an ordinary grant whose anchor is the spare room, with an expiry, a rate limit and `ask` on anything physical. The pattern alone would give a guest the whole house or nothing; the attributes are what make it a guest. Adding a lamp to the room later is covered because the anchor is the room's id and the mount is what changed — provided mounting is an `admin` act that emits an event, which the draft already proposes (C6 in [SYNTHESIS.md](../SYNTHESIS.md)).

**Rooms.** Two designs are possible. A room can be a *prefix* — `/rooms/kitchen/light-3` — in which case patterns are enough for the common case. Or rooms can be relations in `relations@1` data, in which case the policy adapter resolves "all things in the kitchen" to a set of ids and emits grants. Totem needs both: the prefix for grants that must be cheap and decidable on the bus, the relation for a thing in two rooms and for a group like "downstairs" that is not a path. The pattern language should not try to express the relation.

**Aliases.** MQTT's Topic Alias is not this. In Totem an alias is a second mount: `/adapters/hue/bridge-1/light-3` and `/rooms/kitchen/light-3` are the same id. A grant anchored at either path reaches the same thing, which is intended. The dangerous case is the reverse: a thing *moved into* a granted subtree widens the grant. That is why a mount needs `admin` and why the mount event has to reach the policy adapter, which can then ask, veto or record it.

## Design implications

1. **Fix the grammar and reject everything else.**

   ```text
   path    = "/" segment *( "/" segment )
   segment = alnum *( alnum / "-" / "_" )
   alnum   = %x61-7A / %x30-39

   pattern = "/" "**"
           / "/" pseg *( "/" pseg ) [ "/" "**" ]
   pseg    = segment / "*"
   ```

   Segments are lowercase letters, digits, `-` and `_`, starting with a letter or digit, which excludes every character the three transports reserve or treat specially (`$`, `.`, `*`, `>`, `#`, `?`, spaces and slashes). There are no empty segments, no trailing slash and no escaping. Keep a path to about 16 segments and the whole `totem.<instance>.<schema>.<path>` under 256 characters, the shape NATS recommends [1], and reject a path that does not fit rather than truncating it. A leading `*` is allowed (`/*/kitchen`) and `/**` is the whole tree.

2. **One grant shape.**

   ```text
   grant <principal> {
     allow <verbs> on <pattern> schemas [<schema>@<version>, …] [until <time>] [rate <n>/<window>] [ask]
     deny  <verbs> on <pattern> schemas [*]
   }
   ```

   The verbs are `observe`, `request`, `configure` and `admin`, the four C7 proposes ([SYNTHESIS.md](../SYNTHESIS.md)). The path pattern is the only place a path wildcard appears. A deny may write `*` for schemas, or omit them, to mean every schema; time, rate and `ask` are attributes of an allow, and a deny carries none of them. A verb with no allow entry is denied, which is what default deny means in practice.

3. **Two wildcards, no more.** `*` is exactly one segment; `**` is zero or more and only at the end. No `$*`, no mid-pattern `**`, no character classes, no percent-encoding, no alternation. `*` is the only construct with the same meaning in all three transports, and a mid-pattern `**` has no NATS form at all.

4. **A trailing `**` includes the anchor, and the NATS adapter compensates.** MQTT `#` and Zenoh `**` include the parent; NATS `>` does not [1][3][5]. Define `**` as zero-or-more — it reads correctly for rooms — and have the NATS adapter subscribe to both `totem.<i>.<s>.<prefix>` and `totem.<i>.<s>.<prefix>.>` for one grant. Do not weaken the grammar to match one transport's edge.

5. **Deny wins, default deny, and an empty allow is never emitted.** Compile every NATS permission block to explicit allow and deny lists, and compile a grant with no allows to `deny: [">"]`, never `allow: []`, because NATS reads the empty list as unrestricted [2]. Deny entries should inherit down a subtree, so `deny … on /rooms/spare/safe/**` also covers a new device inside the safe.

6. **Anchor patterns to ids and resolve at check time.** Store a grant as `(anchor_id, relative pattern)`, where the anchor is the thing named by the longest literal prefix, and re-resolve against the mount tree whenever the mount epoch changes. A rename keeps the grant, a delete fails closed, and a new mount is a deliberate widening rather than a silent one. This is C6's "a path pattern resolves to ids when checked" made concrete [SYNTHESIS.md](../SYNTHESIS.md).

7. **Keep the schema out of the path, and put it first on the wire.** Path segments stay stable across schema changes, and the schema is the axis grants filter on. On NATS and Zenoh use `totem/<instance>/<schema>/<path…>`, so a grant for one schema over a subtree is `totem.<i>.brightness@1.rooms.spare.>` — expressible in NATS only because the schema comes before the variable-depth path. Require schema names without `.` or `/`, and instance ids that are a single token.

8. **Zenoh maps one-to-one; do not use its ACL as the grant table.** `totem/<instance>/<schema>/<path…>` with `*` and a trailing `**` is already Zenoh syntax, canonical forms included. The ACL plugin is static configuration requiring a restart and can only filter message types by key expression [4]; it cannot express expiry, rate, `ask` or provenance. Use it as a coarse per-peer fence and keep per-event checks in the core.

9. **MQTT is the closest match.** `#` already means zero-or-more including the parent, so `totem/<instance>/<schema>/<path…>` maps with no pair rule. Forbid `$` anywhere in a segment: NATS reserves the prefix [1], MQTT refuses to match it with a leading wildcard [5], and Zenoh forbids it in keys [3].

10. **Fence at the transport, enforce at the bus.** A NATS credential or a Zenoh ACL can only say publish or subscribe per subject. It cannot check the verb, the schema, the rate, the provenance or `ask`. Every event crossing back into the core is checked again, so a compromised bus adapter gains a transport, not authority.

11. **Policy compiles to grants; patterns do not grow conditions.** Relations (rooms, groups, delegation), time, rate, `ask` and provenance stay in the policy adapter and in grant attributes. When a rule needs "the kitchen" as a relation, the adapter resolves it to ids and emits a grant; the bus never evaluates a graph.

12. **Schema-level in v1, member-level later.** "May read `battery@1` but not `serial@1`" is a schema split, not a pattern feature. If member-level grants are ever needed, they are a new axis with their own decision record, as the swarm draft already notes ([architecture.md](../swarm/architecture.md)).

## Open questions

1. **ASCII slugs or UTF-8 segments?** Sources allow UTF-8 in all three transports [1][3][5], and a household will want "Küche". Options: ASCII-only segments with the display name stored separately (recommended, because case folding and normalisation are where reversible mappings die), or UTF-8 with an explicit NFC rule. Cost of the recommendation: a slugify step, collision suffixes, and a rule for who owns the slug.

2. **`**` zero-or-more or one-or-more?** Zero-or-more matches MQTT and Zenoh and reads correctly ("the room and everything in it"), at the cost of the NATS pair rule. One-or-more makes NATS exact and makes every room grant need a second entry for the room itself. Recommendation: zero-or-more.

3. **Resolve at check or freeze at issuance?** Check-time (recommended) means a new bulb in the guest room is covered as soon as it is mounted; freeze-time means a grant never widens without a fresh decision. The mount-is-`admin` rule makes check-time safe, but it is a product call about how much a guest grant should follow the furniture.

4. **Does a subtree grant follow a thing moved out of it?** Recommendation: no. The grant anchors to the subtree, so the thing leaves the grant when it leaves the room. The swarm draft leans the same way — `Subtree` re-resolved, `Things` following identity ([architecture.md](../swarm/architecture.md)) — and it is the behaviour a guest grant needs.

5. **Member-level schema grants.** Splitting a schema is a versioning cost; a member selector is a new pattern axis. Recommendation: split the schema when it matters (a device with a serial number) and refuse member-level grants in v1.

6. **Federation naming.** If a peer's events arrive under `/peers/<name>/…` locally, the instance prefix stays transport metadata and never appears in a Totem path or grant. The alternative — instance ids inside grants — leaks transport into policy. Recommendation: map at the federation adapter.

7. **Who owns the wire layout?** `totem/<instance>/<schema>/<path…>` touches the NATS and Zenoh adapters and the topic 18 and 19 recommendations ([18-event-bus-storage-rust.md](18-event-bus-storage-rust.md), [19-robotics-zenoh-ros.md](19-robotics-zenoh-ros.md)). It needs one decision record rather than a per-adapter choice.

## Sources

1. NATS Documentation, "Subjects" (docs version 2.15, latest), read 2026-12-01 — https://docs.nats.io/nats-concepts/subjects
2. NATS Documentation, "Authorization" (docs version 2.15, latest), read 2026-12-01 — https://docs.nats.io/running-a-nats-service/configuration/securing_nats/authorization
3. Zenoh Documentation, "Abstractions" (1.x reference manual), read 2026-12-01 — https://zenoh.io/docs/manual/abstractions/
4. Zenoh Documentation, "Access Control" (Zenoh 1.0 ACL configuration), read 2026-12-01 — https://zenoh.io/docs/manual/access-control/
5. OASIS, "MQTT Version 5.0", OASIS Standard, 7 March 2019 — https://docs.oasis-open.org/mqtt/mqtt/v5.0/os/mqtt-v5.0-os.html
6. Eclipse Mosquitto, "mosquitto.conf(5)" manual, read 2026-12-01 — https://mosquitto.org/man/mosquitto-conf-5.html
7. AWS, "IAM JSON policy elements: Resource", read 2026-12-01 — https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_resource.html
8. AWS, "Policy evaluation logic", read 2026-12-01 — https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html
9. Cedar Policy Language Reference Guide, "Policy grammar", read 2026-12-01 — https://docs.cedarpolicy.com/policies/syntax-grammar.html
10. Cedar Policy Language Reference Guide, "How Cedar authorization works", read 2026-12-01 — https://docs.cedarpolicy.com/auth/authorization.html
11. Cedar Policy Language Reference Guide, "Operators and functions", read 2026-12-01 — https://docs.cedarpolicy.com/policies/syntax-operators.html
12. Cedar Policy Language Reference Guide, "Entities and context syntax", read 2026-12-01 — https://docs.cedarpolicy.com/auth/entities-syntax.html
13. OpenFGA Documentation, "Concepts", read 2026-12-01 — https://openfga.dev/docs/concepts
14. OpenFGA Documentation, "Configuration Language", read 2026-12-01 — https://openfga.dev/docs/configuration-language
15. R. Pang et al., "Zanzibar: Google's Consistent, Global Authorization System", USENIX ATC 2019 — https://www.usenix.org/conference/atc19/presentation/pang
16. Eclipse Biscuit, "Why biscuit", read 2026-12-01 — https://www.biscuitsec.org/docs/why-biscuit/
17. Eclipse Biscuit, "Datalog" reference, read 2026-12-01 — https://www.biscuitsec.org/docs/reference/datalog/
18. Kubernetes Documentation, "Using RBAC Authorization", read 2026-12-01 — https://kubernetes.io/docs/reference/access-authn-authz/rbac/
19. Linux man-pages project, "acl(5)", read 2026-12-01 — https://man7.org/linux/man-pages/man5/acl.5.html
