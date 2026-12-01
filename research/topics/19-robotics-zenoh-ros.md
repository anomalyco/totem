# Robots and high-rate devices: ROS 2, DDS, Zenoh and Valetudo

## Summary

- ROS 2 is a typed graph of nodes, topics, services and actions: streams, short request/reply, and long-running goals with feedback and cancellation [1][2][3][4].
- An action is not a separate transport. It is three services and two topics, with a client-generated goal UUID and a six-state goal machine [9].
- DDS/RTPS supplies discovery, serialisation and transport; QoS must match before a connection exists, and reliability, durability and history are separate policies [5][6][15][16].
- Zenoh adds key-expression pub/sub/query over peer, brokered or routed networks, and bridges ROS 2 where DDS multicast does not reach; `rmw_zenoh` replaces DDS as the ROS 2 middleware [17][19][20][21].
- A robot fits Totem as a Thing with state schemas, stream handles and action-shaped requests. Valetudo is the practical vacuum case: a capability-based MQTT API with retained state and non-retained commands [27][28].

## How it works

### ROS 2: nodes, topics, services, actions

A ROS 2 node is "a participant in the ROS 2 graph" and typically the unit of computation; it can publish, subscribe, serve or call services, and run actions [1]. Connections come from middleware discovery, not a central master [1][7][10].

Topics carry continuous streams such as sensor data and robot state. They are strongly typed, anonymous and many-to-many, and a recorder is just another subscriber [2]. Services are remote procedure calls with one server and many clients, and should return quickly because the client waits [3]. Actions are for long-running work: a goal, feedback, a result, and the option to cancel or preempt. The docs recommend a service for short RPC and an action only for genuinely long work, because action setup and monitoring has overhead [4].

`ros2 topic list` and `ros2 service list` hide action internals by default; `ros2 action list` presents the action as one unit [9]. An adapter that enumerates only topics and services will miss actions. ROS 2 also defines managed nodes with unconfigured, inactive, active and finalized states; an inactive node does not process data or answer service requests [13].

### What an action actually is

"Under the hood, an action is made up of three services and two topics" [9].

| Part | Direction | Role |
| --- | --- | --- |
| `send_goal` service | client to server | Carries the goal and goal UUID; the server accepts or rejects and returns the accepted time. |
| `cancel_goal` service | client to server | Requests cancellation; the response lists goals moving to CANCELING, not goals already canceled. |
| `get_result` service | client to server | Returns terminal status and user result; the server caches the result for a configurable timeout. |
| `status` topic | server to all | Lists in-progress goals and states; default QoS is transient local, history depth 1. |
| `feedback` topic | server to all | User-defined progress for all goals; the server author chooses the rate. |

The goal machine has active states ACCEPTED, EXECUTING and CANCELING, and terminal states SUCCEEDED, ABORTED and CANCELED [9]. The client generates the goal UUID, so it always knows the id [9]. Status is for introspection, not used by the action client, and defaults to transient local depth 1, so a late subscriber gets the latest status [9]. Feedback goes to one topic per action server for all goals; clients filter, and the design doc flags this as a bandwidth concern [9].

So an action is a small state machine plus broadcast topics, not a private request/response channel.

### DDS underneath

ROS 2 is built on DDS/RTPS, which provides discovery, serialisation and transport [6][10]. DDS is a data-centric pub/sub standard defining the API and QoS semantics [15]; RTPS is the interoperable wire protocol [16].

The RMW interface hides the vendor. Fast DDS is the default, with Cyclone DDS, RTI Connext and GurumDDS supported; cross-vendor communication is not guaranteed, so a system should use one ROS version and one RMW [6]. DDS's flexibility costs complexity [10].

QoS policies cover history, depth, reliability, durability, deadline, lifespan, liveliness and lease duration [5]. Defaults are keep last, depth 10, reliable, volatile; sensor data is best effort with a smaller queue because timely latest samples matter more than completeness [5]. Reliability and durability are independent. Matching is request-versus-offer: a reliable subscription cannot connect to a best-effort publisher, and a transient-local subscription cannot connect to a volatile one, so incompatible profiles mean no messages at all [5].

Discovery is domain-scoped: nodes on the same domain discover each other, different domains cannot, and domain 0 is the default [7][8]. A process normally has one DDS participant. Participants are heavyweight because they join discovery and keep state, so ROS 2 uses one per process or context rather than one per node [11]. RTI Connext caps participants at 120 per domain, and each uses two ports [8][11].

DDS Security is optional and off by default; when enabled, per-enclave identity and permissions files provide encryption, authentication and access control [14]. That is separate from Totem grants.

### Zenoh and the ROS 2 bridge

Zenoh is a pub/sub/query protocol that unifies data in motion, data at rest and computations [17]. Its key/value space uses `/`; keys are slash-joined UTF-8 chunks, leading and trailing `/` are forbidden, and `*`, `$`, `?` and `#` are not allowed in keys. Key expressions add `*` for one chunk, `**` for any depth and `$*` for an infix match [18].

The main abstractions are key expressions, subscribers, publishers, queryables and storages. A queryable is a computation on a key expression triggered by a `get`; a storage subscribes, stores values and answers queries with the latest value per key [18]. That resembles retained schemas, but Zenoh's storage is a plugin or process, not core memory.

Deployment is peer, brokered (a client with one session to a router) or routed (a router mesh). Peers scout on UDP multicast 224.0.0.224:7446; routers listen on TCP 7447 and do not auto-connect [19][20].

`zenoh-plugin-ros2dds` is a plugin or standalone bridge that "bridges all ROS 2 communications using DDS over Zenoh" [20]. It discovers ROS 2 nodes on a DDS domain, routes their topics and service/action interfaces, and exposes them across bridges [20]. Services and actions map to queryables; in practice the three service calls become queryables, while feedback and status stay topics [9][20]. It can namespace routed names (including `/tf`, `/rosout` and `/parameter_events`), allow or deny interfaces by regex, cap per-topic rates (laser scans at 5 Hz, `/tf` at 10 Hz) and set priorities [20][34].

It is not transparent: it relies on CycloneDDS, is tested with `rmw_cyclonedds_cpp`, and warns that direct DDS between bridged hosts can cause loops [20]. The plugin is a Rust dynamic library that must match `zenohd`'s Rust and Zenoh versions or risk a crash from shared-type layout [20]. Since v0.11.0 it starts as a router on TCP 7447 [20]. Zenoh 1.10.2 and the plugin 1.10.2 shipped on 2026-10-28 [31][32].

`rmw_zenoh` is the other route: an RMW on zenoh-cpp that removes DDS [21]. REP 2000 lists `rmw_zenoh_cpp` as Tier 1 for Kilted Kaiju (May 2025 to November 2026) [22]. Its session expects a router; multicast discovery is off, discovery is host-local unless configured, and multiple hosts need one router pointed at another [21]. It is simpler, but needs a router and explicit config on both ends.

| | `zenoh-plugin-ros2dds` | `rmw_zenoh` |
| --- | --- | --- |
| What changes | No ROS 2 node changes; a bridge joins the DDS domain. | Every node uses `rmw_zenoh_cpp`. |
| DDS present | Yes, locally on the robot. | No. |
| Discovery | DDS multicast on the robot; Zenoh between bridges. | Zenoh router; multicast off by default. |
| Best for | Retrofitting existing robots and ROS tools. | New fleets where both ends are controlled. |
| Main risk | Loops if DDS leaks across the bridge; CycloneDDS dependency. | Router config and per-host discovery. |

### A robot as a Thing

A robot exposes what ROS 2 is built for: pose and odometry, joint states, battery, mode, maps, camera and lidar streams, and long-running actions such as navigate, dock or clean [2][24]. Nav2's `NavigateToPose` is concrete: the goal is a target pose, feedback carries current pose, elapsed time, estimated time remaining, recovery count and distance remaining, and the result carries an error code and message [24].

- **Thing**: `/robots/<name>`, with child things for a base, arm, camera, dock or vacuum.
- **State**: `pose@1`, `twist@1`, `battery@1`, `joint_state@1`, `mode@1`, emitted as events and optionally retained as the latest value.
- **Streams**: `image@1`, `scan@1`, `point_cloud@1`; the event carries a handle, not the bytes.
- **Requests**: `navigate.request@1`, `dock.request@1`, `clean.request@1`, each with a goal, `correlation_id` and deadline.
- **Progress and terminal**: `navigate.feedback@1`, `navigate.status@1` and `navigate.result@1`, caused by the request; cancel is a separate request.

This is not a new primitive: it is request, confirmation and causality applied to a longer request. The adapter owns the goal state because it owns the ROS action client; a flow emits the request and subscribes to the result instead of blocking.

### Valetudo: the vacuum case

Valetudo is a cloud replacement for supported vacuum robots. It runs on the robot after rooting, is not custom firmware, and presents a vendor-agnostic interface over vendor-specific backends [25][26]. Its goals are local control, no account, no vendor cloud and a browser UI [25]. Its supported list spans Xiaomi, Dreame, Roborock, Viomi and others [26].

Its integration surface is MQTT, plus Home Assistant MQTT autodiscovery [27][29]. The topic shape is `<prefix>/<identifier>/<Capability>/<property>`, with a `/set` suffix for commands [27]. Many state properties are retained; command properties are documented as not retained [27]. `BasicControlCapability/operation` accepts START, STOP, PAUSE or HOME, and `MapSegmentationCapability/clean/set` takes JSON with segment ids, iterations and ordering [27][29]. Map data is retained JSON, deflated for the raw form, with a Home Assistant variant [27].

The capability list is the Thing model: BasicControl, MapSegmentation, GoToLocation, ZoneCleaning, FanSpeed and others, with each robot implementing a subset [28]. That is close to "a thing is the set of schemas it speaks", except Valetudo's unit is a named capability with properties rather than a versioned schema.

The documented MQTT API has no goal ids, progress feedback or cancel operation for commands. A cleanup is a `/set` command, and the state returns on the retained property [27][29]. Valetudo is therefore good for state and command schemas, but poor for Totem's action semantics unless the adapter adds goal tracking and reports only what the robot supports.

### High-rate consequences

A ros2_control controller manager defaults to a 100 Hz update loop [23]. At that rate a sample arrives every 10 ms; camera and lidar payloads are larger. Per-sample durable logging is the wrong default.

Messages also stay in the middleware until the executor takes them, so a slow callback lets the QoS history and queue policy decide what to drop [5][12]. Sensor data is best effort with a smaller queue [5], and action feedback goes to one topic per server for all goals [9]. Treat high-rate data as a stream with a declared rate and delivery class.

## What it means for Totem

**Adapters.** A `ros2` adapter joins one DDS domain, owns one participant, discovers the graph and starts child adapters per robot or node. A `zenoh` transport adapter connects a remote robot's bridge. A `valetudo` adapter speaks MQTT and owns one child thing per vacuum. All three use the public adapter API; the adapter holds the DDS participant, MQTT session or bridge, and the core only routes events.

**Things.** A ROS 2 service becomes a request event and a confirmation event; a service server is a handler for request events. A robot is a thing whose schemas are its capabilities. `pose@1` and `battery@1` are state; `image@1` is a stream; `navigate.request@1` is an input; `navigate.feedback@1` and `navigate.result@1` are outputs. A vacuum's `BasicControlCapability` becomes `vacuum.request@1`; `MapSegmentationCapability` becomes `clean.segments.request@1`. There is no `robot` or `vacuum` type in the core. That is the aggregate-then-control-then-anything order: state first, then requests, then flows.

**Flows.** A flow can wire a pose stream to a light, a camera stream to a vision adapter, a battery threshold to a notification, or an LLM's plan to a `navigate.request@1`. The flow engine never needs to know whether the source is ROS 2, Zenoh or MQTT. For a long-running action it emits the request and subscribes to the result; it does not block.

**Events.** Every ROS 2 message, service reply and action transition produces an event; for camera and lidar the event carries a handle, not the payload. High-rate samples use `latest`; terminal results and commands use `reliable`. Action feedback is `latest` per goal by default, with an optional full-rate stream handle. This keeps "everything emits events" without turning the bus into a firehose.

**Push and pull.** ROS 2 topics are push, Valetudo's MQTT is push, and a Valetudo REST poll or a `ros2 bag` replay is pull. All three produce the same events, so flows cannot tell them apart.

**Stacking.** A robot adapter can own a ROS 2 node adapter, which owns one adapter per topic. A Zenoh bridge adapter can sit under the ROS 2 adapter for a remote robot. A Valetudo adapter can sit on a generic MQTT adapter.

## Design implications

1. **Ship a `ros2` adapter, not a robot adapter.** Join one DDS domain per adapter process, create one participant, and expose robots as child things. Make domain, namespace and allow/deny lists config, not code; the bridge's regex lists and rate caps are a good model [20][34].
2. **Use a small, versioned schema family.** `pose@1`, `twist@1`, `battery@1`, `joint_state@1`, `stream@1`, `action.request@1`, `action.feedback@1`, `action.status@1`, `action.result@1`. Keep vendor payloads in adapter schemas; never add a `robot` type to core.
3. **Model an action as request, feedback and result, not a new primitive.** Carry the ROS goal UUID as `correlation_id`; emit feedback and status caused by the request; emit one terminal result; make cancel a request that can be rejected. A cancel request is not a cancellation confirmation [9].
4. **Filter feedback by goal id in the adapter.** ROS 2 publishes all goals' feedback on one topic per action server [9]. Raw emission would leak other clients' goals into every flow and multiply traffic. Emit per-goal feedback and coalesce to `latest` unless a flow asks for the full stream.
5. **Separate acceptance deadlines from completion deadlines.** A request needs a short deadline for "did the server accept this?", but navigation or cleaning can run for minutes. Use `deadline_ms` for acceptance and a heartbeat or status event for liveness; do not put a five-second deadline on a ten-minute clean.
6. **Map delivery classes to QoS and diagnose incompatibility.** `latest` requests best effort, volatile, keep last 1; `reliable` requests reliable, volatile, keep last N; `retained` requests transient local, keep last 1. A reliable subscription cannot match a best-effort publisher, and a transient-local subscription cannot match a volatile one [5]. When no match is possible, emit a diagnostic instead of silently showing stale data.
7. **Carry high-rate payloads as stream handles.** The bus carries metadata (source, schema, rate, encoding, keyframe, expiry) and a short-lived handle; bytes stay out of the event log. Retain only the latest small state such as pose, battery and mode in bus memory.
8. **Normalise paths for Zenoh.** Totem paths are absolute and start with `/`; Zenoh keys forbid leading and trailing `/` and reserve `*`, `$`, `?` and `#` [18]. A Totem adapter publishing its own events over Zenoh must strip the leading slash and reject or encode those characters.
9. **Bridge remote robots with Zenoh, not by stretching DDS.** Put one bridge on the robot with a namespace per robot, allow only the interfaces Totem needs, and block direct DDS between robot and host; the bridge docs warn about loops [20]. Use `rmw_zenoh` only when both ends are controlled and a router is acceptable [21].
10. **Treat Valetudo as a capability adapter, not a robot protocol.** Subscribe to retained state, map capabilities to request schemas, use the retained property as confirmation, and expose the map as a stream or snapshot handle [27]. Advertise only the capabilities the robot has; do not invent cancel or progress the MQTT API does not provide.
11. **Keep DDS and Zenoh security at the adapter boundary.** DDS Security is per-enclave and off by default [14]. A Totem grant does not encrypt DDS multicast or authenticate a participant; the adapter must join a secured domain or run on a trusted segment, and its manifest should say which.
12. **Do not load these adapters as native Rust dylibs.** The Zenoh bridge's warning about exact Rust and Zenoh versions [20] is the coupling any native adapter loaded into the core would inherit. Prefer out-of-process adapters, which also suits a ROS 2 sidecar, or a stable ABI or WASM boundary.
13. **Test against real versions.** A minimal matrix: ROS 2 Jazzy (LTS, May 2024 to May 2029) with Fast DDS and CycloneDDS, `rmw_zenoh` on Kilted, and Valetudo 2026.10.0 (October 2026) over MQTT [22][30]. Record the versions in the adapter manifest and CI.

## Open questions

1. **Does Totem speak DDS natively, or only through an adapter?** Options: native DDS in core (lowest latency, but core gains a protocol and participant), a `ros2` adapter that owns DDS and translates to events (recommended), or Zenoh-only with `rmw_zenoh` on robots. Recommendation: the adapter for compatibility, with Zenoh-only as the preferred deployment for new fleets. This keeps the core free of protocol and thing types.
2. **Where does long-running action state live?** Options: the flow engine (flows await goals), the adapter (adapter owns goal state and emits events), or a separate goals adapter. Recommendation: the adapter, because it already owns the ROS action client and must reconcile status after reconnect. The flow engine stays stateless and subscribes to results; flows that need progress subscribe to feedback or status.
3. **Should action feedback be sampled or complete?** Options: every feedback message, coalesce to latest per goal, or a stream handle. Recommendation: latest per goal by default, with a `stream@1` handle for callers that need every sample. This mirrors the sensor-data QoS choice and stops one slow consumer blocking the action client [5][9].
4. **What is a robot's stable identity?** Options: ROS namespace, DDS participant GUID, hardware serial, Valetudo identifier, or an adapter-assigned UUID in config. Recommendation: adapter-assigned stable id in config, with hardware serial as an optional claim. Never derive identity from a ROS graph name; ROS names are absolute or relative and are a mount, not an identity [33].
5. **How much robot history should the default install keep?** Options: none (pure real-time), latest-only in bus memory, 24 hours, or full-rate recording. Recommendation: latest-only by default; a recorder adapter opts into reliable streams with a rate cap, and never records raw camera or lidar unless asked. Cost is dominated by high-rate payloads, not state changes [23][5].
6. **Who owns `/tf` and global frames with several robots?** Options: one global `/tf` (ROS convention, collision-prone), a `/tf` per robot namespace, or no TF in Totem. Recommendation: per-robot namespace and a Totem `pose@1` schema with a named frame; do not put transform trees in the core. The ROS 2 bridge already prefixes `/tf` with the robot namespace [20].

## Sources

All sources accessed 2026-12-01.

1. ROS 2 documentation, "Nodes" (Jazzy): https://raw.githubusercontent.com/ros2/ros2_documentation/jazzy/source/Concepts/Basic/About-Nodes.rst
2. ROS 2 documentation, "Topics" (Jazzy): https://raw.githubusercontent.com/ros2/ros2_documentation/jazzy/source/Concepts/Basic/About-Topics.rst
3. ROS 2 documentation, "Services" (Jazzy): https://raw.githubusercontent.com/ros2/ros2_documentation/jazzy/source/Concepts/Basic/About-Services.rst
4. ROS 2 documentation, "Actions" (Jazzy): https://raw.githubusercontent.com/ros2/ros2_documentation/jazzy/source/Concepts/Basic/About-Actions.rst
5. ROS 2 documentation, "Quality of Service settings" (Jazzy): https://raw.githubusercontent.com/ros2/ros2_documentation/jazzy/source/Concepts/Intermediate/About-Quality-of-Service-Settings.rst
6. ROS 2 documentation, "Different ROS 2 middleware vendors" (Jazzy): https://raw.githubusercontent.com/ros2/ros2_documentation/jazzy/source/Concepts/Intermediate/About-Different-Middleware-Vendors.rst
7. ROS 2 documentation, "Discovery" (Jazzy): https://raw.githubusercontent.com/ros2/ros2_documentation/jazzy/source/Concepts/Basic/About-Discovery.rst
8. ROS 2 documentation, "The ROS_DOMAIN_ID" (Jazzy): https://raw.githubusercontent.com/ros2/ros2_documentation/jazzy/source/Concepts/Intermediate/About-Domain-ID.rst
9. ROS 2 design, "Actions": https://design.ros2.org/articles/actions.html
10. ROS 2 design, "ROS on DDS": https://design.ros2.org/articles/ros_on_dds.html
11. ROS 2 design, "Node to Participant mapping": https://design.ros2.org/articles/Node_to_Participant_mapping.html
12. ROS 2 documentation, "Executors" (Jazzy): https://raw.githubusercontent.com/ros2/ros2_documentation/jazzy/source/Concepts/Intermediate/About-Executors.rst
13. ROS 2 design, "Managed nodes": https://design.ros2.org/articles/node_lifecycle.html
14. ROS 2 documentation, "ROS 2 Security" (Jazzy): https://raw.githubusercontent.com/ros2/ros2_documentation/jazzy/source/Concepts/Intermediate/About-Security.rst
15. Object Management Group, "Data Distribution Service, version 1.4": https://www.omg.org/spec/DDS/1.4/
16. Object Management Group, "DDS Interoperability Wire Protocol, version 2.5": https://www.omg.org/spec/DDSI-RTPS/2.5/
17. Zenoh, "What is Zenoh?": https://zenoh.io/docs/overview/what-is-zenoh/
18. Zenoh, "Abstractions": https://zenoh.io/docs/manual/abstractions/
19. Zenoh, "Deployment": https://zenoh.io/docs/getting-started/deployment/
20. Eclipse Zenoh, "A Zenoh bridge for ROS 2 over DDS" (zenoh-plugin-ros2dds): https://github.com/eclipse-zenoh/zenoh-plugin-ros2dds
21. ROS 2, "rmw_zenoh" README (rolling): https://raw.githubusercontent.com/ros2/rmw_zenoh/rolling/README.md
22. ROS 2 REP 2000, "ROS 2 Releases and Target Platforms": https://raw.githubusercontent.com/ros-infrastructure/rep/master/rep-2000.rst
23. ros2_control, controller_manager parameters (Jazzy): https://raw.githubusercontent.com/ros-controls/ros2_control/jazzy/controller_manager/src/controller_manager_parameters.yaml
24. Nav2 API, "NavigateToPose Action" (Jazzy): https://api.nav2.org/actions/jazzy/navigatetopose.html
25. Valetudo, "Why Valetudo?": https://valetudo.cloud/pages/general/why-valetudo/
26. Valetudo, "Supported Robots": https://valetudo.cloud/pages/general/supported-robots/
27. Valetudo, "MQTT integration": https://valetudo.cloud/pages/integrations/mqtt/
28. Valetudo, "Capabilities overview": https://valetudo.cloud/pages/usage/capabilities-overview/
29. Valetudo, "Home Assistant": https://valetudo.cloud/pages/integrations/home-assistant-integration/
30. Valetudo releases: https://github.com/Hypfer/Valetudo/releases
31. Eclipse Zenoh releases: https://github.com/eclipse-zenoh/zenoh/releases
32. zenoh-plugin-ros2dds releases: https://github.com/eclipse-zenoh/zenoh-plugin-ros2dds/releases
33. ROS 2 design, "Topic and Service name mapping to DDS": https://design.ros2.org/articles/topic_and_service_names.html
34. zenoh-plugin-ros2dds default configuration: https://raw.githubusercontent.com/eclipse-zenoh/zenoh-plugin-ros2dds/main/DEFAULT_CONFIG.json5
