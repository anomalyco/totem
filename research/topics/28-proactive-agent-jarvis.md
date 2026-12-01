# It drives things for you: proactive automation and the Jarvis agent

## Summary

- Home Assistant's voice stack is a pipeline of narrow stages — wake word, speech to text, conversation or intent, text to speech — each a separate integration with its own provider [1][18].
- Where the wake word runs is a deployment choice: Home Assistant listens centrally so cheap satellites only stream audio, with a documented practical limit of five concurrent streams on a Raspberry Pi 4, while microWakeWord moves detection onto ESP32-class devices and phones [4][6].
- Local LLM control works but is boxed in by exposure and tool support: Home Assistant's Ollama agent defaults to a 4B model, only tool-capable models can act, only exposed entities are reachable, and the optional admin tool set bypasses exposure and "doesn't ask you before it acts" [7][8][19].
- Proactive features in the market are thin and have retreated: Alexa's Hunches went from reminders (2018) to opt-in automatic actions (2020) and most of it was reported retired in June 2026, while Google labels its presence automations "convenience only, not safety or security-critical" [9][10][12][29].
- Academic activity recognition is not a dependable autonomy input yet: surveys report sparse data, concurrent and multi-resident activity, and drift, and conclude that ambient HAR is "still far from ready" for real deployment [15].

## How it works

Home Assistant is the best-documented open implementation of the chain, so it supplies most of the contracts below; its documentation reports version 2026.11.3, read 2026-12-01 [18].

### The pipeline is four replaceable stages

An Assist run is a chain, not a monolith: audio, optional wake word, speech to text, a conversation agent, and text to speech [1]. Each stage is its own integration and entity type, and users pick a provider per stage [1].

| Stage | Contract | Providers named in Home Assistant | Run events |
| --- | --- | --- | --- |
| Wake word | audio in, wake word and timestamp out; may run on the device or centrally | openWakeWord, microWakeWord, Porcupine | wake_word-start, wake_word-end |
| Speech to text | 16-bit mono PCM in, text out | Speech-to-Phrase, Whisper, cloud | stt-start, stt-vad-start/end, stt-end |
| Conversation | text in, response out; built-in matcher or LLM | built-in agent, Ollama, OpenAI, Gemini | intent-start, intent-progress, intent-end |
| Text to speech | text in, audio URL and token out | Piper, cloud | tts-start, tts-end |

A client starts a run over the WebSocket API with a required start stage and end stage, so a text-only client can skip audio entirely [1]. The run has a timeout that defaults to 300 seconds, and audio is sent as binary frames prefixed with a handler id [1]. Failures are typed: no wake engine, wake word timeout, no speech recognised, agent missing, and `duplicate_wake_up_detected` when another satellite already answered the same wake word [1].

### Intent is separated from understanding

An intent is "what someone wants", separate from how they said it: "turn on the kitchen lights", "kitchen lights on" and a button all become `HassTurnOn` with area and domain slots [2]. The thing that understands the user — Assist, an LLM, or an external voice assistant — produces the intent; the handler does not care where it came from [2]. Handlers declare a slot schema, return a typed response (action done, query answer, or error) and can list the targets that succeeded and failed [2].

The intent object carries an `assistant` field, which the documentation says is "used to only act on entities exposed to it", plus the device and satellite that originated the request [2]. The conversation API exposes the same boundary: a response has a `response_type`, speech, success and failed targets, and a `conversation_id`; `no_valid_targets` covers an entity that "is not exposed" [17].

An assistant is the user-facing bundle: a name, a language, a conversation agent, a speech-to-text engine and a text-to-speech engine [18]. With "Prefer handling commands locally" on, the built-in matcher tries first and only unmatched commands go to an AI agent [18]. Voice satellites are not signed in, so they cannot use administrator-only AI tools; selecting the admin set for a satellite's agent makes every request from it fail [18].

### Exposure is the permission model that exists today

Assist "can only see and control the entities that you expose to it" [19]. Home Assistant auto-exposes common entities as they are added — lights, switches, fans, covers (including garage doors and gates), climate devices, media players, scenes, to-do lists, and sensors for openings, motion, temperature and air quality — but never locks, alarm panels or scripts [19]. A conversation agent given the Home Assistant tool set can reach every entity, including unexposed ones, and only administrators may use that set [8]. The documentation is explicit about the risk: that set "can control every entity and change Home Assistant itself. It doesn't ask you before it acts" [8]. Separately, any script exposed to Assist becomes an AI tool that the agent can call directly [21].

It is a real permission model, but a list of entities rather than a policy: no notion of time, risk, rate or approval, and the admin set is an all-or-nothing escape hatch.

### Wake word: a model that can sit on either side of the network

Home Assistant's default is to detect the wake word on the server: satellites stream audio when they hear voice, and Home Assistant decides whether the wake word was said [4]. The reason is hardware freedom: any device that can stream audio becomes a satellite, even without a model [4]. The costs are stated: audio quality varies by device, each streaming satellite consumes server resources, and five can stream at once on a Raspberry Pi 4; an external wake word server over the Wyoming protocol is the documented way to scale past that [4].

openWakeWord, the default engine, targets a false-accept rate below 0.5 per hour and a false-reject rate below 5%, processes 80 ms frames, and can run 15 to 20 models in real time on one Raspberry Pi 3 core [5]. It is English-only in Home Assistant's documentation, because multi-speaker models are missing for other languages [4].

microWakeWord is the other direction: a TFLite Micro model that runs on the device, processing 40 features every 10 ms at 16 kHz and inferring every 30 ms [6]. Home Assistant ships three models for it — "okay nabu", "hey jarvis" and "alexa" — and uses it on ESP32-S3 devices and Android phones [4].

The transport between these pieces is Wyoming: a peer-to-peer protocol of JSON lines plus raw PCM, with an explicit security note that it "has no authentication or encryption, by design", is meant for a trusted network, and must not be exposed to the internet [3]. Its context fields carry the conversation, device and satellite ids [3].

Debug recording shows how much a wake pipeline captures: if Home Assistant listens for the wake word itself, the recording includes everything the microphone picked up while waiting, and Home Assistant "never deletes" those files [20].

### Local models in the loop

Home Assistant's Ollama integration runs models on a computer in the home and exposes them as conversation agents and as AI tasks for automations [7]. Its documented defaults and limits are concrete: the default model is `qwen3:4b-instruct`, only models that support tools can use AI tools, and the agent can only reach entities exposed to Assist [7]. The documentation warns that local models are often smaller and "more likely to make mistakes", so only the wanted entities should be exposed [7]. AI tools come in sets: Device control works for any user and reaches exposed entities; the Home Assistant set reaches everything and is administrator-only [8].

Latency decides which pipeline is usable. Home Assistant's local guide gives Speech-to-Phrase under one second on a Home Assistant Green or Raspberry Pi 4 but with a closed vocabulary, Whisper about eight seconds on a Raspberry Pi 4 and under a second on an Intel NUC, and Piper generating 1.6 seconds of speech per second on a Raspberry Pi [22]. The closed-vocabulary model is the one the guide recommends for home control [22].

Google's Gemini for Home, launched in early access in October 2025, takes the other trade: a cloud model with conversational context across turns, ten new voices, complex commands with exceptions, and "Ask Home" in the app, which creates automations from a description [13]. Its proactive surface is an evening "Home Brief" that summarises camera events, and AI-generated notifications that classify what happened [13]. The launch describes assistance and authoring, not autonomous device actions [13].

### Presence is a fused estimate, not a fact

Home Assistant models presence with person entities connected to one or more device trackers, and zones for places; a phone app sharing location, or a router that knows which devices are connected, both produce trackers [23]. Because any single signal is unreliable, it also ships a Bayesian binary sensor that combines observations with a prior and per-observation true/false probabilities, and a threshold that trades false positives against false negatives [24].

Google's presence sensing is an explicit, opt-in fusion of phone location (geofence and Wi-Fi) and device activity (motion, touch, voice, media playback, volume, Soli presence, lock state) [11][25]. Users choose which devices may contribute [12]. Away starts after the last phone leaves, Home when the first returns; it "works best when everyone in the home shares their phone location" [12]. Cameras and doorbells do not switch the home between modes, and third-party devices contribute only if Google supports them [11][12].

The physical limit is the reason fusion exists: PIR sensors "detect motion rather than presence", so a person sitting still, reading or sleeping can disappear from the sensor state [27]. A 2026 Lund University thesis evaluates a hybrid PIR plus 24 GHz mmWave design for that failure mode; it is a student thesis, not a peer-reviewed result, but it matches the industry pattern of combining signals rather than trusting one [27].

Google's proactive automations are presence-driven: Home/Away automations start from presence sensing [12]. Google also says: "Automations are for convenience only, not safety or security-critical use cases", and they depend on internet, Wi-Fi and third-party services [12]. Presence-based automations cannot be paused or deleted; they stop when presence sensing is off [26].

### Routines, habits and anomalies

Amazon's Hunches are a long-running public experiment in learned proactivity. They launched in 2018 as reminders when Alexa thought a light was left on or a door unlocked; by 2020 Amazon had added Automatic Actions, where customers could opt in to have Alexa turn off lights or set thermostats when it had "a hunch" they were away or asleep [9][10]. By 2022 Amazon reported that one in four smart-home interactions was initiated by Alexa without being asked, and described the machinery: models estimate light level, sleep or away state and the target device, plus a model predicting whether a hunch will be accepted [10]. It named the hard parts — sparsity (a home with one bulb) and diversity (identical configurations used differently) [10]. Most Hunches features were reported retired on 2026-06-09; Amazon's own Hunches help page returned HTTP 403 when fetched, so the date is reported by a third party rather than confirmed from Amazon [29].

Academic routine learning is older and more cautious. One line of work uses process mining to learn a resident's daily routines as workflows from annotated sensor data, then compares the current situation with the expected one both to anticipate needs and to detect anomalies [30]. CASAS built a reusable "smart home in a box" on a publish/subscribe middleware with per-event timestamps and UUIDs, and validated it with 20 participants, who installed it in a three-bedroom apartment in about an hour; a month of annotated data followed in 18 apartments [14].

The recognition layer is the bottleneck. A 2021 survey of ambient-sensor activity recognition lists the open problems — sparsity and irregularity of sensor data, composite and concurrent activities, multi-resident activity, and data drift — and concludes that state-of-the-art ambient HAR "is still far from ready to be deployed in real-use cases" [15]. A 2023 survey of abnormal-behaviour detection covers elder care: ambient sensors, public datasets, and rule-based and learning methods, including work that treats a visitor's presence as a possible cause of an apparent anomaly [16]. A 2026 review of anomaly detection for dementia care screened 78 studies and reports the recurring costs: user compliance, false positives and privacy [31]. A 2024 experimental study of ten classifiers found a GRU best on generated anomalies in two-resident homes, and notes that datasets covering the full spectrum of abnormalities are limited [32].

## What it means for Totem

Nothing in this survey needs a seventh primitive. The voice chain is four adapters and a flow. Proactivity is a proposal event plus a grant. Memory is a storage adapter. Audit is a projection over events that already carry causality.

**Adapters.** Wake word, speech to text, conversation agent, text to speech, satellite, presence fusion, routine miner, anomaly detector, approval UI and memory are each adapters. Stacking is already visible in the industry: a satellite adapter owns a microphone and optionally an on-device wake word adapter (microWakeWord), while a central wake word adapter (openWakeWord) can serve many satellites over one transport [4][6]. A Wyoming-speaking adapter is a transport adapter on top of those, not a special case [3].

**Flows.** The pipeline is a flow: wake event to speech recognition, text to agent, response to speech. "Presence says away, turn the lights off" is a route. A learned routine is a flow definition proposed as data, not code. A proactive agent is a flow that watches a context window and emits proposals.

**Events.** The useful schemas are small: `voice.turn.started@1`, `speech.recognized@1` (ephemeral by default), `intent.matched@1`, `agent.proposal@1`, `approval.requested@1`, `approval.decided@1`, `presence.estimate@1`, `activity.recognized@1`, `anomaly.detected@1`, and `agent.turn@1` for the model call itself. Requests and confirmations already exist as events caused by requests, so no new primitive is required.

**Things.** A person, a room, a satellite, a model, a routine and a house mode are all things with schemas. Presence must be a thing that emits `presence.estimate@1` with a confidence and its sources, not a boolean stored in the core.

| What a Jarvis needs | What the surveyed systems do | Totem mechanism |
| --- | --- | --- |
| Context | Home Assistant passes conversation and device ids through each stage; Gemini keeps context across turns [1][2][13] | A context adapter projects a recent window from retained schemas and storage; the agent subscribes |
| Memory | Conversation ids continue a thread; long-term memory of past conversations is not part of the voice pipeline [17] | Short-lived conversation state in the agent adapter; episodes in a storage adapter with retention; learned models as versioned artifacts |
| Permission | Exposure lists plus an admin set; satellites are unauthenticated devices; Wyoming has no auth [8][18][19][3] | Grants on paths and schemas, a narrow principal per satellite, admin grants only to human principals, sandbox egress |
| Confirmation | Home Assistant's LLM tools act without asking; Google calls automations convenience-only; Alexa's automatic actions were opt-in [8][12][9] | `ask` grants produce `approval.requested@1`; the bus answers `denied` or `timeout`; approval binds to one proposal |
| Audit | Debug recordings persist until deleted by hand; Google stores unintended activations unless activity saving is off [20][28] | Every agent turn and request is an event; the `caused_by` chain answers "why did this turn on?"; retention is a policy adapter |

## Design implications

1. **Model the voice pipeline as four adapters plus a flow.** Give wake word, speech to text, conversation and text to speech separate schemas and let a flow wire them. That lets a user swap a local model for a cloud one without touching anything else, and keeps voice concepts out of the core [1][18].
2. **Put wake word placement in the manifest, not the source.** A satellite may own a child wake word adapter, or use a shared central one; both emit the same `wake.detected@1` with model id, confidence and device id. Home Assistant already proves both placements work, and the choice is a resource decision, not an API decision [4].
3. **Do not inherit Wyoming's trust model.** It has no authentication or encryption by design and is meant for a trusted network [3]. A Wyoming transport adapter should be LAN- or radio-scoped with no internet egress, or wrapped in an authenticated transport; a remote satellite needs the wrapped path.
4. **Make audio ephemeral and retention explicit.** Raw audio belongs behind a short-lived handle and an `ephemeral` schema; transcripts should have a stated retention. Home Assistant's debug recording, which keeps everything the microphone heard and never deletes it, is the failure mode to design out [20].
5. **Presence is an estimate schema, not a boolean.** Emit `presence.estimate@1` with confidence, contributing sources and `as_of`. Ship a deterministic fusion adapter (Bayesian-style, as Home Assistant does) and leave learned occupancy models to third parties, because a fused estimate can be explained and audited [24].
6. **Separate proposals from requests.** An agent should emit `agent.proposal@1` — intent, targets, evidence event ids, confidence, risk class and expiry — and a policy adapter should turn it into a request under a grant.
7. **Confirmation is a request state with an approver and a preview.** The existing `ask` grant is the right hook: suspend the request, emit `approval.requested@1` with what will change and when it expires, and let the bus answer `denied` or `timeout`. Bind the approval to the exact proposal, never to a class of actions.
8. **Encode autonomy in the grant, per path and schema.** Three modes are enough: suggest, act-and-report, act-with-undo. Default physical-safety paths (locks, garage, HVAC, cooking) to suggest until the user raises them; default lights and scenes to act-and-report.
9. **Audit the agent, not just the device.** Emit `agent.turn@1` with model id and version, prompt hash, tool calls, token counts, latency and outcome, with bodies behind a separate retention grant. The primitives draft already defines provenance `llm_derived`; it must inherit through every tool call so a lock request can refuse a chain that started in an untrusted calendar title.
10. **Rate-limit and dwell at the grant.** Presence and wake word are noisy; a boiler should not oscillate because a phone crossed a geofence twice. Use grant cooldowns for actuators and require a dwell time or hysteresis on presence before a flow acts [24].
11. **Routine learning proposes; it never deploys.** A miner should emit `routine.candidate@1` with support, confidence and a diff against current flows, run in shadow mode first, and require an approval for first activation. Amazon's acceptance model is the same idea at the suggestion layer [10][30].
12. **Anomaly detectors observe only.** Emit `anomaly.detected@1` with severity and evidence, and require an explicit flow grant to act on it. Never let an anomaly path unlock a door or open a garage; the false-positive rates in the literature make that untenable [31][32].
13. **Keep admin out of the satellite principal.** A satellite is an unauthenticated device, so it gets a narrow principal; admin tools require a human-authenticated principal. Home Assistant's failure mode — an admin tool set on a satellite's assistant makes every request fail — is a reminder that policy errors should fail closed but not brick the room [18].
14. **Answer "why" from the event graph.** Every actuator change should trace through `caused_by` to a human, a flow or an agent proposal. That is the audit feature; a separate audit log is a projection of the same events, not a second source of truth.

## Open questions

1. **Does the default install ship presence fusion?** Options: nothing, a deterministic Bayesian adapter, or a learned model. Recommendation: ship the deterministic adapter so a fresh install can do "someone is home" without training data, and keep learned occupancy third-party.
2. **Where does risk metadata live?** Options: a field in the schema, a policy adapter table, or a manifest annotation. Recommendation: annotate the schema (`risk: physical_safety`) so it travels with the payload and cannot be dropped by a vendor, and let the policy adapter decide allow, ask or deny.
3. **What is retained by default?** Options: nothing, transcripts for 30 days, or full agent turns for a year. Recommendation: ephemeral audio, 30-day transcripts, one-year agent metadata without bodies; principle 8 makes this a product decision.
4. **Can an agent approve another agent's request?** Options: never, always under a delegation grant, or only below a risk threshold. Recommendation: never for physical-safety paths; allow explicit, capped delegation for low-risk paths.
5. **Do we adopt Wyoming as a transport?** Options: yes as the only voice transport, yes as one adapter, or no. Recommendation: one adapter with LAN-only egress plus a wrapped transport for remote satellites; the protocol is MIT-licensed and widely implemented, but its security model is a trusted network [3].
6. **What autonomy does a fresh install get?** Options: suggest only, act-and-report for lights, or full autonomy. Recommendation: suggest for safety paths, act-and-report for lights and scenes, and a visible weekly summary of what acted on its own.
7. **Is "house mode" a core enum?** Options: a core enum (home, away, asleep), a thing with a schema, or a flow variable. Recommendation: a thing emitting `occupancy.mode@1`, derived by a fusion adapter; a core enum would put a house concept in the core and break principle 6.
8. **Do we need an intent concept at all?** Recommendation: no. An intent is a request schema plus slots; the built-in matcher is an adapter, and the LLM agent is another. Adding an intent primitive would give one vendor's vocabulary a privileged place.

## Sources

All sources were opened on 2026-12-01 unless a publication date is given.

1. https://contributors.home-assistant.io/core/internals/assist-pipelines/ — Home Assistant, "Assist pipelines".
2. https://contributors.home-assistant.io/core/internals/intents/ — Home Assistant, "Intents".
3. https://github.com/OHF-Voice/wyoming — Wyoming protocol README and security note.
4. https://www.home-assistant.io/voice_control/about_wake_word/ — Home Assistant, "The Home Assistant approach to wake words".
5. https://github.com/dscripka/openWakeWord — openWakeWord README, performance goals.
6. https://github.com/OHF-Voice/micro-wake-word — microWakeWord README.
7. https://www.home-assistant.io/integrations/ollama/ — Home Assistant, "Ollama" integration.
8. https://www.home-assistant.io/integrations/llm/ — Home Assistant, "LLM" integration and AI tool sets.
9. https://developer.amazon.com/en-US/blogs/alexa/device-makers/2020/12/Enable-Alexa-to-Proactively-Act-on-Hunches — Amazon, "Enable Alexa to Proactively Act on Hunches", 2020-12-10.
10. https://www.amazon.science/blog/the-science-behind-hunches-deep-device-embeddings — Amazon Science, "The science behind Hunches", 2022-03-16.
11. https://support.google.com/googlehome/answer/9251759 — Google, "Learn how smart home devices help presence sensing".
12. https://support.google.com/googlehome/answer/10071816 — Google, "Learn about presence-based automations".
13. https://blog.google/products-and-platforms/devices/google-nest/gemini-for-home-launch/ — Google, "Gemini for Home: The helpful home gets an AI upgrade", 2025-10-01.
14. https://pmc.ncbi.nlm.nih.gov/articles/PMC3886862/ — Cook et al., "CASAS: A Smart Home in a Box" (2013).
15. https://pmc.ncbi.nlm.nih.gov/articles/PMC8469092/ — Bouchabou et al., "A Survey of Human Activity Recognition in Smart Homes Based on IoT Sensors" (2021).
16. https://www.mdpi.com/2079-9292/12/7/1539 — "A Survey on Ambient Sensor-Based Abnormal Behaviour Detection for Elderly People in Healthcare" (2023).
17. https://contributors.home-assistant.io/core/internals/conversation-api/ — Home Assistant, "Conversation API".
18. https://www.home-assistant.io/voice_control/ — Home Assistant, "Assist" landing page.
19. https://www.home-assistant.io/voice_control/voice_remote_expose_devices/ — Home Assistant, "Exposing entities to voice assistants".
20. https://www.home-assistant.io/integrations/assist_pipeline/ — Home Assistant, "Assist pipeline" integration and debug recording.
21. https://www.home-assistant.io/voice_control/best_practices/ — Home Assistant, "Best practices with Assist".
22. https://www.home-assistant.io/voice_control/voice_remote_local_assistant/ — Home Assistant, "Set up a fully local voice assistant".
23. https://www.home-assistant.io/getting-started/presence-detection/ — Home Assistant, "Setting up presence detection".
24. https://www.home-assistant.io/integrations/bayesian/ — Home Assistant, "Bayesian" binary sensor.
25. https://support.google.com/googlenest/answer/10000312 — Google, "About presence sensing and how to manage your data".
26. https://support.google.com/googlenest/answer/7029585 — Google, "Create and manage Routines for Google Home automations".
27. https://lup.lub.lu.se/student-papers/record/9239490 — Gummesson, "Beyond Motion: Affordable Human Presence Detection for Smart Homes", Lund University thesis (2026).
28. https://safety.google/intl/en_us/products/assistant/ — Google Safety Center, "Protecting Your Google Assistant Privacy".
29. https://smarthomematrix.com/alexa-hunches/ — "Alexa Hunches: What They Are and How to Turn Them Off" (updated 2026-10-31); reports Amazon's June 2026 retirement notice.
30. https://api.crossref.org/works/10.1145/2675063 — Crossref record and abstract for "Incremental Learning of Daily Routines as Workflows in a Smart Home Environment", ACM TiiS (2015).
31. https://pmc.ncbi.nlm.nih.gov/articles/PMC13076978/ — "Anomaly Detection Technologies for Dementia Care" narrative review (2026).
32. https://www.mdpi.com/1999-5903/16/4/139 — "A Comprehensive Review of Machine Learning Approaches for Anomaly Detection in Smart Homes" (2024).
