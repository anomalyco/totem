# Cameras and media: RTSP, ONVIF, WebRTC, go2rtc, Frigate, HomeKit and media players

## Summary

- A camera is a stack of adapters: ONVIF for control and events, RTSP/RTP for media, WebRTC or HLS for viewing, and detection and recording beside them [3][4][11][13].
- RTSP only controls a session; the media is RTP described by SDP. ONVIF adds SOAP services, profiles, WS-Discovery and a mandatory pull-point event interface, the clearest existing case of "push or pull must not matter" [1][2][3][4].
- WebRTC has no specified signalling and WHEP is still an Internet-Draft, so a stream gateway is unavoidable; go2rtc is the practical reference [9][10][11].
- Frigate separates object events from the video, while Home Assistant's camera layer proxies streams to HLS/LL-HLS or WebRTC [13][14][19][21].
- Stream handles are capabilities only when a proxy enforces them continuously; renderers that fetch need a short-lived URL, not a Totem grant; privacy dominates [11][24][27].

## How it works

### RTSP controls a session; RTP carries the media

RTSP sets up and controls real-time delivery; it is not a media format. Media travels over RTP and SDP describes it [1][2]. RFC 2326 (April 1998) defines RTSP 1.0; RFC 7826 (December 2016) defines 2.0 and obsoletes it [1][2].

`DESCRIBE` returns the description, `SETUP` creates a transport and session, and `PLAY`, `PAUSE` and `TEARDOWN` control it; the default port for `rtsp` is 554 [1]. RTSP 1.0 reuses HTTP basic and digest authentication, defines no TLS transport, and says transport or network layer security may be reused [1]. RTSP 2.0 requires TCP and TLS for signalling, adds the `rtsps` scheme and uses port 322 by default [2].

The session id lives in the `Session` header and auth happens at setup [1][2], so RTSP has no per-viewer capability to expire or revoke; that needs a proxy or another protocol.

### ONVIF: profiles, discovery and a pull-point event service

ONVIF is SOAP over HTTP, described by WSDL, with separate services for device management, media, events, PTZ and recording [3][4]. A device exposes media profiles; each has a token and selects a source, encoder, resolution, quality and rate control. A client calls `GetProfiles`, then `GetStreamUri` with a token to obtain the URI [4].

| Profile | What it covers | Why it matters here |
| --- | --- | --- |
| S | Basic streaming, PTZ, audio in, multicast and relay outputs where supported [5] | What Home Assistant targets [22]; deprecating, last conformance submissions 31 March 2027 [5] |
| T | H.264/H.265, imaging, motion and tampering events, metadata streaming, onscreen display; HTTPS streaming and bidirectional audio where supported [6] | The sensible baseline for a new camera adapter |
| G | Recording over the network or on the device, including configuring, requesting and controlling recordings [7] | A camera's SD card is a storage backend, not a special case |
| M | Analytics metadata and events: object classification, geolocation, vehicle, plate, face and body, through the metadata stream, the event service or MQTT [8] | On-camera detection can be an event source without an NVR |

WS-Discovery sends `Hello` on join, `Probe`/`ProbeMatch` to find devices and `Bye` on leave, over multicast that normally stops at a router [4]; a conformant device implements the target role unless it signals otherwise [3].

A conformant device "shall implement the Real Time Pull-Point Notification Interface" [3]. A client calls `CreatePullPointSubscription`, then `PullMessages` with a timeout and message limit; the device answers at once if messages wait, otherwise holds until a message or timeout. `Renew`, `Unsubscribe` and `Seek` complete the lifecycle, and the subscription has a termination time [3]. It is a pull interface that behaves like push, deliberately firewall-friendly because the client starts every connection [3].

Authentication is digest over HTTP/HTTPS, with exceptions for legacy WS-UsernameToken, TLS client authorization and JWT over HTTPS [3]; HTTPS streaming is conditional in Profile T [6]. The adapter must cope with plaintext RTSP and digest auth, and own, renew and hide its subscription.

### WebRTC and the gateway

WebRTC is a browser API, not a camera protocol; the W3C Recommendation is dated 13 March 2025 [9]. It specifies `RTCPeerConnection` and relies on ICE, DTLS-SRTP and congestion control, and leaves signalling unspecified: control messages go over "a signaling channel which is provided by unspecified means" [9].

WHEP, the HTTP egress convention, is still `draft-ietf-wish-whep-05` (11 October 2026, expires 14 April 2027), not an RFC [10]. It is a `POST` of an SDP offer, a `201 Created` with the answer and a session URL, an optional `PATCH` answering a counter-offer, ICE and DTLS, SRTP media, and a `DELETE` to end the session [10].

An ONVIF/RTSP camera speaks neither. A gateway must terminate RTSP, depacketise RTP, repacketise for WebRTC, negotiate codecs and DTLS, and handle NAT. That is why go2rtc exists.

### go2rtc: the stream router that makes the stack practical

go2rtc is a small, self-contained app with input, output and ingest, transcoding through FFmpeg only when necessary, two-way audio and an HTTP API [11]. The current release is v1.10.0 (29 November 2026) [12].

It accepts RTSP, ONVIF, WebRTC, HomeKit and vendor protocols such as Ring and Nest, and outputs RTSP, WebRTC, HLS, MSE/MP4 and HomeKit [11]. One camera connection can feed a detector, a recorder and several viewers.

Codec filters only select existing codecs; RTSP output carries the first video and audio track unless filtered, and some HLS configurations fall back to legacy TS [11].

go2rtc's defaults are a warning. go2rtc serves its web UI on 1984, RTSP on 8554 and WebRTC on 8555, all reachable from the local network, and its documentation says "anyone on your local network can watch video from your cameras without authorization" [11]. Allowlists, local authentication and loopback binding exist, but are opt-in [11].

Home Assistant has integrated go2rtc since 2024.11 as a WebRTC proxy, set up automatically by `default_config` on HA OS and HA Container, with ports shifted by one (11984 and 18555) [21].

### Frigate: detection as a pipeline beside the stream

Frigate is a local NVR "designed for Home Assistant with AI object detection". Its introduction describes OpenCV and TensorFlow, motion-gated object detection in separate processes, MQTT, object-based recording retention, and RTSP re-streaming [13]. The current release is 0.18.3 (19 November 2026) [18].

Detection is gated: a low-overhead motion detector chooses regions, and only tracked objects produce events [13][14]. By default Frigate tracks only `person`; other labels must be enabled [17].

Its MQTT contract is a good model for a Totem schema. `frigate/events` publishes whenever a tracked object changes. The first message appears when the object is no longer a false positive; updates reuse the same id for a better snapshot or a zone change; the final message sets `end_time`. The payload has `type` (`new`, `update`, `end`) and `before`/`after` objects with camera, label, score, box, zones, `has_snapshot`, `has_clip`, and optional attributes [14]. The documented example includes a person's name as a sub-label and a recognised licence plate [14].

Clips and recordings are separate. Recordings are written from the camera stream without re-encoding to `YYYY-MM-DD/HH/<camera>/MM.SS.mp4` in UTC and removed by a per-camera retention policy; exports outlive retention [15]. Restreaming is also separate: Frigate exposes `rtsp://<host>:8554/<camera>` by copying the source without re-encoding, uses go2rtc for restream and MSE/WebRTC, and can require RTSP credentials, with localhost exempt for its own pipeline [16].

### Home Assistant: camera, stream and the ONVIF bridge

The `camera` integration is a building block other integrations provide; `stream` proxies live streams and is loaded by `default_config` [19][20]. It proxies H.264/H.265 to HLS and LL-HLS, supports AAC and MP3 but not PCM codecs such as G.711, and defaults to six-second segments and one-second parts; LL-HLS recommends HTTP/2 [19].

Camera actions show the surface a camera exposes: `play_stream` to a media player, `record` to a file, `snapshot`, `turn_on`, `turn_off`, and enable or disable motion detection [20]. Two-way audio requires WebRTC and opens the microphone only after "Start talking" [20].

The ONVIF integration is explicitly for "an ONVIF Profile S conformant device" and requires FFmpeg [22]. It creates entities per H.264 profile, exposes four RTSP transports, and maps ONVIF events to sensors, using device webhooks where supported and falling back to the pull-point API [22]. So Home Assistant sits on the deprecating Profile S while ONVIF's newer profiles are T, G and M [5][6][7][8].

The HomeKit Bridge exposes cameras to Apple Home but states that "HomeKit Secure Video is not supported" [23].

### HomeKit Secure Video: the high end of the privacy bar

HomeKit camera streaming is local by default. An IP camera sends video and audio directly to the viewing device on the local network, encrypted with randomly generated keys on the device and the camera and exchanged over the secure HomeKit session; when the viewer is away, the encrypted streams are relayed through the home hub, which does not decrypt them [24].

HomeKit Secure Video adds recording and analysis. On motion, clips go to a home hub over a dedicated local connection encrypted with a per-session HKDF-SHA-512 key pair negotiated over the HomeKit session. The hub decrypts and analyses frames locally. On a significant event it encrypts the clip with AES-256-GCM under a random AES-256 key, encrypts poster frames with the same key, uploads the encrypted media to iCloud, and uploads clip metadata including the key to CloudKit using iCloud end-to-end encryption. Face-classification data, including names and face images, is also stored in CloudKit under end-to-end encryption [24].

The last 10 days are visible; 50 GB iCloud+ allows one camera, 200 GB five, 2 TB and above unlimited; the video does not count against storage [25]. The owner decides whether shared viewers can see recordings and stream remotely [25]. HKSV is therefore not something an RTSP client can "support": it is a HomeKit accessory role with recording services, a home-hub analyser and an iCloud key hierarchy [24].

### Media players: pull, push and the short-lived URL

Media players use two transfer models, and the difference decides how a stream handle works.

In the pull model the renderer fetches the media. Sonos is the clearest case. Its Control API is JSON over HTTP, organised into households, groups and players; group players play in sync and transport controls target groups [26]. Playback is not proxied: the player calls `getMediaURI`, receives an HTTP URL, then makes repeated `GET` requests [27]. The documentation tells services to return a URL "valid for a few minutes" and notes that players do not store track URLs for long [27].

UPnP AV, the media management layer in DLNA's guidelines, has the same shape [31][39]. A Media Server exposes a Content Directory; a Media Renderer exposes AVTransport for `SetAVTransportURI`, play, pause, seek and stop, plus RenderingControl for volume and mute; transfer is out of band [31]. Only `LastChange` is evented, as an XML document; position variables are not [32]. DLNA announced its dissolution in January 2017; certification is now provided by SpireSpark International [33].

In the push model the sender sends the media. Apple's page describes AirPlay sharing to Apple TV, speakers and smart TVs, mirroring, and multi-room audio in sync or different songs per room [37]. Apple's public page does not document the protocol; the community "Unofficial AirPlay Specification" is reverse-engineered, describes Apple TV 5.0 and iOS 5.1, and documents audio over RTSP and video over HTTP with a URL, scrubbing, rate and timeline [34][35][36][37]. Treat it as unverified for current AirPlay 2 devices.

Google Cast is a hybrid: a Sender controls a Receiver app that conveys streaming content, and multiple Senders can join [28]. Discovery is mDNS for `_googlecast._tcp.local`; the Sender opens TCP 8009, performs TLS and CastV2, launches an app by ID, and can negotiate an OFFER/ANSWER RTP session [29]. For ordinary playback the Receiver loads a media URL: `contentUrl`, or `contentId` if absent [30]. Tabs are push; films are pull.

## What it means for Totem

### The adapter stack

A camera becomes a small tree of adapters, not a device type. An `onvif` adapter owns discovery, device information, media profiles, PTZ and the pull-point subscription [3][4]. An `rtsp` transport adapter owns one profile's session and credentials [1][4]. A `stream` gateway owns the upstream connection, fan-out, codec selection, transcoding and WebRTC/HLS outputs [11]. A `detect` adapter consumes a stream and emits object events; a `recorder` adapter consumes the same stream and writes clips [13][15]. A `homekit` bridge exposes selected cameras as plain accessories, without HKSV [23].

The ONVIF adapter owns `/cameras/front-door`; its media profile is a child thing such as `/cameras/front-door/main`; PTZ presets can be children; the gateway is a separate adapter the camera adapter asks for a handle.

### Things and schemas

The device-specific parts belong in the ONVIF adapter; the bus sees generic schemas:

| Schema | Kind | Emitted by | Notes |
| --- | --- | --- | --- |
| `camera.info@1` | state | ONVIF adapter | Profiles, codecs, resolutions, PTZ capability, available events [4][6] |
| `video.stream@1` | stream | stream gateway | Handle id, kind (`live`, `clip`, `snapshot`), codec, dimensions, expiry; never the bytes [11] |
| `motion@1` | state | ONVIF adapter or detector | Boolean plus source and timestamp; ONVIF topics map here [22] |
| `object.detected@1` | event | detect adapter | Track id, label, score, box, zones, model version; derived, not observed [14] |
| `clip@1` | stream | recorder | Clip id, start and end, camera, duration, handle [15] |
| `ptz.request@1` | request | any granted principal | Move, stop, go to preset; answered by accepted and completed events [4] |
| `media.transport@1` | state | player adapter | Playing, paused, idle, position, duration, volume [26][32] |
| `media.now_playing@1` | state | player adapter | Title, artist, album, art handle, source [27] |

A camera is a thing whose schemas are `camera.info@1`, `motion@1` and a set of stream children, not a `camera` class. A speaker is a thing with `media.transport@1`, `media.now_playing@1` and `volume@1`. Neither needs a core type [PRIMITIVES.md].

Detection events must be marked `derived`. Frigate's model admits this: an object starts as a possible false positive and becomes an event only when it clears that mark, and every event carries a score [14]. A flow that turns on a light from `object.detected@1` should see the confidence and the model version, not a boolean "person present".

### Handles as short-lived capabilities

PRIMITIVES.md invariant 10 says a video or audio handle is "a token bound to the grant's epoch, checked by the stream proxy, so revoking a grant kills a live stream". The research suggests one refinement: the event should carry a handle *id*, and the token should be minted when a granted client redeems it.

The reason is storage: camera events are what recorders, history adapters and LLM adapters subscribe to. A usable token in the event makes every archive a replayable key. A handle id is harmless to store; redemption checks the caller's grant and epoch and mints a token that never touches the bus, so the id may be retained and the token may not.

The token needs a contract: one principal, source, schema and session; bound to the grant epoch; limited in resolution, bitrate, duration and concurrency; short for redemption, longer for an active session with revalidation; and restricted to the protocols the grant names.

Enforcement must be continuous, not a check at `SETUP`. For HLS the gateway can check the token on every playlist and segment request [19]. For WebRTC it can check at the WHEP `POST` and close the peer connection when the grant epoch changes or the lease expires [10]. RTSP should not be exposed to clients at all: terminate it in the gateway and hand out WebRTC or HLS. A raw RTSP URL with embedded credentials cannot be revoked without changing the camera password [1][11].

Players that fetch for themselves need a different form. A Sonos player, DLNA renderer or Cast receiver cannot present a Totem grant; the URL is the capability. Sonos already expects exactly this: a URL valid for a few minutes, used immediately, not stored [27]. Totem should mint one per player session, bind it to the player thing and source, restrict it to the LAN or an egress allowlist, log the fetch, and revoke it at session end.

The hard case is a long pause: a five-minute URL expires while a film sits paused. A session lease that stays valid while the player reports state, with revocation and audit, is the better default; URL lifetime belongs to the player adapter, not a global constant.

### Privacy

Cameras are the most sensitive thing in the house after credentials: continuous video and often audio, pointed at neighbours and visitors who never consented, with value that depends on retention. The sources show three bars: HomeKit Secure Video analyses on a home hub, encrypts clips end to end and keeps keys in CloudKit end-to-end encryption [24]; go2rtc's defaults let anyone on the local network watch every camera without authorization [11]; Home Assistant opens the microphone only after the user presses "Start talking" [20].

Totem should be nearer the first bar. Camera stream schemas should be `private` and never delivered to an LLM adapter unless a grant names them, following SYNTHESIS.md C5. Handles should be ephemeral; face names and licence plates should be separate, opt-in schemas, not free text in `object.detected@1` [14]. Camera adapters should have no internet egress by default, which invariant 7 already covers. Two-way audio should be `ask` first, then a bounded grant [20].

Cloud cameras complicate this: a Nest or Ring camera is reachable through a vendor account and, in go2rtc's words, "user-unfriendly and paid APIs" [11]. The adapter can hold the credential and expose a handle, but the video has already left the house. Which cameras Totem claims to support privately is a product decision.

## Design implications

1. **Model the camera as an adapter stack with child stream things.** The ONVIF adapter owns control and events; a separate gateway owns media; detection and recording are separate adapters. Do not put a `camera` type, an RTSP client or a codec table in the core [3][4][11].

2. **Make the stream gateway the only holder of camera credentials.** The event carries a handle id, never a URL with a password, and the gateway resolves the id to the source and its secret. This keeps principle 8 true for media and makes revocation possible [11].

3. **Define `video.stream@1` with kind, codec, dimensions, expiry and limits, not a URL.** Include `live`, `clip` and `snapshot`; make `clip` carry start and end times so a player can seek without another schema [15].

4. **Enforce the handle at redemption and on every segment or session event.** Check principal, grant epoch, source, schema and limits; close WebRTC sessions and stop HLS playlists when the epoch changes. A token checked only at `SETUP` is a one-time password, not a capability [10][19].

5. **Issue capability URLs to renderers that cannot authenticate.** Bind the URL to one player thing and one session, keep it short, restrict it to the LAN or an egress allowlist, and log the fetch. Follow Sonos's expectation of a few minutes rather than inventing a longer-lived URL [27].

6. **Fan out in the gateway, not at the camera.** One upstream RTSP connection, many downstream viewers, with the camera's connection limit expressed as a grant limit. Transcode only when codecs cannot be negotiated; browser H.265 support is uneven and HLS usually needs H.264/AAC [11][19].

7. **Make detection an adapter on a stream, not a core feature.** A detector subscribes to a handle, emits `object.detected@1` with a track id, label, score, box, zones and model version, and marks it `derived`. A Frigate sidecar is a valid first implementation [13][14].

8. **Keep recording and retention in a recorder adapter.** Record segments from the same handle, write clips and exports, and enforce retention per camera. Use ONVIF Profile G for camera-side storage and Profile M for on-camera analytics where supported [7][8][15].

9. **Model players as things with transport and now-playing schemas.** Position is often polled, not evented, so the player adapter owns polling and emits at a bounded rate with `latest` delivery. Group players, such as Sonos groups, are things with members, and volume is group-scoped [26][32].

10. **Default to private, local and audited.** Camera schemas are `private`; handles are ephemeral; audio is off unless granted; face and plate schemas are opt-in; every stream open and close is an event with the viewing principal; no camera adapter gets internet egress without an explicit grant [11][14][20][24].

## Open questions

1. **Does the token live in the event or at redemption?** Options: (a) token in the event, simple but every stored event is a live capability; (b) handle id only, token minted at redemption, safer but a round trip; (c) ephemeral token denied to storage. I recommend (b), with a corresponding clarification of invariant 10.

2. **How long may a renderer's capability URL live?** Options: (a) minutes, matching Sonos, which breaks long pauses; (b) a session lease while the player reports state, revoked on grant change; (c) a long-lived URL per player, simplest and weakest. I recommend (b).

3. **Is detection in-tree or a sidecar?** Options: (a) a Frigate adapter consuming its MQTT events and clips, (b) a native Rust detector on the gateway, (c) both. I recommend (a) first: Frigate is MIT-licensed and already solves motion gating, tracking and retention [13][18][38].

4. **Which cameras does Totem claim to support privately?** Options: (a) local-only ONVIF/RTSP, (b) local plus opt-in cloud adapters for Nest and Ring, (c) cloud-first. I recommend (b), labelling any adapter whose video leaves the house before Totem sees it [11].

5. **Does Totem implement HomeKit Secure Video?** Options: (a) no, expose cameras as plain HomeKit accessories like Home Assistant, (b) become a full HKSV recording accessory, (c) defer. I recommend (a) now and (c) for HKSV: the HomeKit recording role, home-hub analysis and iCloud key hierarchy are a product of their own [23][24].

6. **Is face and licence-plate recognition on by default?** Options: (a) off entirely, (b) opt-in with separate `private` schemas and short retention, (c) on. I recommend (b), with a legal review before shipping: these turn clips into identity data and the event payload already has a place for them [14][24].

7. **How is two-way audio approved?** Options: (a) a standing grant per camera, (b) `ask` on every talk session, (c) `ask` on first use then a bounded grant. I recommend (c), matching Home Assistant's explicit "Start talking" control and keeping a person in the loop [20].

## Sources

1. RFC 2326, Real Time Streaming Protocol (RTSP), April 1998. https://www.rfc-editor.org/rfc/rfc2326.txt
2. RFC 7826, Real-Time Streaming Protocol Version 2.0, December 2016. https://www.rfc-editor.org/rfc/rfc7826.txt
3. ONVIF Core Specification, Version 26.06, June 2026. https://www.onvif.org/specs/2606/ONVIF-Core-Spec-v2606.pdf
4. ONVIF Application Programmer's Guide, Version 1.0. https://www.onvif.org/wp-content/uploads/2016/12/ONVIF_WG-APG-Application_Programmers_Guide-1.pdf
5. ONVIF Profile S. https://www.onvif.org/profile-s/
6. ONVIF Profile T. https://www.onvif.org/profile-t/
7. ONVIF Profile G. https://www.onvif.org/profile-g/
8. ONVIF Profile M. https://www.onvif.org/profile-m/
9. W3C, WebRTC: Real-Time Communication in Browsers, Recommendation 13 March 2025. https://www.w3.org/TR/webrtc/
10. IETF, WebRTC-HTTP Egress Protocol (WHEP), draft-ietf-wish-whep-05, 11 October 2026. https://www.ietf.org/archive/id/draft-ietf-wish-whep-05.html
11. go2rtc README. https://raw.githubusercontent.com/AlexxIT/go2rtc/master/README.md
12. go2rtc latest release v1.10.0, 29 November 2026. https://api.github.com/repos/AlexxIT/go2rtc/releases/latest
13. Frigate introduction. https://docs.frigate.video/
14. Frigate MQTT integration. https://docs.frigate.video/integrations/mqtt/
15. Frigate recording. https://docs.frigate.video/configuration/record/
16. Frigate restream. https://docs.frigate.video/configuration/restream/
17. Frigate available objects. https://docs.frigate.video/configuration/objects/
18. Frigate latest release 0.18.3, 19 November 2026. https://api.github.com/repos/blakeblackshear/frigate/releases/latest
19. Home Assistant Stream integration. https://www.home-assistant.io/integrations/stream/
20. Home Assistant Camera integration. https://www.home-assistant.io/integrations/camera/
21. Home Assistant go2rtc integration. https://www.home-assistant.io/integrations/go2rtc/
22. Home Assistant ONVIF integration. https://www.home-assistant.io/integrations/onvif/
23. Home Assistant HomeKit Bridge integration. https://www.home-assistant.io/integrations/homekit/
24. Apple Platform Security, HomeKit camera security. https://support.apple.com/guide/security/camera-security-sec525461d19/web
25. Apple iCloud User Guide, HomeKit Secure Video. https://support.apple.com/guide/icloud/icloud-homekit-secure-video-mme054c72692/icloud
26. Sonos Control API. https://docs.sonos.com/docs/control
27. Sonos, Playback on Sonos. https://docs.sonos.com/docs/playback-on-sonos
28. Google Cast SDK, Overview. https://developers.google.com/cast/docs/overview
29. Chromium Open Screen, Cast Protocol Flow Overview. https://chromium.googlesource.com/openscreen/+/HEAD/cast/docs/protocol_flow.md
30. Google Cast Web Receiver API, MediaInformation. https://developers.google.com/cast/docs/reference/web_receiver/cast.framework.messages.MediaInformation
31. UPnP AV Architecture:2, 31 December 2010. https://upnp.org/specs/av/UPnP-av-AVArchitecture-v2-20101231.pdf
32. UPnP AVTransport:3 Service, 31 March 2013. https://upnp.org/specs/av/UPnP-av-AVTransport-v3-Service.pdf
33. DLNA. https://www.dlna.org/
34. Unofficial AirPlay Specification, Introduction. https://openairplay.github.io/airplay-spec/
35. Unofficial AirPlay Specification, Audio. https://openairplay.github.io/airplay-spec/audio/
36. Unofficial AirPlay Specification, Video. https://openairplay.github.io/airplay-spec/video/
37. Apple, AirPlay. https://www.apple.com/airplay/
38. Frigate repository metadata (MIT licence). https://api.github.com/repos/blakeblackshear/frigate
39. DLNA Guidelines, Part 1 (UPnP AV). https://www.dlna.org/guidelines/
