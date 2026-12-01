# Calendars, email, messaging and weather as Things

## Summary

- A calendar is a replicated object store with a sync token, mail is a per-mailbox UID log, chat is a room log behind a bot identity, and weather is a stateless forecast query. The edge looks alike; the cursor and identity models are not.
- Push is a hint in every case. Google Calendar posts an empty body, Gmail posts a historyId, Graph and Slack expect a re-fetch or a retry, Telegram holds updates for 24 hours, and CalDAV's standard change path is a client pull.
- A CalDAV adapter covers Google and any RFC 4791 server [10]; Microsoft offers no CalDAV endpoint (inference), so it needs Graph; JMAP Mail is a standard [20] but JMAP Calendars is still a draft in November 2026 [22].
- All three are reachable without an account, but identification, caching, attribution and commercial-use terms differ enough that an adapter manifest has to carry them [38][41][44].
- The hazard is the text, not the transport: a stranger's calendar invite title is enough to inject instructions into an assistant, demonstrated against Gemini-powered assistants [50]. Provenance and grants have to carry the defence, not the prompt.

## How it works

This is gap G7 in SYNTHESIS section 6: named in the brief, not studied. The four families share one shape at the Totem edge (an account, a change, a text payload) and differ underneath.

### Calendars: one object per recurrence set, one token per collection

iCalendar defines the components (VEVENT, VTODO, VJOURNAL), recurrence with RRULE and RECURRENCE-ID, time zones as VTIMEZONE, and the UID that names a component [1]. CalDAV's unit of storage is the calendar object resource: all components with the same UID, including overrides, live in one resource, and different UIDs live in separate resources [2]. A recurring meeting is one object, not N events; deleting one occurrence is an override, not a deletion.

CalDAV itself is WebDAV plus REPORT: calendar-query, calendar-multiget and free-busy-query, with a read-free-busy privilege that exposes busy blocks without titles [2]. Change detection is RFC 6578 sync-collection: the client sends the previous sync-token and gets changed and removed members back [3]. Service discovery is DNS SRV/TXT plus `/.well-known/caldav` [4]. Scheduling is iTIP (REQUEST, REPLY, CANCEL) [5], and a CalDAV server can perform it on the client's behalf through calendar-auto-schedule [6]. The CalDAV documents define no server-to-client push; the standard path is the client's sync-collection REPORT [3].

Google's Calendar API is a different model. `events.list` returns events with `nextPageToken` and `nextSyncToken`; passing `syncToken` returns only changes, deleted events included; an expired token returns 410 GONE and the client must clear its store and full-sync [7][9]. Push is a watch channel: an HTTPS webhook receives a POST with `X-Goog-Resource-State` and `Content-Length: 0`, then the client lists with the token [8]. A channel expires and must be renewed. Google also exposes a CalDAV endpoint at `https://apidata.googleusercontent.com/caldav/v2/` with OAuth 2.0 [10], so a single CalDAV adapter can cover Google and any other RFC 4791 server.

Microsoft Graph uses delta query: the first request returns the current set plus an `@odata.deltaLink`; later requests with that link return changes, and removals arrive as `@removed` with reason `changed` or `deleted` [11]. Change notifications go to webhooks, Event Hubs or Event Grid; a subscription without resource data tells the client that something changed, while a rich notification can carry the resource [12]. Outlook message, event and contact subscriptions last at most 10,080 minutes (under seven days), or 1,440 minutes for rich notifications, and must be renewed [12]. A webhook subscription is validated by echoing a `validationToken` within 10 seconds, and notifications carry a `clientState` secret [13].

JMAP is the cleanest fit for a cursor-based core: the core protocol has methods, state strings, `/changes`, `PushSubscription` and an EventSource stream [19], with an optional WebSocket binding [21]. Mail is standardised as Email, Mailbox, Thread, Identity and EmailSubmission [20]. Calendars use JSCalendar [23], but the JMAP Calendars document is still an Internet-Draft, revision 35 in the RFC Editor queue in November 2026 [22]. 
| Source | Transport | Change detection | Server push | Identity |
| --- | --- | --- | --- | --- |
| CalDAV | HTTP/WebDAV | sync-collection token [3] | none in the standard [3] | UID plus RECURRENCE-ID [1][2] |
| Google Calendar | REST/JSON | syncToken; 410 means full resync [7][9] | watch channel, empty POST [8] | event id |
| Microsoft Graph | REST/JSON | deltaLink; `@removed` [11] | subscription, at most 7 days [12] | event id |
| JMAP Calendars | JSON | state strings and `/changes` [19] | PushSubscription and EventSource [19] | JSCalendar uid [23] (draft) |

### Email: a per-mailbox log, not a global one

IMAP4rev2 gives every mailbox a UIDVALIDITY and every message a UID; UIDs are stable within a mailbox, and a UIDVALIDITY change is how a client detects that they are not [14]. Flags and keywords are per-message state. CONDSTORE/QRESYNC add per-message mod-sequences and HIGHESTMODSEQ, so a client can ask for changes since a modseq instead of refetching the mailbox [16]. IDLE lets the server push EXISTS and EXPUNGE for the selected mailbox, but the client should re-issue IDLE at least every 29 minutes to avoid an inactivity logout [15]. IDLE says that something changed, not what.

Gmail's IMAP adds X-GM-MSGID (a 64-bit id stable across folders), X-GM-THRID and X-GM-LABELS [17]. The Gmail API replaces UIDs with `historyId`: `users.watch` registers a Pub/Sub topic and returns the current historyId, later changes are read with `history.list`, and the watch must be renewed at least every 7 days [18]. The push notification carries the mailbox address and a historyId, not the message.

JMAP Mail is the modern alternative: `Email/query`, `Email/get`, `Email/changes` and `EmailSubmission` [20].

Sending is not delivery. SMTP hands the message to the next hop, and a Delivery Status Notification reporting failure is a separate message generated later [24]. "Send mail" is therefore a request with at least two outcomes, accepted and delivered or bounced, which is the C2 lifecycle proposed in the synthesis.

### Messaging: a bot identity plus a room log

The Telegram Bot API has two mutually exclusive update paths: `getUpdates` long polling and a webhook. Updates are kept at most 24 hours, `update_id` plus `offset` is the acknowledgement cursor, a webhook must be HTTPS, and it can carry a `secret_token` header [25].

Slack's Events API needs a public HTTPS Request URL, a response within 3 seconds, and up to three retries (immediately, after 1 minute, after 5 minutes) with `x-slack-retry-num` [26]. Requests are signed with the app's signing secret: verify the HMAC and reject a timestamp more than five minutes old [28]. Socket Mode avoids the public URL by opening a WebSocket URL obtained from `apps.connections.open` [27].

Matrix `/sync` is a long poll with `since` and `timeout`, returning `next_batch` [29]. In the other direction, an application service receives events as transactions: the homeserver PUTs to the app service and retries with the same `txnId` until it gets a 200 [30]. Rooms can be end-to-end encrypted, and the spec defines the key distribution and Megolm message encryption [29]; an adapter that holds only an access token cannot read them; it has to be a device with the keys (inference from the encryption section).

I found no first-party Signal bot API (unverified). The practical route is `signal-cli`, which calls itself an unofficial command-line, JSON-RPC and D-Bus interface [31], meaning a real account's keys; Signal's terms prohibit creating accounts through automated means [32].

### Push notification services: a delivery path, not an inbound API

Web Push is the standard shape: the user agent obtains a subscription (a push resource URL), and the application server POSTs the message to that URL with a TTL; a 201 means the push service accepted it, not that the device received it [33]. VAPID lets the application server identify itself, and the signature can restrict a subscription to one application server [34].

FCM's documented flow is representative of the platform services: the client app registers and obtains a registration token, the app server sends to the FCM backend, and the platform transport delivers when the device is online [35]. UnifiedPush generalises this on Android: a distributor app receives from a push server and hands the message to other apps, and the push server can be self-hosted [36]. ntfy is the simplest version: publish with PUT/POST to a topic, self-hosted or on the public service [37].

None gives a self-hosted Totem an inbound address; they are outbound calls to a provider that holds the device connection. The registration token belongs to a notification adapter, not the core.

### Weather: a forecast is a prediction with a validity interval

met.no Locationforecast 2.0 returns a GeoJSON Feature with `properties.meta.updated_at` and a `timeseries`; each entry has a `time` and `next_1_hours`, `next_6_hours` and `next_12_hours` summaries [40]. Data for the Nordic region updates hourly and the rest of the world every 6 hours; identical requests should not be repeated more often than every 30 minutes in the Nordic region, or every 3 hours elsewhere [39]. Requests are expected to carry a User-Agent naming the application with a contact address, total traffic must stay below 20 requests per second, coordinates are capped at four decimals, and new products sending five or more get 403 [38]. The data is CC BY 4.0 with attribution required [38].

Open-Meteo returns columnar JSON: `hourly.time` plus one array per variable [43]. The free API is non-commercial, limited to 10,000 calls per day, 5,000 per hour and 600 per minute, under CC BY 4.0 [41]. Commercial use needs a subscription and an API key on `customer-api.open-meteo.com`; paid plans are sold in monthly call budgets of 1M, 5M and 50M or more, with a 99.9% uptime target [42]. The server is open source and self-hosting is the documented path for very large volumes [42].

NWS is a United States Government service. `api.weather.gov` is free public-domain data, with a User-Agent required (to be replaced by an API key), a rate limit that is not published but described as generous, and a retry after roughly 5 seconds [44]. NWS does not guarantee timely delivery; official dissemination is through NOAA Weather Radio, NOAA Weather Wire, EMWIN and NOAAPORT [45]. Gridpoint values carry `validTime` as an ISO 8601 interval such as `2026-12-01T12:00:00+00:00/PT1H` [46]. Alerts are available as CAP XML [44], the OASIS CAP 1.2 standard [47].

| | met.no | Open-Meteo | NWS |
| --- | --- | --- | --- |
| Coverage | global; Nordic high resolution [39] | global, many models [42] | US Government service [44] |
| Identification | User-Agent with contact [38] | none for free; key for commercial [42] | User-Agent [44] |
| Rate | under 20 requests/second, cache [38] | 10k/day, 5k/hour, 600/minute [41] | unpublished [44] |
| Licence | CC BY 4.0 [38] | CC BY 4.0 [41] | public domain [45] |
| Data shape | nested timeseries [40] | columnar arrays [43] | interval `validTime` [46] |

### The text is the attack surface

Prompt injection is input that changes a model's behaviour; OWASP notes it need not be human-visible and that RAG and fine-tuning do not fully mitigate it [48]. Indirect injection puts the instruction in retrieved data instead of the user's prompt; Greshake et al. show that it is remotely exploitable and blurs the line between data and instructions [49]. Calendar and mail are ideal carriers because the text is expected and normally treated as data. Nassi et al. demonstrate targeted promptware against Gemini-powered assistants through emails and calendar invitations: 14 scenarios, five threat classes, 73% of threats rated High-Critical, including data exfiltration and control of home automation devices [50]. The instruction can sit in the invitation's topic; checking upcoming meetings is enough to trigger it, and the threat assessment rates the required knowledge as "a user's email address" [50]. The lethal trifecta is private data, untrusted content and external communication in one principal [51].

## What it means for Totem

**Adapters and stacking.** Nothing here needs a seventh primitive; the pressure is on provenance, cursors and ingress, not on the six. An account adapter owns the credential and the egress grant; one child per calendar owns one child per event. Mail has the same shape, but volume changes the depth. One child per mailbox is reasonable; one per message is not, because a large mailbox becomes a six-figure path tree.

**Things and state.** Calendar events, messages and rooms are mutable provider objects, so they are Things with retained state, not immutable events. A reschedule emits `calendar.event.changed@1` with a new snapshot; a cancellation is a tombstone; the old snapshot stays in history if a recorder is installed. A weather location is a Thing with a retained `weather.forecast@1`; an alert is an event because it has an onset and an expiry. This is invariant 5 in practice, and keeps "state is derived from events" without a path per provider row.

**Events and requests.** The event types are small: `calendar.event.changed@1`, `mail.message.received@1`, `chat.message.received@1`, `weather.forecast.issued@1`, `weather.alert@1`. Writes are requests with correlation ids: `calendar.event.create@1`, `mail.send@1`, `chat.message.send@1`. Each has an accepted state and a terminal state, as in the C2 lifecycle: SMTP acceptance can be followed by a DSN bounce [24]; a chat send returns a provider message id or fails.

**Push, pull and ingress.** Two adapter shapes, and flows must not see the difference: a flow's route names `calendar.event.changed@1`, not the provider. Outbound long polls are ordinary adapters: Telegram `getUpdates`, Matrix `/sync`, IMAP IDLE, Slack Socket Mode. Inbound webhooks are the hard case: Google Calendar, Graph and the Slack Events API need a public HTTPS endpoint, which is gap G5 in the synthesis; Gmail can use a Pub/Sub pull subscription instead. One ingress adapter should terminate those endpoints, verify each provider's proof, dedupe, and emit only `source.changed@1`; the provider adapter then polls its own cursor. That keeps a forged webhook to a wasted poll rather than an action.

**Grants and provenance.** Mail and calendars are the most sensitive data in the system. Split read from write: `mail.read`, `mail.send`, `calendar.read`, `calendar.freebusy`, `calendar.write`, `chat.read`, `chat.send`. Free/busy is a narrower grant than event read [2]. Sends and calendar writes should be `ask` for agents and rate-limited.

Provenance is the part that needs care. The adapter that fetches a calendar is trusted code, but the title it fetches is not. If one event carries both the trusted time of the meeting and the untrusted title, invariant 9 cannot separate them when an LLM summarises it. The smallest fix is to split the payloads: `calendar.event.changed@1` carries id, times, attendees and status with `adapter` provenance; `calendar.event.text@1` carries summary, description and location with `external_untrusted`. Mail splits the same way into metadata and body; chat is mostly text, so its message event is untrusted by construction. An LLM summary is `llm_derived` and its `caused_by` points at the text event, so a lock or send grant that refuses tainted causes works as designed.

**Weather as prediction.** A forecast is not a fact that happened; it is an observation of a model run with a validity interval. The event needs `issued_at` (met.no's `updated_at`, NWS's `updateTime`), `valid_from` and `valid_to`; the synthesis C1 proposal for source time and a quality marker fits, but the marker needs a fourth value, `predicted`, beside observed, assumed and derived. A newer forecast supersedes an older one; it does not correct history, so both remain.

**Terms as metadata.** Attribution and licence are properties of the data, not of the client. They belong in schema annotations (the synthesis asks for standard annotations), not core code: `licence`, `attribution`, `source_url`, `commercial_use`. Clients render the credit; the manifest carries the rate limit and allowed hosts for invariant 7.

| Source | Thing | Key schemas | Cursor | Write |
| --- | --- | --- | --- | --- |
| Calendar | calendar, event | `calendar.event.changed@1`, `calendar.event.text@1` | sync-token or deltaLink | create/update/cancel request |
| Mail | mailbox, message | `mail.message.metadata@1`, `mail.message.body@1` | UIDVALIDITY plus UID, historyId, or JMAP state | send request |
| Chat | room, message | `chat.message.received@1` | update_id, `since`, or transaction id | send request |
| Weather | location | `weather.forecast@1`, `weather.alert@1` | none, stateless | none |
| Push | device | delivery result only | provider receipt | send |

## Design implications

1. **One adapter per account, children per collection, and no credential below the account.** The account adapter holds the OAuth token or bot token and the egress grant; calendar, mailbox and room adapters get narrow path grants. This is principle 2 and invariant 7 in one shape.
2. **Own the cursor in the adapter and expose it as state.** Persist sync-token, deltaLink, historyId, UIDVALIDITY plus UID, or JMAP state. On a 410, an invalid token or a UIDVALIDITY change, wipe and full-sync, and emit `source.reset@1` so downstream dedupe and history can react [9][14][18].
3. **Model provider objects as Things with retained state, never as immutable events.** A reschedule is a change event with a new version; a cancellation is a tombstone. Do not emit "the meeting happens" as a fact; emit "the provider says the meeting is at this time".
4. **Expand recurrence with a bounded window and a maximum count.** An unbounded RRULE is a denial of service for any adapter that expands eagerly [1][2]. Emit occurrences only for the window; do not create a Thing per occurrence.
5. **Model sends as requests with a lifecycle.** Acceptance is not delivery: SMTP acceptance can be followed by a DSN bounce [24]; a chat send returns a provider id and the echo arrives as a separate received event. Dedupe the echo by provider message id.
6. **Put every webhook behind one ingress adapter and trust nothing it says.** Verify the Google channel token [8], the Graph validationToken and clientState [13], the Slack HMAC with its five-minute timestamp window [28], and the Telegram secret_token [25]. Emit only `source.changed@1`; never let a webhook body become an event payload.
7. **Split trusted structure from untrusted text at the schema boundary.** `calendar.event.changed@1` and `calendar.event.text@1`; `mail.message.metadata@1` and `mail.message.body@1`. Mark the text event `external_untrusted` and let invariant 9 inherit it through `caused_by`.
8. **Do not give one principal read-untrusted-text and send or unlock at the same time.** The lethal trifecta is a capability problem, not a prompt problem [51]. Split reader, summariser and sender; make the sender `ask` by default and rate-limit it per grant. The Gemini calendar attacks worked through ordinary invitations and emails [50].
9. **Mark one-time codes, magic links and password-reset mail ephemeral.** This is invariant 11's exact use case: the bus must never deliver them to storage or an LLM adapter, even one subscribed to `/**`. Do not record message bodies by default; make body retention a per-mailbox opt-in.
10. **Carry weather attribution, licence and commercial-use terms as schema annotations, and enforce provider rate limits in the adapter.** met.no's 20 requests per second and cache intervals [38], Open-Meteo's per-minute and per-day limits [41] and the unpublished NWS limit [44] are adapter responsibilities, not core policy.
11. **Never use a provider string as a path segment or an id.** Calendar UIDs, Message-IDs and room aliases are attacker-controlled. Map them to Totem ids inside the adapter, as the synthesis requires.

## Open questions

1. **Is every message a Thing, or only the working set?** A message Thing per message is uniform, but a large mailbox becomes a huge tree. The alternative is a mailbox Thing plus an adapter-side index and a search request. I recommend message Things only for recent, unread or pinned messages, with `mail.message.received@1` events for all of them.
2. **Is a calendar occurrence a Thing?** I recommend no: expand in the adapter for a window and emit `calendar.occurrence@1` events. The cost is that "at the start of each occurrence" needs a scheduler adapter with durable state.
3. **Does Totem ship a Signal adapter?** Options are no adapter, an unofficial `signal-cli` adapter with `secret_mode: direct` and no internet egress, or a hosted bridge. I recommend no first-party adapter: the account keys are the account, and an unofficial client is a poor default for a security-first system. A third-party adapter can exist under the sealed-secret escape hatch.
4. **How do phones get push?** Options are a Totem app with its own push credentials, UnifiedPush or ntfy, or polling only. I recommend UnifiedPush/ntfy for self-hosted installs and platform push only in a client the user builds with their own credentials. A central Totem relay would see notification metadata, which contradicts principle 8.
5. **What does a hosted Totem do about weather licences?** Open-Meteo's free tier is non-commercial [41], so a commercial Totem deployment cannot use it. met.no's commercial position is unverified: its terms state attribution, identification and rate duties and no commercial clause; NWS is public domain but a US service. I recommend the manifest require an explicit provider choice and refuse the Open-Meteo free endpoint when the deployment is marked commercial.
6. **Is provenance per event or per field?** Event-level provenance plus split text/metadata events needs no core change and is my recommendation. Field-level taint in Schema is more precise but changes the primitive; if calendar titles and mail bodies are the main injection surface, the split is enough.

## Sources

1. RFC 5545, Internet Calendaring and Scheduling Core Object Specification (iCalendar), 2009. https://www.rfc-editor.org/rfc/rfc5545.txt
2. RFC 4791, Calendaring Extensions to WebDAV (CalDAV), 2007. https://www.rfc-editor.org/rfc/rfc4791.txt
3. RFC 6578, Collection Synchronization for WebDAV, 2012. https://www.rfc-editor.org/rfc/rfc6578.txt
4. RFC 6764, Locating Services for CalDAV and CardDAV, 2013. https://www.rfc-editor.org/rfc/rfc6764.txt
5. RFC 5546, iCalendar Transport-Independent Interoperability Protocol (iTIP), 2009. https://www.rfc-editor.org/rfc/rfc5546.txt
6. RFC 6638, Scheduling Extensions to CalDAV, 2012. https://www.rfc-editor.org/rfc/rfc6638.txt
7. Google Calendar API, Events: list. https://developers.google.com/workspace/calendar/api/v3/reference/events/list
8. Google Calendar API, Push notifications. https://developers.google.com/workspace/calendar/api/guides/push
9. Google Calendar API, Synchronize resources. https://developers.google.com/workspace/calendar/api/guides/sync
10. Google Calendar, CalDAV API Developer's Guide, updated 2026-11-24. https://developers.google.com/workspace/calendar/caldav/v2/guide
11. Microsoft Graph, Use delta query to track changes. https://learn.microsoft.com/en-us/graph/delta-query-overview
12. Microsoft Graph, Set up notifications for changes in resource data. https://learn.microsoft.com/en-us/graph/change-notifications-overview
13. Microsoft Graph, Receive change notifications through webhooks. https://learn.microsoft.com/en-us/graph/change-notifications-delivery-webhooks
14. RFC 9051, Internet Message Access Protocol (IMAP), Version 4rev2, 2021. https://www.rfc-editor.org/rfc/rfc9051.txt
15. RFC 2177, IMAP4 IDLE command, 1997. https://www.rfc-editor.org/rfc/rfc2177.txt
16. RFC 7162, IMAP Extensions: CONDSTORE and QRESYNC, 2014. https://www.rfc-editor.org/rfc/rfc7162.txt
17. Gmail, IMAP extensions. https://developers.google.com/workspace/gmail/imap/imap-extensions
18. Gmail API, Push notifications. https://developers.google.com/workspace/gmail/api/guides/push
19. RFC 8620, The JSON Meta Application Protocol (JMAP), 2019. https://www.rfc-editor.org/rfc/rfc8620.txt
20. RFC 8621, JMAP for Mail, 2019. https://www.rfc-editor.org/rfc/rfc8621.txt
21. RFC 8887, JMAP Subprotocol for WebSocket, 2020. https://www.rfc-editor.org/rfc/rfc8887.txt
22. IETF Datatracker, draft-ietf-jmap-calendars-35, November 2026. https://datatracker.ietf.org/doc/draft-ietf-jmap-calendars/
23. RFC 8984, JSCalendar: A JSON Representation of Calendar Data, 2021. https://www.rfc-editor.org/rfc/rfc8984.txt
24. RFC 3461, SMTP Service Extension for Delivery Status Notifications, 2003. https://www.rfc-editor.org/rfc/rfc3461.txt
25. Telegram, Bot API. https://core.telegram.org/bots/api
26. Slack, The Events API. https://api.slack.com/apis/events-api
27. Slack, Using Socket Mode. https://api.slack.com/apis/socket-mode
28. Slack, Verifying requests from Slack. https://api.slack.com/authentication/verifying-requests-from-slack
29. Matrix, Client-Server API, v1.19. https://spec.matrix.org/latest/client-server-api/
30. Matrix, Application Service API, v1.19. https://spec.matrix.org/latest/application-service-api/
31. AsamK, signal-cli (unofficial Signal interface). https://github.com/AsamK/signal-cli
32. Signal, Terms of Service. https://signal.org/legal/
33. RFC 8030, Generic Event Delivery Using HTTP Push, 2016. https://www.rfc-editor.org/rfc/rfc8030.txt
34. RFC 8292, VAPID for Web Push, 2017. https://www.rfc-editor.org/rfc/rfc8292.txt
35. Firebase, FCM architecture. https://firebase.google.com/docs/cloud-messaging/fcm-architecture
36. UnifiedPush, Distributors. https://unifiedpush.org/users/distributors/
37. ntfy, Sending messages. https://docs.ntfy.sh/publish/
38. MET Norway, Terms of Service, last revised 2026-11-05. https://docs.api.met.no/doc/TermsOfService.html
39. MET Norway, Locationforecast documentation. https://api.met.no/weatherapi/locationforecast/2.0/documentation
40. MET Norway, Locationforecast 2.0 compact response for Oslo, fetched 2026-12-01. https://api.met.no/weatherapi/locationforecast/2.0/compact?lat=59.91&lon=10.75
41. Open-Meteo, Terms of Use. https://open-meteo.com/en/terms
42. Open-Meteo, Pricing. https://open-meteo.com/en/pricing
43. Open-Meteo, forecast response for Berlin, fetched 2026-12-01. https://api.open-meteo.com/v1/forecast?latitude=52.52&longitude=13.41&hourly=temperature_2m&forecast_days=1
44. National Weather Service, API Web Service. https://www.weather.gov/documentation/services-web-api
45. National Weather Service, Disclaimer. https://www.weather.gov/disclaimer
46. National Weather Service, gridpoint response for TOP/32,81, fetched 2026-12-01. https://api.weather.gov/gridpoints/TOP/32,81
47. OASIS, Common Alerting Protocol Version 1.2, 2010. https://docs.oasis-open.org/emergency/cap/v1.2/CAP-v1.2-os.html
48. OWASP, LLM01:2025 Prompt Injection. https://genai.owasp.org/llmrisk/llm01-prompt-injection/
49. Greshake et al., Not what you've signed up for: Compromising Real-World LLM-Integrated Applications with Indirect Prompt Injection, 2023. https://arxiv.org/abs/2302.12173
50. Nassi, Cohen and Yair, Invitation Is All You Need! Promptware Attacks Against LLM-Powered Assistants in Production Are Practical and Dangerous, 2025. https://arxiv.org/abs/2508.12175
51. Simon Willison, The lethal trifecta for AI agents, 2025-06-16. https://simonwillison.net/2025/jun/16/the-lethal-trifecta/
