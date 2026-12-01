# Energy systems as things: inverters, batteries, chargers, meters and tariffs

## Summary

- Four interfaces cover most home energy: SunSpec Modbus for inverters and batteries, the Dutch P1 port for the meter, OCPP for the charger, and vendor gateways (Enphase, Tesla) for what the first two do not expose [1][11][12][16][17].
- All four separate measurement from control, and every control path carries a timer: SunSpec window, revert and ramp fields, OCPP profiles with stack levels and validity, gateway reserve and export settings [6][7][14][17].
- Energy data is two kinds of thing: cumulative counters that must not be lost, and instantaneous samples where only the newest value matters [9][14][22].
- Tariffs are schedules published ahead of time with validity windows, not a stream of "price now"; the protocols that consume them are schedule-shaped too [14][15][23][24].
- Home Assistant's Energy dashboard is a client over statistics, not a control system: hourly aggregates, one grid connection per tariff, and the control loop left to automations [18][19][22].

## How it works

### SunSpec Modbus: one register map, many models

SunSpec Modbus is an open register-map standard for distributed energy resources, created in 2009 and referenced by IEEE 1547-2018; SunSpec describes it as covering solar inverters and "many other commercially available DERs", with points for voltage regulation, power factor and export limiting [1][25]. It is a Modbus profile, not a protocol of its own: a device exposes a chain of *models* in holding registers, and each model is a named group of points.

The layout is fixed and self-describing [2]:

- The map starts at holding-register address 0, 40000 (0x9C40) or 50000 (0xC350), marked by the ASCII string `SunS` (0x5375, 0x6E53) [2].
- Models follow contiguously, each beginning with `ID` and `L`: a model id between 1 and 65535 and the registers remaining in that instance. The chain ends with id 0xFFFF and length 0. A reader walks `ID`/`L` and skips an unknown model by adding `L` to its address [2].
- Values wider than 16 bits span register pairs, strings are packed into registers, and a `sunssf` point is a signed power of ten applied to another point [2]. Optional points still occupy registers, and unsupported points carry a per-type "unimplemented" sentinel [2].
- A `sync` group marks points read or written atomically; outside one, a multi-register read can straddle a device update. Devices must support function codes 3, 6 and 16 [2].

Relevant models:

| Model | Name in the definition | What it carries |
| --- | --- | --- |
| 1 | `common` | manufacturer, model, options, version, serial number, device address [3] |
| 101 / 103 | `inverter_single_phase` / `inverter_three_phase` | AC current, voltage, watts, VA, var, power factor, hertz; lifetime `WH` accumulator; DC current, voltage, power; temperatures; state and event bitfields [4][5] |
| 160 | `mppt` | per-tracker DC measurements, with count `N` and period `TmsPer` [8] |
| 124 | `storage_basic` | maximum charge watts, charge/discharge ramps, control bitfield, minimum reserve, state of charge, available Ah, battery voltage, charge state, charge/discharge percentage limits, window/revert/ramp timers, grid-charge setting [6] |
| 123 | `controls` | connect/disconnect with window and revert timers; maximum power percentage, output power factor and reactive power percentage, each with window, revert and ramp timers and an enable [7] |
| 701 | `DERMeasureAC` | AC power, voltage, current, frequency, watt-hours injected and absorbed as 64-bit counters, per-phase variants, throttle percentage and source [9] |
| 704 | `DERCtlAC` | power-factor, watt and var setpoints with enables, modes, priority and revert timers [10] |

A SunSpec device is discovered, not configured. A control is not a value but a tuple: setpoint, ramp, window and revert. The presence of window, revert and ramp timers on model 123, and of revert and ramp timers on model 704, says a limit is meant to be time-bounded, not permanent [7][10].

### The meter: P1 and DSMR

The Dutch P1 port is defined by the DSMR P1 Companion Standard, version 5.0.2, dated 2016-02-26 and produced by the Dutch grid operators [11]. It is serial and read-only:

- 115200 baud, 8N1, with the meter sending a complete telegram every second and finishing within one second [11].
- The consumer raises a request line; the meter answers with an identifier, a data block of up to 1024 characters and a CRC16, and there is no acknowledgement [11].
- Values are COSEM objects identified by OBIS codes: delivered and returned energy per tariff in 0.001 kWh (`1-0:1.8.1`, `1-0:1.8.2`, `1-0:2.8.1`, `1-0:2.8.2`), instantaneous imported and exported power in 1 W resolution (`1-0:1.7.0`, `1-0:2.7.0`), a tariff indicator (`0-0:96.14.0`), per-phase values and power-failure counters [11].
- Two tariffs are defined and support for up to sixteen should be included [11]; one telegram can also carry gas and water meters through M-Bus objects [11].

The limitation is structural: a fixed document once a second, no command channel, no per-appliance breakdown, no sub-second resolution. The counters are the supplier's billing quantities; instantaneous power is a convenience.

### Vendor gateways: Enphase and Tesla

Where SunSpec or P1 is absent, the vendor gateway is the interface.

**Enphase.** From IQ Gateway software 7.0.x, local UI and local APIs require a cryptographic token instead of a password [16]. The token is issued by Enphase Cloud and is valid for one year for a system owner, twelve hours for an installer [16]. Documented endpoints include `/ivp/meters/readings` (production, storage and consumption CT readings) and `/api/v1/production/inverters` (maximum and last reported active power per microinverter) [16]. Meter readings update every five minutes, over HTTPS with a self-signed certificate and a bearer token [16]. The brief documents monitoring, not battery control (unverified).

**Tesla Powerwall.** The local gateway API is documented by the community rather than by Tesla; the widely used PyPowerwall documentation lists `/api/meters/aggregates`, `/api/system_status/soe` and `/api/system_status/grid_status`, and describes control as a reserve percentage (0 to 100), an operating mode (`self_consumption`, `backup`, `autonomous`), grid charging, an export policy (`battery_ok`, `pv_only`, `never`) and a temporary "max backup" event [17]. The proxy disables control unless a secret is set; wired LAN mode writes configuration directly with the gateway password and an RSA key, while other modes require Fleet API or cloud access [17].

Two caveats. Powerwall 3 exposes a more restricted local HTTP API than Powerwall 2, so a local integration loses off-grid control, backup reserve and per-battery sensors while keeping aggregate power flow, charge, lifetime energy and grid status [20]. Home Assistant's cloud path through the Tesla Fleet API polls vehicles every ten minutes while energy product APIs are free; its energy-site entities include backup reserve, operation mode, allow export, storm watch and grid/solar/battery energy [21].

### EV chargers: OCPP 1.6 and 2.0.1

OCPP is the charger-to-management-system protocol. Version 1.6 was released in 2015 and 2.0.1 in 2020; the two are not compatible, and 2.0.1 edition 3 was approved as IEC 63584 in 2024 [12]. OCPP 2.1 builds on 2.0.1 and adds bidirectional charging, ISO 15118-20, DER control and local cost calculation [12]. 2.0.1 reworks transaction handling and device configuration, adds security, smart charging and ISO 15118, and is not compatible with 1.6 [12].

OCPP-J, the JSON binding, is a small RPC layer over WebSocket [13]:

- The WebSocket subprotocol names the version (`ocpp1.6`, `ocpp2.0`), and the charge point identity comes from the handshake, not each message [13].
- Messages are UTF-8 JSON arrays: `[2, id, action, payload]`, `[3, id, payload]`, `[4, id, code, description, details]`. The id is unique per sender on that connection, and a sender *should not* have more than one call outstanding [13].
- The security section authenticates the charge point and encrypts the link, and explicitly does not guarantee that meter values are untampered [13].

When offline, a charge point must queue transaction-related messages (start, stop and periodic or clock-aligned meter values) and deliver them in chronological order; new ones wait until the queue empties [14]. The central system cannot tell a queued historical message from a live one "other than by inference given that the various timestamps are significantly in the past" [14]: the protocol admitting the exact problem the event envelope exists to solve.

Smart charging is where OCPP becomes a control system. A profile has a purpose, a stack level, a kind and a schedule [14]:

| Purpose | Scope | Behaviour |
| --- | --- | --- |
| `ChargePointMaxProfile` | whole charge point, connector 0 | station-wide ceiling [14] |
| `TxDefaultProfile` | connector or all connectors | default limit; connector 0 applies to each connector [14] |
| `TxProfile` | one active transaction | overrides the default for that transaction only [14] |

Precedence is by `stackLevel`: the valid profile with the highest level wins, and a new profile with the same level and purpose replaces the old one [14]. The effective limit is the *minimum* across purposes at each interval [14]. A schedule is a list of periods with `startPeriod` in seconds, a `limit` in amperes or watts and optional `numberPhases`; profiles can be absolute, recurring or relative to the transaction start, and carry `validFrom`/`validTo` [14]. When offline, a charge point keeps using a received transaction profile for the rest of that transaction; without one it applies station and default profiles; with none it charges as if unconstrained [14].

Meter values come in two flavours: *sampled* data, where frequency and time are "not very significant, as long as it is frequent enough", and the values attached to `StopTransaction` [14].

### Dynamic tariffs

A dynamic tariff is a published schedule, not a sensor reading. Octopus Agile in the UK is half-hourly and tied to wholesale prices, with unit rates updated daily between 4pm and 8pm for the next 24 hours; prices can go negative, the tariff caps the maximum at 100p/kWh, and billing uses the smart meter's half-hourly readings [23]. aWATTar's Austrian market-data API returns intervals with `start_timestamp`, `end_timestamp`, `marketprice` and `unit: Eur/MWh`, and makes the next day's prices available the day before [24].

Neither is a stream of "the price now": each is a list of future intervals with an effective time, published hours ahead and subject to republication. The consumer must hold the schedule, know when it is valid, and replan on a new version.

### Home Assistant's Energy dashboard and statistics

Home Assistant's Energy dashboard is an open-source energy UI with a narrow data model.

- It covers electricity, gas and water, grouped into consumption, production and storage [18].
- It accepts energy sensors and, for instantaneous power, requires a Riemann-sum integration to turn watts into kilowatt-hours; power inputs must have `state_class: measurement` [18]. Multiple tariffs are one grid connection per tariff, each with its own consumed and returned statistics; a power sensor measures the whole meter, so it may attach to only one connection [19].
- Statistics are computed in two tiers: short-term every five minutes, long-term every hour, with the hourly tier never deleted automatically [22]. Which values a period stores depends on the state class: mean/min/max for a measurement, a running sum with reset handling for a total [22].
- The dashboard reads long-term statistics for energy, gas and water, short-term statistics for power graphs of about a week or less, and integrations may add long-term statistics directly with an id of the form `domain:name` [22].

Home Assistant's energy view is therefore a report over aggregates, not a control surface: the charge-when-cheap automation is separate, and price is not a statistic [18][22].

### Control loops in the field

The grid side is often OpenADR. In OpenADR 2.0, a virtual top node (VTN) at a grid operator or aggregator sends events, reports, registration and availability schedules to a virtual end node (VEN); 2.0a uses simple events, 2.0b adds `LOAD_DISPATCH` and `LOAD_CONTROL` with a `MarketContext` [15]. The OCA whitepaper has the charge point management system act as the VEN, translating signals into OCPP `SetChargingProfile` calls and reporting back [15].

The charger side is OCPP: a profile with a stack level, a schedule and an end [14]. The battery and inverter side is SunSpec: a limit, a ramp, a window and a revert, or a watt setpoint with an enable and a revert [6][7][10].

The pattern is a bounded lease: *this limit applies from now until this time, ramping at this rate, and reverting to that value if I stop renewing it*. The protocols already agree on that shape even though none of them names it.

## What it means for Totem

**Adapters and stacking.** Energy is a textbook stack, with seams in the protocols:

| Adapter | Sits on | Owns | Notes |
| --- | --- | --- | --- |
| `sunspec-modbus` | Modbus TCP or RTU | one connection and unit id | transport, retries, timeouts |
| `sunspec-device` | `sunspec-modbus` | a device subtree | walks the chain, maps models to schemas, starts child things per model |
| `dsmr-p1` | serial port | the meter thing | 1 Hz read-only telegram, splits OBIS objects |
| `enphase-local` | HTTPS and a token | the gateway and its meters | five-minute readings; token renewal is a credential flow |
| `tesla-powerwall` | HTTPS and a gateway credential | the battery thing | reserve, mode and export policy |
| `ocpp-csms` | a WebSocket server | charge points and connectors | the charger connects in; each connector is a child thing |
| `openadr-ven` | HTTPS | grid event thing | external input, untrusted by default |
| `tariff-octopus`, `tariff-awattar` | HTTPS poll | tariff thing | publishes schedules, not prices |

A SunSpec device adapter needs the transport's unit id and timeout policy, and must create child things per model and repeated MPPT group [8]. An OCPP adapter is the mirror image of most adapters: it *listens*, so it needs an ingress capability and its grants should say so.

**Things and schemas.** The schemas carry the meaning:

| Schema | Kind | Delivery | Comes from |
| --- | --- | --- | --- |
| `power@1` | state, measurement | `latest` | SunSpec `W`, P1 `1-0:1.7.0`, Enphase `activePower` [4][9][11][16] |
| `energy@1` | state, counter | `reliable` | SunSpec `WH`/`TotWhInj`, P1 `1-0:1.8.x`, Enphase `actEnergyDlvd` [4][9][11][16] |
| `state_of_charge@1` | state | `latest` | Powerwall state of energy, SunSpec `ChaState` [6][17] |
| `price.interval@1` | schedule entry | `reliable` | Octopus unit rates, aWATTar market data [23][24] |
| `charge.session@1` | event | `reliable` | OCPP transaction messages and meter values [14] |
| `setpoint@1` | request | `reliable` | SunSpec 123/704 writes, OCPP profile installs [7][10][14] |
| `availability@1` | state | `latest` | every adapter |

A meter, an inverter and a battery are then things that speak overlapping schema sets; a car and a home battery both speak `state_of_charge@1` and `energy@1` without a "vehicle" or "storage" type in the core.

Paths matter more here because hardware is replaced: a meter, inverter or battery is swapped eventually, and the new device must not inherit the old one's grants or history. The mount `/energy/site/meter` can stay while the id changes, so a flow keeps working and history shows two device generations.

**Events: reliable versus latest.** *Reliable* covers counters and records: cumulative energy counters, where a lost reading is repaired by the next but a lost reset or a final value before a device swap is not [11][22]; charge sessions and meter values, the basis for billing and the OCPP offline queue [14]; tariff publications, which a flow cannot reconstruct after missing the day-ahead schedule [23][24]; and command outcomes and audit entries, because "who curtailed the array at 14:05" will be asked [15].

*Latest* covers samples: power, voltage, current, frequency, state of charge and temperature, where a stale value is worse than none if presented as current, so each needs a staleness deadline and an `availability@1` signal when the source goes quiet. The charger's sampled meter values belong here, since OCPP describes them as needing to be frequent rather than exact [14].

Two subtleties. A P1 meter emits 31.5 million telegrams a year if every second is kept, so the adapter must decide what becomes an event; change-only plus an anchored counter snapshot keeps the audit trail at a fraction of the volume. And a SunSpec poll has no source timestamp — the only honest time is the read time, and a value whose registers were read across a device update is *derived*, not observed [2].

**Requests.** Energy commands are where "accepted" and "done" diverge most visibly.

- A Modbus write is acknowledged at the transport level and says nothing about whether the device accepted the value; read back, compare, then emit completion or failure [2].
- An OCPP command returns a result for the *message*, while the physical outcome arrives later as a status notification or transaction event [14]. A charger can accept a remote start and never begin, so requests need separate acceptance and completion deadlines.
- SunSpec and OCPP both expire commands at the device: a revert timer, a profile `validTo` [7][10][14]. Carry that expiry on the request so the bus can emit `setpoint.expired` even if the device silently reverted.

**Flows.** A charge-when-cheap flow is a route set plus a transform plus requests, not a new primitive:

1. `tariff.published@1` arrives with tomorrow's intervals and a version.
2. `state_of_charge@1`, `power@1` and a solar forecast are joined on the site thing to produce a plan of (start, end, target) that respects charge rate and reserve.
3. The plan becomes `setpoint@1` requests, or a profile to the OCPP adapter; a new tariff version cancels and replaces it.

The hard part is not the arithmetic but that the plan has state, a validity window and a supersession rule: the durable-flow problem, not a pure reducer.

**Grants.** Energy is physical and expensive in a way a light bulb is not:

- A battery has a cycle cost, so "charge when cheap" can lose money by cycling too often; a per-thing rate limit on transitions is a safety limit.
- SunSpec exposes export limiting and power factor as device settings [25][7]; a flow or agent must not widen them.
- An OpenADR event or price feed is `external_untrusted` [15][23]: it may request a profile inside a fixed envelope, but not set a reserve, change an export limit or command a battery directly.
- A gateway credential (Tesla's password, an Enphase owner token) is a long-lived secret that unlocks physical control [16][17]; it belongs in the vault.

## Design implications

1. **Split every energy integration into transport, device and thing.** A `sunspec-modbus` transport, a `sunspec-device` interpreter, and child things per model or repeated group. OCPP gets a WebSocket server adapter and a per-charge-point device adapter. No adapter should both speak a protocol and own a site.

2. **Emit a discovery report as an event.** On first contact with a SunSpec chain or an Enphase gateway, emit `capabilities@1`: model ids, register offsets and lengths, firmware, serial, and which points were unimplemented. Unknown models are skipped by `L` and listed as unsupported rather than treated as an error [2].

3. **Give counters and samples different schemas, and make scale factors part of the read.** `energy@1` is a counter with unit, scale and reset field, `reliable`, emitted on change plus an anchored snapshot; `power@1` is a `latest` measurement with a staleness deadline. Read `sunssf` points before the values they scale, cache them per model instance, and emit `schema.config.changed@1` if one moves: a wrong scale factor is a silent factor-of-ten error [2].

4. **Treat a Modbus write as a proposal, not a result.** Write, read back, compare, then emit `completed` or `failed`. Carry the device's revert timer as the request's `expires_at` so a dead controller leaves no limiter applied [7][10].

5. **Publish tariffs as versioned schedules, with validity on the event.** `tariff.published@1` carries tariff id, version, currency, unit, market timezone and intervals with start, end and price; `price.interval@1` covers only the near horizon. Republish rather than mutate, and put `effective_from`/`effective_to` in the payload: the bus orders by arrival, but a price that arrives at 16:59 for 17:00 is useless unless the flow sees when it applies [23][24].

6. **Make the economic loop a flow and the safety loop an adapter.** Export limiting, over-current, islanding and anti-backflow belong in the device adapter or the device, with a bounded reaction time [25][7]. Price arbitrage and comfort belong in a flow at minute granularity. Grants must enforce that the flow cannot disable the safety function.

7. **Give every setpoint an owner and an expiry.** A battery can be driven by a tariff flow, an OpenADR event, a manual override and a vendor app at once: one writer, a lease with an expiry, and an event when a lease is taken over. The energy version of "two adapters, one thing".

8. **Model capability, not product class, and keep billing claims out.** Powerwall 3's local API exposes less than Powerwall 2's [20]; an Enphase gateway without CTs has no consumption readings [16]; a SunSpec device may implement 101 but not 124 [2]. A missing schema is absent, not zero. And because OCPP's own security section does not guarantee meter values are untampered [13], never present a Totem sum as a metering quantity.

## Open questions

1. **What is the emission policy for a 1 Hz meter?** Options: every telegram (31.5 million a year), change-only plus a heartbeat, or change-only plus an anchored snapshot. I recommend the third, raw stream opt-in; it sets the default storage volume for the most common source.

2. **Is a tariff a schedule object or a stream of interval events?** Options: one versioned `tariff.published@1`, interval events as they become current, or both. I recommend both, so a late subscriber can still reconstruct tomorrow, with UTC instants plus an explicit market timezone to survive DST.

3. **Who may curtail generation or change an export limit?** Options: any flow with a grant, only a human principal, or only a fixed policy adapter fed by the utility. I recommend human-only by default, with a narrow fixed adapter for utility-mandated curtailment, because export limits are conditions of connection rather than preferences [25][7].

4. **How should one battery with two adapters be modelled, and who holds the credential?** A local Powerwall adapter and a cloud Fleet adapter can both see the same site [17][21], and the local path needs a long-lived credential: an Enphase owner token lasts a year and an installer token twelve hours [16], while Tesla needs a gateway password and key [17]. I recommend a user-confirmed link plus one writer, never an automatic merge on serial number, and a vault-held credential with a visible degraded state rather than a silent cloud fallback.

5. **Zigbee SEP and DLMS are unverified here.** The brief names Zigbee SEP; the Alliance's specification pages blocked automated access in this pass, so this file makes no claims about SEP clusters or the ESI. A follow-up should cover SEP 1.1/2.0, UK SMETS2 and IEC 62056 DLMS before any smart-meter adapter is specified.

## Sources

All sources were read on 2026-12-01.

1. https://sunspec.org/specifications/ — SunSpec Alliance, Specifications
2. https://sunspec.org/wp-content/uploads/2009/03/SunSpec-Device-Information-Model-Specificiation-V1-4.pdf — SunSpec Device Information Model Specification v1.4, © 2025
3. https://raw.githubusercontent.com/sunspec/models/master/json/model_1.json — model 1, common
4. https://raw.githubusercontent.com/sunspec/models/master/json/model_101.json — model 101, inverter single phase
5. https://raw.githubusercontent.com/sunspec/models/master/json/model_103.json — model 103, inverter three phase
6. https://raw.githubusercontent.com/sunspec/models/master/json/model_124.json — model 124, storage basic
7. https://raw.githubusercontent.com/sunspec/models/master/json/model_123.json — model 123, controls
8. https://raw.githubusercontent.com/sunspec/models/master/json/model_160.json — model 160, MPPT
9. https://raw.githubusercontent.com/sunspec/models/master/json/model_701.json — model 701, DERMeasureAC
10. https://raw.githubusercontent.com/sunspec/models/master/json/model_704.json — model 704, DERCtlAC
11. https://www.netbeheernederland.nl/sites/default/files/2024-02/dsmr%5F5.0.2%5Fp1%5Fcompanion%5Fstandard.pdf — Netbeheer Nederland, DSMR 5.0.2 P1 Companion Standard, 2016-02-26
12. https://openchargealliance.org/protocols/open-charge-point-protocol/ — Open Charge Alliance, OCPP protocols
13. https://raw.githubusercontent.com/mobilityhouse/ocpp/master/docs/v16/ocpp-j-1.6-specification.pdf — OCA OCPP-J 1.6 Specification, 2015-10-08 (mobilityhouse/ocpp copy)
14. https://raw.githubusercontent.com/mobilityhouse/ocpp/master/docs/v16/ocpp-1.6%20edition%202.pdf — OCA OCPP 1.6 edition 2, 2017-09-28 (mobilityhouse/ocpp copy)
15. https://openchargealliance.org/wp-content/uploads/2024/01/OCA-Using-OpenADR-with-ocpp.pdf — Open Charge Alliance, Using OpenADR with OCPP
16. https://enphase.com/download/iq-gateway-access-using-local-apis-or-local-ui-token-based-authentication-tech-brief — Enphase, IQ Gateway local API token authentication, January 2023
17. https://raw.githubusercontent.com/jasonacox/pypowerwall/main/proxy/API.md — PyPowerwall proxy server API, community documentation
18. https://www.home-assistant.io/docs/energy/ — Home Assistant, Home energy management
19. https://www.home-assistant.io/docs/energy/electricity-grid/ — Home Assistant, Electricity grid
20. https://www.home-assistant.io/integrations/powerwall/ — Home Assistant, Powerwall integration
21. https://www.home-assistant.io/integrations/tesla_fleet/ — Home Assistant, Tesla Fleet integration
22. https://www.home-assistant.io/docs/configuration/long-term-statistics/ — Home Assistant, Long-term statistics
23. https://octopus.energy/agile/ — Octopus Energy, Agile Octopus
24. https://www.awattar.at/services/api — aWATTar, API data feed
25. https://sunspec.org/wp-content/uploads/2009/03/SunSpec-Modbus-FactSheet-RevA-2019-07-web.pdf — SunSpec Alliance, SunSpec Modbus Fact Sheet, Rev A, July 2019 (linked from [1])
