# Hardware for a Totem One hub

## Summary

- The reference hubs split between a radio-less Linux box (Home Assistant Green, $199) and integrated appliances (Homey Pro $449, Hubitat C-8 $149.95, Aqara Hub M3 $159.99) [1][7][8][9][13].
- Zigbee and Thread share one 2.4 GHz IEEE 802.15.4 radio, so products either dedicate it (Home Assistant's ZBT-2 is "either Zigbee or Thread") or swap it (Hubitat's Thread variant of the C-8 Pro replaces the Zigbee radio) [3][40].
- Z-Wave is a separate sub-GHz radio. It appears in Homey Pro (700 series) and Hubitat (800 series with Long Range) [7][8], and in none of the other three products [1][12][14].
- Coordinator silicon is commodity: EFR32MG24 (Cortex-M33, 1.5 MB flash, +19.5 dBm), nRF52840 (1 MB, +8 dBm), nRF5340 (dual Cortex-M33) and CC2652 (352 KB, +20 dBm with PA) [18][19][20][21][22]. An nRF52840 module costs $6.88 at 1–999 units [23].
- Certification is per radio and per product: FCC intentional-radiator certification, CE RED, CSA (Matter, Zigbee), Thread, Z-Wave, Wi-Fi and Bluetooth [27][30][32][33][34][35][37].

## How it works

### The five hubs

| Product | Status | Application compute | Radios and protocols | Price |
| --- | --- | --- | --- | --- |
| Home Assistant Green | Shipping | Rockchip RK3566, 4× Cortex-A55 at 1.8 GHz, 4 GB LPDDR4X, 32 GB eMMC [1] | None built in; Zigbee, Thread, Z-Wave and Bluetooth arrive over USB [1] | $199 / €179 MSRP [1] |
| Home Assistant Yellow | No longer in production, still supported | Raspberry Pi CM4, 4× Cortex-A72 at 1.5 GHz, up to 8 GB RAM and 32 GB eMMC; Silicon Labs MGM210P module [2] | Zigbee 3.0, OpenThread and Matter on one 802.15.4 radio, +20 dBm, 1 MB flash and 96 KB RAM [2] | Kits were sold without a CM4; no current price [2] |
| Homey Pro | Shipping | 1.5 GHz quad-core ARMv8, 4 GB LPDDR4, 8 GB eMMC [7] | Wi-Fi 2.4/5 GHz, BLE 5.0, Matter 1.5, Thread border router, Zigbee 3.0, Z-Wave 700, 433 MHz, infrared [7] | $449 [7] |
| Hubitat C-8 / C-8 Pro | Shipping | C-8: 1.4 GHz, 1 GB RAM; C-8 Pro: 2.0 GHz, 2 GB RAM [8] | Zigbee 3.0, Z-Wave 800 with Long Range, Matter, Wi-Fi, Ethernet; C-8 Pro lists Bluetooth [8][10] | C-8 $149.95 [9]; C-8 Pro $174.95 [10] |
| Aqara Hub M3 | Shipping | Not disclosed | Wi-Fi 2.4/5 GHz, Zigbee/Thread 802.15.4, Bluetooth 5.1, infrared [12] | $159.99 [13] |
| SmartThings Station | Announced January 2023; US retail lists it as no longer available in new condition [15][17] | Not disclosed | Matter, Zigbee, BLE, Wi-Fi 2.4/5 GHz; no Z-Wave [14] | $59.99 at launch [16] |

Only Home Assistant publishes the application SoC. Homey and Hubitat give a CPU class and a memory size but not the part number [7][8]; Aqara and Samsung give neither [12][14]. The useful comparisons are the radio bill, the memory floor and the price.

Home Assistant's current strategy separates compute from radios. Green has no radio; the ZBT-2 ($49/€45) adds Zigbee or Thread and third-party USB accessories add Z-Wave and Bluetooth [1][3][4]. Yellow integrated a Silicon Labs MGM210P and is no longer manufactured [2].

Homey Pro is the opposite: Wi-Fi, BLE, Thread, Zigbee, Z-Wave, 433 MHz and infrared in one $449 box, with a $69 Bridge add-on for coverage rather than a second hub [7]. Hubitat sits in the middle: two models at 1.4 GHz/1 GB and 2.0 GHz/2 GB, Zigbee, Z-Wave 800, Wi-Fi, Ethernet and external antennas [8]. A Thread Special Edition of the C-8 Pro is the clearest statement of the radio constraint: the Thread radio replaces the Zigbee radio, and the product "does not include built-in Zigbee connectivity" [40].

Aqara positions the M3 as an edge hub for its own Zigbee and Thread devices, with Matter bridging and a 127-device limit [13]. It lists Zigbee and Thread as a single 802.15.4 item, plus dual-band Wi-Fi, Bluetooth 5.1 and infrared, in a 105 mm square powered by USB-C or PoE [12][13].

SmartThings Station was a $59.99 wireless charger with a hub inside: Matter, Zigbee, BLE, dual-band Wi-Fi, no Z-Wave [14][16]. US retail now lists it as no longer available in new condition [17].

### The radios

| Radio | Band and PHY | Topology | What the hub provides | Notes |
| --- | --- | --- | --- | --- |
| Zigbee 3.0 | 2.4 GHz IEEE 802.15.4 [11] | Mesh [26] | 802.15.4 radio and Zigbee stack | CSA certifies Zigbee products [26] |
| Thread | 2.4 GHz IEEE 802.15.4 [38] | Mesh with a border router to the IP network [5] | 802.15.4 radio, border router, IPv6 | Thread 1.4 released September 2024 [29] |
| Z-Wave | Sub-GHz; 908.4 MHz in the US versions Hubitat ships [10] | — | Sub-GHz radio | 800 series; Long Range [8][31] |
| BLE | 2.4 GHz | — | BLE radio | Commissioning and sensors [7][12] |
| Wi-Fi | 2.4 and 5 GHz | IP network [5] | Client or access point | Matter over Wi-Fi [5] |
| Matter | Application layer over Wi-Fi, Ethernet or Thread [5] | Not a radio | Controller, IP network, border router for Thread | 1.5 released November 2025 [24] |

Zigbee 3.0 is a 2.4 GHz IEEE 802.15.4 mesh, self-healing and secure by design [11][26]. CSA runs the certification programme and lists certified products [26].

Thread uses the same 802.15.4 MAC and PHY but is IPv6-based, and it needs a border router to connect the mesh to the LAN [38][5]. Thread 1.4, released on 4 September 2024, added Thread-over-Infrastructure so border routers can use Wi-Fi and Ethernet as backhaul, and standardised how a 1.4 device joins an existing network instead of creating a new one [29]. It also opened a certification programme for the new version [29].

Z-Wave is the odd one out in band: sub-GHz, 908.4 MHz in the US versions Hubitat ships [10]. Hubitat uses the 800 series with Long Range [8]. Z-Wave Long Range allows up to +30 dBm transmit power, larger networks and up to ten-year coin-cell life while staying backward compatible with existing Z-Wave devices [31]. Because it is a different band, it needs a separate radio; none of the 2.4 GHz coordinator parts covers it [10][18][19][20][21][22].

BLE and Wi-Fi are the short-range and IP side. Homey uses BLE 5.0 and dual-band Wi-Fi [7]; Aqara uses Bluetooth 5.1 and dual-band Wi-Fi [12]. Matter is not a radio at all: it is an application layer that runs over Wi-Fi, Ethernet or Thread, and a Matter controller needs an IP network plus, for Thread devices, a border router [5].

Matter 1.5 was released on 20 November 2025, and 1.5.1 followed on 31 March 2026 [24][25]. Vendors now advertise Matter 1.5 support on current hubs [7][10].

### Sharing one 802.15.4 radio

Zigbee 3.0 and Thread both sit on IEEE 802.15.4 at 2.4 GHz [11][38], so one radio is a shared resource. The products handle that in three ways.

Home Assistant's ZBT-2 is configured for "either Zigbee or Thread"; the product page describes "dedicating your Connect ZBT-2 to either Zigbee or Thread" [3]. Hubitat sells a C-8 Pro variant, the Thread Special Edition, in which "the integrated Thread radio replaces the Zigbee radio found in the standard C-8 Pro", and states that the variant "does not include built-in Zigbee connectivity" [40]. Home Assistant's Thread documentation warns that when an adapter uses multiprotocol firmware, the preferred Thread network must use the same channel as the Zigbee network [6].

The practical reading is that Zigbee and Thread on one radio share a channel and a schedule [6]. A product that wants the two networks independent needs two 802.15.4 radios, or external dongles; a product with one radio can host both only in the multiprotocol, same-channel configuration [6].

### Coordinator chips

| Chip | Core | Flash / RAM | Transmit power | Protocols | Notable |
| --- | --- | --- | --- | --- | --- |
| EFR32MG24 | Cortex-M33 at 78 MHz [18] | 1536 KB / 256 KB [18] | +19.5 dBm [18] | 802.15.4, Matter, Thread, Zigbee [18] | Secure Vault and an AI/ML accelerator [18] |
| EFR32MG21 (in Yellow) | Not stated | 1024 KB / 96 KB [2] | +20 dBm [2] | Zigbee 3.0, OpenThread, Matter [2] | The part Home Assistant put in Yellow [2] |
| nRF52840 | Cortex-M4F at 64 MHz [19] | 1 MB / 256 KB [19] | +8 dBm [19] | BLE 5.4, Thread, Zigbee, 802.15.4 [19] | USB 2.0 and CryptoCell [19] |
| nRF5340 | 128 MHz Cortex-M33 plus 64 MHz Cortex-M33 [20] | 1 MB + 256 KB flash; 512 KB + 64 KB RAM [20] | Not stated | BLE 5.4, Matter, Thread, Zigbee [20] | Separate application and network cores [20] |
| CC2652R | Cortex-M4F at 48 MHz [21] | 352 KB / 80 KB [21] | +5 dBm [21] | 802.15.4, BLE 5.2 [21] | Low-cost end of the range |
| CC2652P | Cortex-M4F at 48 MHz [22] | 352 KB [22] | +20 dBm [22] | Same, with an integrated PA [22] | Long range at low cost |

The spread is narrow: a modern coordinator is a Cortex-M33 or Cortex-M4F with 352 KB–1.5 MB of flash and 64–512 KB of RAM, and the differences are radio power, security and price [18][19][20][21][22]. HA's Yellow supported Zigbee, OpenThread and Matter in 96 KB of RAM with an EFR32MG21 [2]. None of these parts is a Z-Wave part; Z-Wave's sub-GHz radio is a separate family, and HA's ZWA-2 and Hubitat's C-8 both use an 800-series radio [4][8].

### Compute, power and thermals

Green: RK3566, 4 GB, 32 GB eMMC, 1.7 W idle and 3 W load at 12 V, 112×112×32 mm, 340 g, 0–40 °C [1]. Yellow: CM4, 1.5 W idle, 2.5 W with NVMe, 5–9 W load, 12 V/2 A or PoE+ 802.3at class 3 or 4 [2]. Aqara M3: 5 V/2 A or PoE 48 V/0.27 A, 105×105×36.5 mm [12].

Both Home Assistant boxes are fanless [1][2]; Green uses a large aluminium heatsink [1]. At 3–9 W there is no need for a fan; the thermal design is a heatsink and a plastic case.

Only Aqara publishes a PoE input among the small hubs [12]; Yellow supports PoE+ [2]; Green is 12 V barrel only [1]. Homey and Hubitat publish neither power draw nor thermal data on the pages read [7][8].

### Prices

List prices, as published on 1 December 2026: Green $199/€179 [1], ZBT-2 $49/€45 [3], Homey Pro $449 [7], Hubitat C-8 $149.95 [9], C-8 Pro $174.95 [10], Aqara M3 $159.99 [13], SmartThings Station $59.99 at launch [16].

Two observations. First, the radio-less Green plus a ZBT-2 is $248, more than an Aqara M3 with Zigbee, Thread, Wi-Fi and Bluetooth [1][3][12][13]. The dongle strategy is flexible, not cheap. Second, the Z-Wave options are the two Hubitat models and Homey Pro; the C-8 is the cheapest at $149.95 [7][9][10].

### BOM estimate

The table below is an indicative bill of materials for a two-radio Totem One, not a quote. The radio module price is sourced [23]; every other line is my estimate, with product pages used only as a size and class reference.

| Line | Estimate (USD) | Basis |
| --- | --- | --- |
| Application SoC module, RK3566 class with 4 GB RAM and 32 GB eMMC | 35–55 | Green's $199 retail with the same class of board [1] |
| Two 802.15.4 modules | 14–24 | $6.88 each at 1–999 units for an nRF52840 module [23] |
| Z-Wave 800 module (optional SKU) | 8–12 | Sub-GHz module of the same generation |
| Wi-Fi/BLE combo, if not on the SoC | 4–8 | 2.4/5 GHz combo part |
| PCB, passives and connectors | 10–18 | Six-layer board, two antennas |
| Enclosure, heatsink and antennas | 10–18 | Fanless aluminium heatsink, polycarbonate case [1] |
| Power supply or PoE front end | 6–12 | 12 V/2 A class [2] |
| Assembly, test and packaging | 12–20 | Low-volume contract manufacturing |
| **Total** | **99–167** | Before certification and freight |

At a 2.5–3× hardware multiple, that is consistent with a $249–349 retail price. A version without Z-Wave lands around $90–155. Green's $199 with a 4 GB/32 GB board and no radios is consistent with the lower half of the compute-and-enclosure estimate [1], and Homey's $449 is the ceiling [7].

### Certification

| Programme | Body | What it covers | Applies to |
| --- | --- | --- | --- |
| FCC Part 15 | FCC and Telecommunication Certification Bodies | Unlicensed intentional radiators | Product; modular approval for modules [35][36] |
| CE RED | European Union | Safety, EMC and spectrum for radio equipment | Product [37] |
| Matter | CSA | Matter conformance and interoperability | Product [24][39] |
| Zigbee | CSA | Zigbee conformance and interoperability | Product [26][27] |
| Thread | Thread Group | Thread conformance and interoperability | Product, with component inheritance [30] |
| Z-Wave | Z-Wave Alliance | S2 security, connectivity, range and interoperability | Product [32] |
| Wi-Fi | Wi-Fi Alliance | Wi-Fi interoperability, security and application protocols | Product [33] |
| Bluetooth | Bluetooth SIG | Bluetooth qualification | Product, per company [34] |

FCC rules require certification by a Telecommunication Certification Body for all intentional radiators before marketing, with narrow exceptions [35]. A module can carry a modular approval, but that approval comes with conditions: a shielded radio, its own power regulation and an approved antenna [36]. The module's grant is the starting point, not the whole product approval.

CE marking under the Radio Equipment Directive 2014/53/EU covers safety, EMC and spectrum [37]. The Cyber Resilience Act entered into force on 10 December 2024 and its main obligations apply from 11 December 2027; the RED cybersecurity delegated regulation (EU) 2022/30 was repealed by (EU) 2026/339 with effect from the same date [37].

CSA certification covers Matter and Zigbee and gives the logo plus a listing on the Alliance's certified-product site [27][28]. Thread certification can sometimes be inherited from a certified component; otherwise the product is tested at an Authorized Test Lab [30]. Z-Wave certification tests S2 security, connectivity, range and interoperability [32]. Wi-Fi certification has three paths [33]. Bluetooth requires every product to be qualified by the company that owns it, and the first product with a given design pays a qualification fee [34].

None of the pages read publishes a certification price. Thread's page points members to the fee table in its membership benefits [30].

## What it means for Totem

A Totem One is not a device database with radios attached. In Totem's model the core is an event stream, and a radio is another adapter with inputs and outputs. The hardware's job is to present radios to adapters and to survive in a cupboard.

| Hardware element | Totem shape |
| --- | --- |
| Radio module | Adapter (Zigbee, Thread or Z-Wave) with a serial or USB transport |
| Network | Thing with parameters, plus an adapter that owns a path subtree |
| Device | Child adapter, one per thing |
| Button and LED | A small adapter; no UI in the core |
| Power, temperature and USB state | Telemetry events |

**A radio is a thing.** It has parameters — channel, PAN ID, transmit power, firmware version, state — and it can be addressed like any other thing. The Zigbee adapter owns the radio path and the network under it; a bulb is a child adapter, not a row in a device table.

**Events first.** A join, a leave, a channel change, a USB reset and a temperature rise are all events, whether or not a flow acts on them. That is principle 3, and it is also how a hub becomes supportable: the event log is the diagnostic tool.

**Flows see schemas, not radios.** A flow that turns on a light uses the same on/off and brightness events whether the light is Zigbee, Thread, Wi-Fi or Z-Wave. The radio adapter translates; the flow engine never learns which one it is talking to. That is principle 5 as much as principle 6.

**Keys are the hard part.** Zigbee and Matter networks are encrypted [26][39]; Z-Wave certification tests S2 security [32]. Principle 8 says the core stores nothing and the adapter holds the secure connection. The radio module can seal keys in hardware — the MG24 has Secure Vault and the nRF52840 has CryptoCell [18][19] — but the core must never see them. Removing the storage adapter must not break the radio adapter's keys; that is a question for the vault design, not for the hub BOM.

**No privileged path.** A built-in radio adapter and a USB dongle adapter must implement the same contract and manifest; the dongle is a transport detail. That is principle 1, and it is what makes the hardware modular.

**Do not copy the stacks.** Zigbee2MQTT, Z-Wave JS and OpenThread are large, well-tested implementations, and principle 12 forbids copying them. The practical route is an out-of-process adapter that speaks a documented serial protocol or links a vendor SDK behind the adapter boundary, which also keeps C dependencies out of the Rust core.

## Design implications

1. **Ship two 802.15.4 radios, not one.** Give Zigbee and Thread separate radios, separate antennas and separate adapter instances. One radio can be switched between the two, but then the networks share a channel and a schedule [6], and the products that share a radio either dedicate it (ZBT-2) or swap it out (Hubitat's Thread variant) [3][40]. If cost forces one radio, make it a user choice at setup, not a runtime mode.

2. **Make Z-Wave an optional module and a regional SKU.** The US C-8 uses the 908.4 MHz band [10], and CE marking is per product [37]. A base unit without Z-Wave keeps the BOM and certification scope smaller; a Z-Wave variant serves the installed base that wants it.

3. **Use pre-certified modules and keep the host boundary at the serial port.** Pre-certified modules such as the EFR32MG24 and nRF52840 are cheap at volume [18][19][23]. A modular approval covers the transmitter under conditions [36], and a Thread-certified component can sometimes be inherited [30]. Do not design a discrete radio for v1.

4. **Set the compute baseline at 4 GB RAM, 32 GB eMMC, gigabit Ethernet and two USB 2.0 ports.** That is Green's configuration at $199 [1], and it should be enough for the core, adapters and a rolling event buffer. Add PoE as an option because Yellow supported it and Aqara ships it [2][12].

5. **Put optional radios on external USB ports and built-in radios on internal headers.** Green's two USB ports are how HA adds Zigbee, Thread and Z-Wave without opening the case [1][3][4]. External ports let a user add a radio later; internal headers keep the built-in ones from being unplugged.

6. **Put a secure element in the box for identity, not for core secrets.** The MG24's Secure Vault and the nRF52840's CryptoCell can hold device identity, verify firmware and seal adapter keys [18][19]. Use them for attestation and for the radio adapter's own keys; never route a secret through the core, which is principle 8.

7. **Certify the product, not the module.** Plan one certification pass per radio SKU and per region: FCC [35][36], CE RED [37], CSA for Matter and Zigbee [27], Thread [30], Z-Wave [32], Wi-Fi [33] and Bluetooth [34]. Module approvals and Thread inheritance reduce the work; they do not remove the product-level pass.

8. **Target a $100–165 BOM and a $249–349 retail price.** That is my estimate, anchored on the $6.88 module price [23], Green's $199 [1] and Homey's $449 [7]. A two-radio box with Z-Wave at $299 sits between Green and Homey.

9. **Keep it fanless with one button, one LED and a USB-C serial recovery port.** Green idles at 1.7 W and Yellow at 1.5 W [1][2], so a fan is unnecessary. None of the five product pages shows a front display; Green's HDMI is for diagnostics only [1]. The button and serial port are the recovery path when networking fails.

10. **Ship a Thread border router first and add a Matter controller as an adapter later.** A Matter controller and a Thread border router are separate functions: the controller needs an IP network, and Thread devices need the border router [5]. A border router is a contained adapter; a Matter controller is a larger surface covering fabrics, commissioning and OTA updates [5][24]. Do not put both in v1 unless the adapter boundary has been proven.

## Open questions

1. **Radios in the box or on USB?** Options: (a) radio-less box plus dongles, as Home Assistant does [1]; (b) all radios internal, as Homey does [7]; (c) two 802.15.4 radios plus optional Z-Wave internal, everything else USB. I recommend (c): a working Zigbee or Thread hub out of the box, Z-Wave optional, Wi-Fi and BLE on the SoC or a small module.

2. **Does Totem One need to be a Matter controller?** Options: bridge only, Thread border router only, or a full controller. I recommend a Thread border router in v1 and a Matter controller adapter later [5][24]. The controller surface is bigger than the radio and more likely to need certification churn.

3. **Z-Wave at all?** Options: no Z-Wave, one global SKU, or regional SKUs. I recommend a regional Z-Wave SKU only after pre-orders justify it, because it adds a radio, a certification programme [32] and frequency variants [10].

4. **Which application SoC?** Options: an RK3566-class part as in Green [1], a CM4 as in Yellow [2], or a higher-memory SoC for local agents. I recommend the RK3566 class for v1 and a CM4-based dev kit for bring-up. The SoC is the least interesting and most commoditised part of the design.

5. **How much compute should the on-box agent get?** 4 GB runs the core and adapters; it does not run a useful local LLM. Options: agents off-box, a 16 GB SKU, or an optional accelerator. I recommend off-box agents for v1 and a high-memory SKU later. This is a judgement, not a sourced hardware limit.

6. **What is the certification budget and volume?** None of the pages read publishes a certification price; Thread points members to its fee table [30]. Options: certify a radio-less base first, or certify the full radio box. I recommend the radio-less base plus certified dongles if volume is uncertain, and a full radio box once volume justifies the per-SKU passes.

7. **Is Totem One a product or a reference design?** The repo calls it an open idea. Options: a product, a reference design, or both. I recommend both: publish the reference design, including the BOM and antenna layout, and certify one SKU so there is a known-good build.

## Sources

1. https://www.home-assistant.io/green/
2. https://www.home-assistant.io/yellow/
3. https://www.home-assistant.io/connect/zbt-2
4. https://www.home-assistant.io/connect/zwa-2
5. https://www.home-assistant.io/integrations/matter/
6. https://www.home-assistant.io/integrations/thread/
7. https://homey.app/en-us/homey-pro/
8. https://hubitat.com/home-automation/hubitat-hubs
9. https://hubitat.com/press
10. https://hubitat.com/products/7194323058731
11. https://community.hubitat.com/t/new-hubitat-elevation-model-c-8-released/113392
12. https://www.aqara.com/us/product/hub-m3-specs/
13. https://us.aqara.com/products/hub-m3
14. https://www.samsung.com/us/business/mobile-accessories/smartthings-station-black-sku-ep-p9500cbegus/
15. https://news.samsung.com/sg/samsung-unveils-smartthings-station-at-ces-2023-making-smarter-homes-accessible-for-all
16. https://www.theverge.com/2023/1/4/23538723/samsung-smartthings-station-price-matter-thread-release-date
17. https://www.bestbuy.com/product/samsung-smartthings-station-with-power-adapter-black/J3ZYG2SXPQ
18. https://www.alldatasheet.com/datasheet-pdf/pdf/1572535/SILABS/EFR32MG24.html
19. https://www.nordicsemi.com/Products/nRF52840
20. https://www.nordicsemi.com/Products/nRF5340
21. https://www.ti.com/product/CC2652R
22. https://www.ti.com/product/CC2652P
23. https://www.fanstel.com/buy/bt840f-v1-nrf52840-bluetooth-5-thread-zigbee-module-3dktk-75dt4
24. https://csa-iot.org/newsroom/matter-1-5-introduces-cameras-closures-and-enhanced-energy-management-capabilities/
25. https://csa-iot.org/newsroom/matter-1-5-1-enhancing-camera-performance-and-expanding-device-flexibility/
26. https://csa-iot.org/all-solutions/zigbee/
27. https://csa-iot.org/certification/
28. https://csa-iot.org/certification/why-certify/
29. https://threadgroup.org/newsroom/blog/thread-14-paves-the-path-for-smart-devices-to-work-together-regardless-of-their-ecosystem-or-manufacturer
30. https://www.threadgroup.org/Certification
31. https://z-wavealliance.org/z-wave-long-range/
32. https://z-wavealliance.org/certification-overview/
33. https://www.wi-fi.org/certification
34. https://www.bluetooth.com/develop-with-bluetooth/qualification-listing/
35. https://www.ecfr.gov/current/title-47/section-15.201
36. https://www.ecfr.gov/current/title-47/section-15.212
37. https://single-market-economy.ec.europa.eu/sectors/electrical-and-electronic-engineering-industries-eei/radio-equipment-directive-red_en
38. https://www.threadgroup.org/What-is-Thread/Thread-Specification
39. https://csa-iot.org/all-solutions/matter/
40. https://hubitat.com/products/8057412780075
