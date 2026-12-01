# Totem

Research for a home automation and "connect anything" platform written in Rust. Everything is a plugin.

Totem is an early design study, not working software yet. The idea:

- A small Rust core that is just an event stream, a graph of things, and a plugin supervisor.
- Every provider, protocol, adapter, storage backend, auth method, automation engine and API surface is a plugin. Built-ins are plugins that ship in the box.
- One general model covers a light bulb, a Zigbee stick, a car, a phone, a calendar, a bank feed, a 3D printer, a weather service, an LLM, a robot and a person.
- It is agent-first: MCP, a CLI and Code Mode scripting are generated from the same schema as the core API, so clients and dashboards are built on top.
- A bridge plugin brings in what Home Assistant already supports.

Start with [PRINCIPLES.md](PRINCIPLES.md), then [RULES.md](RULES.md) for how anything gets added. Agents: read [AGENTS.md](AGENTS.md).

## Research

| Document | What it is |
| --- | --- |
| [research/BRIEF.md](research/BRIEF.md) | The prompt every researcher was given |
| [research/opus/architecture.md](research/opus/architecture.md) | Architecture proposal from Claude Opus 5.5, with 10 diagrams in [research/opus/diagrams](research/opus/diagrams) |
| [research/neon/architecture.md](research/neon/architecture.md) | Architecture proposal from Gemini 4 Neon, with 7 diagrams in [research/neon/diagrams](research/neon/diagrams) |
| [research/swarm/architecture.md](research/swarm/architecture.md) | Hardened Adapters & Flows architecture synthesis (DeepSeek + Fable 5.2 + Gemini 4 Neon swarm), with 10 diagrams in [research/swarm/diagrams](research/swarm/diagrams) |
| [research/swarm/security-model.md](research/swarm/security-model.md) | Red-team-hardened security model & 6-gate review-free trust pipeline, with 5 diagrams in [research/swarm/diagrams](research/swarm/diagrams) |
| [research/swarm/mind-meld.md](research/swarm/mind-meld.md) | Cross-proposal convergence, Principles 1–12 scorecard, and Top 5 Mind-Meld Decisions across Opus, Neon, and Swarm, with 2 diagrams in [research/swarm/diagrams](research/swarm/diagrams) |

The proposals were written independently from the same brief, so they disagree in places. Their working names have been changed to Totem.

Topic research lives in [research/topics/](research/topics/).

## Status

Research only. Nothing here is a commitment to a design.
