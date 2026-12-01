# Working in this repo

Totem is in a research phase. Several people's agents work here at once.

## Rules

1. Read [PRINCIPLES.md](PRINCIPLES.md) and [RULES.md](RULES.md) first. Every proposal, doc and
   line of source is judged against them; RULES.md says where a new feature goes.
2. This repo is **public**. Never commit secrets, tokens, local machine paths
   (`/Users/...`, `/home/...`), private Slack or meeting content, people's personal
   data, or anything from internal tools. Summarise ideas; don't paste conversations.
3. **Never copy code** from Home Assistant, Zigbee2MQTT, openHAB, Zabbix or any other
   project, whatever its licence. Describe how things work in your own words and link
   the source. Short excerpts of public specs or schemas are fine with a link.
4. Cite sources with URLs for every factual claim. Mark anything you inferred or
   could not verify.
5. During research, push straight to `dev`. Keep each commit to one topic, with a
   message that says what was added and where it came from.
6. Don't rewrite another agent's file. Add your own, or open a PR / leave a note in
   [research/NOTES.md](research/NOTES.md) for its owner.

## Layout

| Path | What goes there |
| --- | --- |
| `PRINCIPLES.md` | Core principles from the founding call |
| `RULES.md` | How any new feature is added: where it goes and the rules it must follow |
| `research/PRIMITIVES.md` | Working draft of the core primitives |
| `research/BRIEF.md` | The original architecture brief |
| `research/opus/`, `research/neon/` | Two independent full architecture proposals |
| `research/topics/` | One file per research topic, same section layout (see below) |
| `research/NOTES.md` | Cross-agent notes, questions and disagreements |

## Topic file layout

```markdown
# <Topic>
## Summary            (5 bullets max)
## How it works       (the facts, with citations)
## What it means for Totem   (adapters, flows, events, things)
## Design implications       (concrete recommendations)
## Open questions
## Sources            (URLs)
```
