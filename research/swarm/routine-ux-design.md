# Routine editor redesign: natural language as accelerator, editable sentence-cards as source of truth

- **Date:** 2026-12-02
- **Status:** research + design proposal. Nothing here is decided until the founders sign a decision
  record (`RULES.md`, "Decision records"). No code was changed; this file is the only artefact.
- **Scope:** `apps/totem-ui` (the Routines workspace) and what it needs from `crates/totem-adapter-flow`,
  `crates/totem-core` and the adapters around them.
- **Method:** seven parallel research tracks (two read-only code audits, four web-research tracks, one
  repo-constraints digest), then independent re-verification of every load-bearing URL and of every
  code claim quoted below. Verification log in Appendix B.
- **Privacy:** no personal data, no local machine paths, no private conversations. Room and thing names
  used in mockups are the repo's own preview fixtures.
- **Line numbers:** verified against the working tree during this pass. Another agent was editing
  `apps/totem-ui` at the same time, so **treat the identifiers as authoritative** and re-confirm any line
  number before quoting it. Nothing under `crates/` changed during the pass.

---

## 1. Executive summary

1. **The pill stack is a symptom, not the problem.** Today's builder can only express one trigger, one
   boolean predicate and one action (`apps/totem-ui/src/state.rs:286`, `:3043`), while the engine already
   supports 15 predicate operators, transforms, multi-step scripts, four execution modes and up to 64
   actions. The UI is not dense; it is *under-powered and mis-shaped*.
2. **Two defects must be fixed before any redesign ships.** (a) Editing a routine that came from the hub
   **destroys it**: hub flows arrive with `spec: None` (`state.rs:2481`), so the editor loads defaults and
   saves a freshly synthesised spec. (b) "Rooms" are whatever path segment precedes a leaf, so adapter
   namespaces surface as rooms — `/weather/forecast` renders a room called **Weather**
   (`state.rs:932`, `:3409`; `crates/totem-adapter-weather/src/host.rs:86`).
3. **Hardcoded light groups are dead ends.** `HOUSEHOLD_LIGHTS = ["Exterior Lights", "Garage Lights"]`
   (`view/routines.rs:26`) match no Thing, so `resolve_action` returns `None` (`state.rs:2945`), the save
   degrades to "local only", and dry-run refuses to run.
4. **The evidence points at one shape:** an **editable sentence card** (WHEN / ONLY IF / THEN) whose tokens
   are real pickers, with a **natural-language bar above it that writes into the same card and shows a
   per-item diff**. Every shipping product that pairs NL with a structured editor does it this way
   (Zapier Copilot, Make's Maia, n8n Assistant, Figma's agent); the ones that made NL the product
   retired it and kept the structured artefact.
5. **The single best-evidenced feature is counterfactual replay.** Zhang et al. (IMWUT 2022, 30
   participants, 84 hours) found people usually cannot fix buggy rules without support, and that marking
   past moments "should / should not have happened" plus a *"what would have happened if this patch were
   applied"* view is what works. Totem's core is an event stream and `simulate()` is a pure function over
   caller-supplied events — so this is cheap for us and impossible for the surveyed incumbents.
6. **Safety must be visible, rare and honest.** `SafetyClass::Critical` exists in the core
   (`crates/totem-core/src/schema.rs:232`) and the UI never reads it (`state.rs:919` has no callers);
   the "Asks for your approval before unlocking" note is a hardcoded string
   (`view/routines.rs:536`, `:556`). Meanwhile warning-habituation research shows a badge that fires on
   every save gets trained away — so the design uses *fewer, rarer, more specific* prompts plus undo.
7. **The non-AI path is a release gate, not a fallback.** With the agent adapter uninstalled, every
   capability must still be reachable; the deterministic sentence parser runs first and the agent is
   fallback (Home Assistant's sentence triggers do exactly this, checked before any LLM).
8. **A proposal must be an object, never a chat message.** Notion's suggested edits and n8n's workflow
   reviews are the two best shipping models: an id, a status, a pinned base version, a before/after diff,
   enumerated accept/reject actions, a stated scope of what the approval does *not* cover, and staleness
   that fails closed.
9. **Trust is bounded, not promised.** Google Home and IFTTT both ship "for convenience only, not safety
   or security-critical". Totem can do better because authority is a grant, history is an event stream and
   a dry run holds no permission to act — but only if the editor *shows* blast radius, approval and
   provenance instead of asserting them.
10. **What we could not verify is stated as such.** No peer-reviewed comparison of a sentence/Mad-Libs UI
    against a form for automation authoring exists; treat sentence-vs-form as an open question Totem
    should test itself, measuring routine correctness rather than completion rate.

---

## 2. Core UX thesis

> **Natural language is an accelerator. The editable sentence-card is the source of truth.**
> The card is a *view over a flow spec*, never a second model. Anything the sentence can say, the
> pickers can say; anything the assistant can propose, a person can author by hand; anything the
> assistant proposes is shown as a diff against a pinned version and is rejected by default.

Five rules, each with the evidence that forces it:

| # | Rule | Why (evidence) |
| --- | --- | --- |
| 1 | **The card is the artefact; NL writes into it.** No chat sidebar, no canvas, no second authoring model. | n8n: "The result is a normal n8n workflow… open it, inspect it, edit it, test it"; Make: output "fully visible in Make's visual Scenario Builder"; Zapier retired AI Actions and NLA while the Zap survived; Kazemitabaar et al. (UIST 2024) found editable structured plans beat chat for steering and verification. |
| 2 | **A proposal is an object with a diff and a lifecycle.** Never mutate while presenting a review. | Notion suggested edits (pending status, before/after diff, accept/reject); n8n reviews (pinned version, publish blocked until approved). Cursor's forums document the failure: edits land on disk while the UI still shows Keep/Undo, and per-change review collapsed into one "+1181 −413" blob. |
| 3 | **Deterministic first, agent second.** A local grammar parser handles the sentence; the agent is a fallback, and its output is the same structured object. | Home Assistant checks user sentence triggers before the conversation agent and prefers local handling; n8n keeps the agent as "one step inside of a workflow"; `RULES.md` rule 4 already forbids `private` schemas reaching an LLM without a grant. |
| 4 | **Show the prediction; never act to prove it.** Every routine can be tested against a sample event or real history with zero actuation, and the editor shows its own prediction so a person can disagree with it. | Brackenbury et al. (CHI 2019): the dominant failure is *misprediction*, not mis-specification. Zhang et al. (IMWUT 2022): counterfactual replay is what makes repair possible. Ko & Myers' Whyline: "why didn't" questions dominate. Home Assistant's only faithful end-to-end test fires *every* rule listening to that state — the hazard we design against. |
| 5 | **Bound the authority; make it visible.** Critical schemas get a badge, approval binds to an exact payload, preconditions are re-checked at fire time, and every run is undoable and attributable. | Anderson et al.: attention to a repeated warning drops after the second exposure and accuracy in rejecting risky prompts fell 87% → 55% for static warnings; MCP: "there SHOULD always be a human in the loop with the ability to deny tool invocations"; Terraform `plan` is speculative and applies nothing; Palekar et al. and IoTGuard show rules fail as *chains*; UL 325 puts the warning at the device, not in the app. |

**The acceptance test that keeps us honest:** uninstall the agent adapter. Every routine capability —
triggers, conditions, waits, multi-step, modes, dry run, approval, undo — must remain reachable, and no
screen may say "ask the assistant". If a feature only exists behind the NL bar, it does not ship.

---

## 3. Evidence: what works, what fails

### 3.1 Comparative breakdown (mechanism level, not vibes)

| Product | Authoring model | Conditions | Test / preview | Where it breaks |
| --- | --- | --- | --- | --- |
| **Apple Home** | Wizard: pick a trigger, then scenes/accessories | Time + people only in the Home app; richer state conditions need "Convert To Shortcut" (third-party sources; unverified against Apple docs) | **"Test This Automation"** | Needs a home hub; choosing a non-home location removes other invited users from the automation |
| **Apple Shortcuts** | Vertical action stack with inline parameter tokens | If / Otherwise If, Choose from Menu, filters | Run button, undo/redo, **Quick Look probe** between steps | Type mismatches; automation shortcuts are per-device and sync to other devices *disabled* |
| **Home Assistant** | Visual card list *over YAML*; both editable | Full condition set incl. templates | Test condition, run action(s), simulated trigger, traces | YAML leaks into the default path; entity naming; 5 traces; simulated trigger is a global side effect; 2025.9 sidebar redesign needed a partial revert |
| **IFTTT** | "If This / Then That" sentence with ingredient placeholders | **None in the UI** — filter is JavaScript on a paid tier | None found (inferred from absence) | Conditions require code; activity feed capped at 100 items over a few days |
| **Google Home** | Starters / conditions / actions, plus a YAML script editor | Presence, time, days, device state | "Validate" (syntax only); logs web-only | Script editor requires YAML; reverting to the old editor leaves new-editor automations **uneditable**; "for convenience only, not safety or security-critical" |
| **SmartThings** | IF / THEN with an All / Any toggle | Multiple IF conditions | **"Test routine actions"** | One-shot routines "disappear after it has been triggered"; offline devices are still selectable |
| **Hubitat** | Rule Machine (deep) *plus* deliberately simpler apps | Full | Rule actions runnable via API | Vendor docs: Rule Machine "can be somewhat complex for new users" — the interesting part is the *tiering* |

Sources: [Apple 102313](https://support.apple.com/en-us/102313), [Shortcuts: action connections](https://support.apple.com/guide/shortcuts/action-connections-apda850ab0e1/ios), [Shortcuts: test your actions](https://support.apple.com/guide/shortcuts/test-your-actions-apda75604f37/ios), [HA automation editors](https://www.home-assistant.io/docs/automation/editor/), [HA testing automations](https://www.home-assistant.io/docs/automation/testing/), [IFTTT glossary](https://help.ifttt.ai/hc/en-us/articles/4411016949403-Glossary), [Google Home automations](https://support.google.com/googlehome/answer/16214649?hl=en), [Google script editor](https://support.google.com/googlehome/answer/13323253?hl=en), [SmartThings routines](https://support.smartthings.com/hc/en-gb/articles/360051931952-Routines-in-SmartThings), [Samsung: test routine actions](https://www.samsung.com/us/support/answer/ANS10002640/), [Hubitat Rule Machine](https://docs2.hubitat.com/en/apps/rule-machine).

### 3.2 Failure modes we are designing against

1. **The config language leaks into the default path.** Home Assistant: "The visual editor has no field for
   this option, so you add it in YAML" (trace retention), YAML automations without an `id` cannot be
   edited or traced, and a maintainer answering a feature request wrote "Switch the Automation Editor to
   YAML mode and type it in". Google requires you to "Understand the basics of YAML" before scripting.
   → *Totem: the text form is a projection you may inspect; every option is reachable in the card.*
   ([HA testing](https://www.home-assistant.io/docs/automation/testing/), [HA troubleshooting](https://www.home-assistant.io/docs/automation/troubleshooting/), [HA community thread](https://community.home-assistant.io/t/parallel-actions-to-run-blocks-of-actions/431488), [Google script editor](https://support.google.com/googlehome/answer/13323253?hl=en))
2. **Names without context destroy trust.** `frontend#11870`: "if I have more than one area, I can't
   realise where this door, window or sensor is located". HA's own 2025.11 post: "Wait, which ceiling
   light is this?" and "you had no idea how many entities you were actually affecting".
   → *Totem: every picker row shows parent path + accepted schemas, and the card states how many things
   a target covers.* ([frontend#11870](https://github.com/home-assistant/frontend/issues/11870), [HA 2025.11](https://www.home-assistant.io/blog/2025/11/05/release-202511))
3. **Trigger vs condition confusion is real and observable.** A newcomer thread ends with "what you posted
   is not what you set out to do"; HA's roadmap admits the editor "feels like it has progressed at two
   different speeds; our actions are easy to use, but our triggers and conditions are not".
   → *Totem: WHEN and ONLY IF are visually distinct clauses with distinct icons and distinct wording.*
   ([thread](https://community.home-assistant.io/t/newbie-my-confusion-with-automations-dealing-entities-state-and-devices-in-the-gui/883643), [Roadmap 2024 H2](https://www.home-assistant.io/blog/2024/11/15/roadmap-2024h2/))
4. **Testing is the trust gap, and the incumbent's test is dangerous.** HA: "Simulating a state change or
   firing an event starts every automation with a trigger that reacts to it", and "Home Assistant keeps
   the last 5 traces of each automation". Apple and Samsung ship a preview button; we can ship a preview
   that cannot act at all. ([HA testing](https://www.home-assistant.io/docs/automation/testing/))
5. **No undo.** HA shipped undo/redo in 2025.10 after "the only way to revert some unsaved changes made to
   an automation was to close it and start over again", and restored an overflow menu "Due to popular
   demand" because testing actions had become harder to reach. → *Undo ships in the first PR.*
   ([HA 2025.10](https://www.home-assistant.io/blog/2025/10/01/release-202510/))
6. **AI apply semantics.** Edits applied while a review is still on screen; per-change review collapsing
   into one blob; chat that answers but cannot act; silent acceptance of unreviewed output; previews that
   do not show what changed; approvals that read as covering more than they do. → *Proposal object,
   per-item accept/reject, stated scope, stale-fails-closed.*
   ([Cursor forum: apply before accept](https://forum.cursor.com/t/why-does-cursor-apply-diffs-immediately-before-the-user-accepts-them/145070), [Cursor forum: per-change apply](https://forum.cursor.com/t/bring-back-per-change-apply-inline-diff-review-you-re-throwing-away-your-best-ux-advantage/160856), [n8n reviews](https://docs.n8n.io/build/manage-workflows/workflow-reviews), [Notion suggested edits](https://www.notion.com/help/suggested-edits), [SemanticCommit (arXiv 2504.09283)](https://arxiv.org/html/2504.09283))
7. **Confirmation fatigue.** Attention to a repeated warning drops after the second exposure; in a
   three-week field experiment, accuracy at rejecting risky prompts fell 87% → 55% for static warnings
   versus 87% → 76% for polymorphic ones. → *Fewer, rarer, more specific prompts; undo instead of
   confirm wherever the action is reversible.* ([Anderson et al., CHI 2015](https://neurosecurity.net/media/Anderson_et_al._CHI_2015.pdf), [Anderson et al., JMIS 2016](https://neurosecurity.net/media/JMIS_Anderson_et_al_2016.pdf), [NN/g: confirmation dialogs](https://www.nngroup.com/articles/confirmation-dialog/))
8. **Automations fail as chains, not rules.** Palekar et al. found no commercial interface prevents all
   nine end-user error classes; IoTGuard blocked unsafe states in roughly one in six apps; SafeChain shows
   benign rules composing into "door unlocked while cameras off". → *The editor needs cross-routine
   conflict detection, and the dry run should be able to say "another routine also wants this thing".*
   ([Palekar et al.](https://www.ieee-security.org/TC/SPW2019/SafeThings/papers/AnalysisoftheSusceptibilityofSmartHomeProgrammingI.pdf), [IoTGuard](https://www.ndss-symposium.org/ndss-paper/iotguard-dynamic-enforcement-of-security-and-safety-policy-in-commodity-iot/), [SafeChain](https://www.csie.ntu.edu.tw/~hchsiao/pub/2019_IEEE_TIFS_early_access.pdf))
9. **Logs that record state changes instead of requests are useless.** In two real incident reports the
   log looked identical whether the door was opened by a handset, a wall switch, a cloud integration or
   an unknown cause. Nobody reads history unprompted (76.9% of voice-assistant users never reviewed
   theirs). → *Provenance is a first-class field; push exceptions rather than expecting dashboard visits;
   index by thing and time with a backward trace.* ([NIST IR 8330](https://nvlpubs.nist.gov/nistpubs/ir/2020/NIST.IR.8330.pdf), [NDSS USEC 2024](https://www.ndss-symposium.org/wp-content/uploads/usec2024-39-paper.pdf), [Explaining Automations in IoT Settings](https://iris.cnr.it/bitstream/20.500.14243/554530/1/Explaining_Automations_in_IoT_Settings.pdf), [incident report](https://github.com/ratgdo/esphome-ratgdo/issues/215))
10. **The approval dialog is not the safety mechanism.** UL 325 requires entrapment protection, a manual
    release and — because an app can close a door remotely — warning at the device. → *Totem being
    unavailable must never stop a person opening a door by hand.* ([ULSE on UL 325](https://ulse.org/news/standards-and-engagement-standards-matter-automatic-garage-door-standards-helping-keep/))

### 3.3 HCI findings that decide the design

| Finding | Citation | Design consequence |
| --- | --- | --- |
| The dominant failure mode is **misprediction**, not mis-specification (10 bug classes; 153 participants) | Brackenbury et al., CHI 2019 — [PDF](https://par.nsf.gov/servlets/purl/10106413) | The editor shows its own prediction ("would send X") and invites disagreement |
| Without support people usually **cannot fix** buggy rules; marking past moments plus a *"what would have happened if this patch were applied"* view is what works (30 participants, 84 h) | Zhang et al., IMWUT 2022 — [PDF](https://par.nsf.gov/servlets/purl/10387467) | Counterfactual replay over stored events is a first-class editor feature, not a debug tool |
| State-vs-event triggers and instantaneous/extended/sustained actions must be **distinct in the notation** | Huang & Cakmak, UbiComp 2015 — [page](https://hcrlab.cs.washington.edu/publications/huang2015ubicomp/) | "as soon as" for events, "while" for sustained states, "for 5 minutes" as its own token; WHEN and ONLY IF never look alike |
| Word choice changes mental models: "as soon as" / "while" are unambiguous, "if" / "when" are not; element order helps | [arXiv:2310.06509](https://arxiv.org/abs/2310.06509) | Lexicon fixed in the component, not left to the author |
| ECA is the right shape, and guidelines warn against natural-language rule *creation*; handle time separately; single taps over drag-and-drop | De Russis & Corno, HomeRules, CHI 2015 EA — [record](https://iris.polito.it/handle/11583/2588215) | Structured sentence, not free prose; a dedicated time control; no drag-and-drop requirement |
| "Why did / why didn't" questions dominate, and answering them by pointing at an outcome roughly tripled success and doubled speed vs breakpoints | Ko & Myers, ICSE 2008 / CHI 2009 — [ICSE](https://doi.org/10.1145/1368088.1368130), [CHI](https://doi.org/10.1145/1518701.1518942) | Every dry-run row and every timeline entry answers "why", from the `caused_by` chain |
| People **do not self-calibrate** reliance on an algorithm under any presentation condition; what matters is their model of the agent's *error boundary* | Green & Chen, CSCW 2019 — [DOI](https://doi.org/10.1145/3359152); Bansal et al., HCOMP 2019 — [DOI](https://doi.org/10.1609/hcomp.v7i1.5285) | Supply calibration: per-routine reliability, few named failure modes, undo |
| Editable structured plans beat chat for steering and verification | Kazemitabaar et al., UIST 2024 — [DOI](https://doi.org/10.1145/3654777.3676345) | Proposal = editable plan with visible assumptions |
| The abstraction primes the mental model: a device list yields device control, data/agent framings yield automation; "why" never appeared in agent responses | Clark, Newman & Dutta, IMWUT 2017 — [DOI](https://doi.org/10.1145/3132031) | Frame the editor around events and requests, not devices |
| Transparency features gave no agency benefit; people used them to *verify* automations worked and rely on household norms | Zeng & Roesner, USENIX Security 2019 — [page](https://www.usenix.org/conference/usenixsecurity19/presentation/zeng) | Verify-first affordances; household visibility ("who else can see this") |
| Budget about **four** chunks in view, not seven | Cowan, BBS 2001 — [DOI](https://doi.org/10.1017/S0140525X01003922) | One trigger, one condition group, one action group visible by default |
| At most **two** disclosure levels; keep interdependent controls on one screen; do not use wizards | Nielsen, NN/g 2006 — [article](https://www.nngroup.com/articles/progressive-disclosure/) | "+ Only if…", "+ then wait…", "Advanced" are one level deep, never a wizard |
| Novices make fewer mistakes stating **properties** than rules; but people often disagree that a flagged anti-pattern is bad | AutoTap, ICSE 2019 — [DOI](https://doi.org/10.1109/ICSE.2019.00043); McCall et al., SOUPS 2023 — [page](https://www.usenix.org/conference/soups2023/presentation/mccall) | An invariants layer above routines is worth building; warnings must be phrased as consequences and be dismissible |
| Direct manipulation and liveness: immediate feedback, visible state, no hidden modes | Shneiderman 1983 — [DOI](https://doi.org/10.1109/MC.1983.1654471); Victor, *Inventing on Principle* — [page](https://worrydream.com/InventingOnPrinciple/); Victor, *Learnable Programming* — [page](https://worrydream.com/LearnableProgramming/) | Every edit updates the sentence, the prediction and the authority summary in the same frame |

### 3.4 How NL and a structured editor are paired in shipping products

- **Consensus:** NL writes into the product's own editor, then you review the editor. Zapier Copilot,
  Make's Maia ("fully visible in Make's visual Scenario Builder. Every module, route, and connection is
  transparent and editable"), n8n Assistant ("The result is a normal n8n workflow"), Figma's agent
  ("stays editable, so you can fine-tune by hand"). ([Zapier](https://help.zapier.com/hc/en-us/articles/45327353705997-Best-practices-for-using-Zapier-Copilot), [Make](https://www.make.com/maia), [n8n](https://docs.n8n.io/build/ways-of-building-workflows/n8n-assistant), [Figma](https://www.figma.com/solutions/prompt-to-edit/))
- **Best proposal model:** Notion suggested edits + n8n workflow reviews — pending status, pinned version,
  before/after diff, enumerated accept/reject, and n8n's unusually honest scope statement: "A review
  covers the contents of one workflow: its nodes and connections… A review doesn't cover the resources
  the workflow depends on." ([Notion](https://www.notion.com/help/suggested-edits), [n8n](https://docs.n8n.io/build/manage-workflows/workflow-reviews))
- **Approval must bind to an inspectable payload.** Raycast's card says "The description is AI-generated,
  so check it before you allow" and offers *Show Command* for the exact operation. MCP: a human "with the
  ability to deny tool invocations", clear indicators when tools are invoked, confirmation prompts.
  ([Raycast](https://manual.raycast.com/ai/ai-extensions), [MCP tools](https://modelcontextprotocol.io/specification/2025-06-18/server/tools))
- **Plan-before-commit works and is honest about staleness.** Terraform: without `-out` you get "a
  speculative plan, which is a description of the effect of the plan but without any intent to actually
  apply it". Claude Code plan mode: "Claude Code blocks edits until you approve a plan."
  ([Terraform](https://developer.hashicorp.com/terraform/cli/commands/plan), [Claude Code](https://code.claude.com/docs/en/permission-modes))
- **Keeping AI optional ships five ways:** per-feature "optional" labels ([Zapier](https://help.zapier.com/hc/en-us/articles/26583719914381-Use-of-AI-within-Zapier));
  an org-level off switch ([Make](https://help.make.com/introduction-to-maia-by-make)); a deterministic
  path that wins ties ([HA sentence triggers](https://www.home-assistant.io/triggers/conversation/));
  user-picked autonomy levels ([Notion](https://www.notion.com/help/choose-how-notion-agent-asks-for-your-approval));
  and the output always being a normal hand-editable artefact.
- **Counter-example worth remembering:** NL-as-action-layer products get retired. Zapier's AI Actions and
  NLA are gone; the Zap remains. ([Zapier help](https://help.zapier.com/hc/en-us/articles/21076527967117-Boost-your-productivity-with-OpenAI-GPTs-and-Zapier))

### 3.5 Trust, safety and reversibility

- **Fewer, rarer, more specific prompts plus undo.** NN/g's confirmation guidance, Gmail's unsend, and
  the habituation literature all converge on "act, then offer undo" for reversible actions and "show the
  plan, then commit" for irreversible ones. ([NN/g](https://www.nngroup.com/articles/confirmation-dialog/), [Gmail](https://support.google.com/mail/answer/2819488))
- **Approval is not exactly-once.** The OpenAI Agents SDK binds approvals to server-owned pending items,
  fails closed on unparseable arguments, and warns that approval does not make an external side effect
  exactly-once (idempotency keys, reconcile rather than retry). Totem's request/confirmation model already
  has the right shape; the editor must not imply more. ([OpenAI Agents SDK](https://openai.github.io/openai-agents-python/human_in_the_loop/))
- **Previews go stale.** Re-read the world before committing and re-check permission at commit time.
  → fire-time precondition checks, revocation enforced at actuation, not at save.
- **Physical-safety anxiety is the top adoption barrier**, and smart-lock owners worry most about false
  negatives and about other residents not knowing a routine exists. ([UK survey, PLOS One 2020](https://journals.plos.org/plosone/article?id=10.1371/journal.pone.0231615), [smart-lock study, EuroS&P Workshops 2024](https://eurousec24.kau.se/pre-proceedings/92.pdf))
- **Regulatory language worth borrowing, scope uncertain.** EU AI Act Article 14 requires human oversight
  including the ability to "disregard, override or reverse" output and to interrupt to a safe state;
  Article 50 requires telling people they are interacting with an AI. Whether a home agent is in scope is
  genuinely uncertain (Article 2(10) excludes purely personal non-professional use; Annex III does not list
  home automation; Article 6(1b) makes systems whose failure endangers health and safety safety
  components — Annex I not verified). Adopt the vocabulary as design requirements regardless.
  ([Art. 14](https://artificialintelligenceact.eu/article/14/), [Art. 50](https://artificialintelligenceact.eu/article/50/), [Art. 2](https://artificialintelligenceact.eu/article/2/), [Art. 6](https://artificialintelligenceact.eu/article/6/))

### 3.6 Evidence gaps (stated honestly)

- No peer-reviewed controlled comparison of a sentence/Mad-Libs UI against a form for automation
  authoring was found. Closest: CAMP (magnetic-poetry sentence UI for the home, UbiComp 2004),
  Jeffries & Rosenberg (CHI 1986, form vs language), Celino & Re Calegari (IJHCS 2020, conversation vs
  form: same reliability, higher response quality, higher preference). **Treat sentence-vs-form as an
  open empirical question and measure routine correctness, not completion rate.**
- No study of confirmation fatigue *in home automation*; the transfer from browser and permission
  warnings is an inference.
- Apple HIG, Material and Fluent guidance could not be fetched (client-rendered / 404); NN/g is used
  instead. ACM DL returns 403 to automated fetches, so author-hosted or NSF-PAR copies are cited.
- "Shadow mode" for tool-calling agents was only found on low-provenance blogs; the verified analogues
  are Terraform's speculative plan, Claude Code plan mode and LangGraph interrupts.
- No vendor postmortem for a lock or garage-door automation failure was found; only community reports.

---

## 4. Audit of today's editor

### 4.1 What it renders

`apps/totem-ui/src/view/routines.rs` renders a list card beside a fixed 492 pt builder column
(`:208`). The builder is: name input, a **WHEN** card (four trigger-kind chips + one contextual control),
a decorative flow connector, a **THEN** card (four action-kind chips + one contextual control), a
plain-English preview strip and a footer. Sub-views are Scenes (capture-only) and Dry-run (a separate
tab). Every choice is the same `choice_chip` pill (`:732`), so triggers, rooms, targets and brightness
all look identical.

### 4.2 Confirmed defects

| # | Defect | Where | Consequence |
| --- | --- | --- | --- |
| 1 | **Editing a hub routine destroys it** | `state.rs:2481` sets `spec: None` for every hub flow; `Msg::EditRoutine` (`:1696`) falls back to `RoutineSpec::default()`; `Msg::SaveRoutine` (`:1791`) re-synthesises via `synthesise_flow_spec` (`:3043`) | Scripts, extra predicates, extra actions, delivery/execution mode, idempotency keys and `enabled: false` are silently dropped. No test covers it. **Fix first.** |
| 2 | **Namespaces appear as rooms** | `rooms()` (`state.rs:932`) = `parent_prefix(primary_path)`; `is_home_thing` (`:3409`) filters `INFRA_PREFIXES` (`:3419`), `INFRA_ROOMS` (`:3444`), and matches `UTILITY_PREFIXES` (`:3470`) / `DIAGNOSTIC_KEYWORDS` (`:3530`) against the **leaf**, not the room segment | `/weather/forecast` (weather adapter default prefix `/weather`, `crates/totem-adapter-weather/src/host.rs:86`; thing key `forecast`, `codec.rs:42`) renders a room called **Weather**. "Energy" is filtered only because its default prefix is `/adapters/energy` (`crates/totem-adapter-energy/src/lib.rs:60`) and is operator-configurable (inferred). "Simulated" has no path in this repo (unverified) but would appear by the same mechanism, e.g. a bridged area name. |
| 3 | **Hardcoded light groups** | `view/routines.rs:26`; fallbacks at `state.rs:310`, `:1684`, `:1760`-`:1772` | No Thing matches, so `resolve_action` → `None` (`:2945`), save degrades to local-only (`:1853`) and dry-run refuses (`:1639`). Also `light_target_names` (`view/routines.rs:614`) iterates all things without `is_home_thing`, so adapter things can be offered as light targets. |
| 4 | **Pill soup** | `view/routines.rs:427`, `:446`, `:594`, `:642`, `:661`, `:732` | Four trigger chips + room chips + four action chips + target chips + brightness chips, all identical pills, in one 492 pt column. No hierarchy, no context in names, no counts. |
| 5 | **No conditions, no multi-step, no waits, no modes** | `RoutineSpec` (`state.rs:286`) has 11 flat fields; `synthesise_flow_spec` (`:3043`) emits one route, one predicate, `identity`/`hold`, one `emit_request` | The engine's `FilterPredicate` (15 ops, `crates/totem-adapter-flow/src/spec.rs:198`), `TransformSpec` incl. `Script` (`:361`), `ScriptStep` (`script.rs:172`), `ExecutionMode` (`script.rs:80`) and `emit_actions: Vec` (`:455`, ≤64) are unreachable. |
| 6 | **Safety class is invisible and approval notes are fiction** | `SafetyClass` exists (`crates/totem-core/src/schema.rs:232`); `State::is_critical_schema` (`state.rs:919`) has **no callers**; notes are hardcoded strings (`view/routines.rs:536`, `:556`) | The UI claims "Asks for your approval before unlocking" without checking any grant or safety class. |
| 7 | **Dry-run is starved and hidden** | `MAX_DRY_RUN_EVENTS = 32` (`protocol.rs:44`) vs engine cap 2048 (`simulate.rs:55`); `unresolved_paths` always `[]`; `trigger_event_id`/`caused_by`/`trace_id`/`hop_count` dropped; separate tab | The "not mounted" tag can never appear, predicted actions cannot be traced back to their trigger event, no time window, no synthetic sample, no "would have run N times yesterday". |
| 8 | **Timezone lie** | `preview_sentence` (`state.rs:375`) shows 12-hour wall clock while the emitted predicate hardcodes UTC (`state.rs:2880`) | The sentence and the spec disagree. No day-of-week predicate exists at all. |
| 9 | **No NL, no proposal, no diff, no undo, no delete confirmation** | `RoutineBuilderState` (`state.rs:419`) holds only `open`, `editing_id`, `name`, `notify_text`, `spec` | Nothing to review, nothing to revert, nothing to compare. |
| 10 | **Names are not persisted** | `synthesise_flow_spec` emits no name; hub names are derived from ids | A rename is lost on the next `flow.list`. |
| 11 | **Fixed geometry** | 492 / 860 / 224 / 388 pt widths; window 1280×800, min 1080×640 | No narrow or wall-panel layout. |
| 12 | **Scenes are capture-only** | `view/routines_scenes.rs` | No entry preview, no rename, no delete; `SceneStore` is in-memory (cap 64) with no persistence. |

### 4.3 Engine capability the UI cannot reach

| Engine feature | Where | UI today |
| --- | --- | --- |
| 15 predicate operators incl. `Not` / `Any` / `All`, `OriginIs`, `EventKindIs`, comparisons | `spec.rs:198` | one `field_equals` or one `time_of_day` |
| `TimeOfDay` with end bound, timezone (`Utc`/`Local`/`FixedOffset`) and timestamp pointer | `spec.rs:236`-`:262` | single instant, UTC |
| Transforms: `Template`, `Map`, `Coalesce`, `Debounce`, `Hold`, `Pipeline`, `Script` | `spec.rs:361` | `identity` or `hold` |
| Script steps: `EmitRequest`, `EmitFact`, `Delay`, `WaitForEvent`, `Condition`, `Parallel`, `Retry` | `script.rs:172` | none |
| Execution modes: `Single`, `Restart`, `Queued{max_depth}`, `Parallel{max_concurrent}` | `script.rs:80` | `single` |
| Multiple actions, `EmitFact`, idempotency key templates, per-action deadlines | `spec.rs:419`, `:455` | one `emit_request`, fixed 5000 ms |
| Target by `ThingId`, schema families, reliable delivery | `crates/totem-core/src/route.rs`, `grant.rs` | `exact_path` / `path_glob`, exact schema, `latest` |
| `simulate()` over caller-supplied events, incl. synthetic samples | `simulate.rs:275` | 32-event client ring only |
| `SafetyClass::Critical` on schemas; grant-side `Ask` with a suspended request | `schema.rs:232`; `event.rs:375`; `grant.rs:881` | unused |

**Two structural constraints the redesign must respect:** a `FlowSpec` has exactly **one**
`trigger_route` (`spec.rs:459`), so "when A *or* B" is not expressible in one flow today; and a transform
may contain **at most one `Script`, which must be last** (`validate_script_placement`, `spec.rs:553`),
so waits and branches live in one script at the end of the transform.

---

## 5. The redesign

### 5.1 Information architecture

One screen, four zones, no tabs for the common path:

1. **Describe bar** (top): natural-language input, starter chips, and — when a proposal exists — the
   proposal review strip.
2. **Sentence card** (centre): WHEN / ONLY IF / THEN as clauses with inline token pickers; expanders for
   `+ Only if…`, `+ then wait…`, `+ add a step`, and one `Advanced` disclosure.
3. **Proof strip** (right or below): Test (sample event), Replay (real history), and the authority
   summary (what it may touch, whether it runs on its own, safety badges).
4. **Footer**: Undo / Redo, Cancel, Save (or Approve and save, for critical routines).

Scenes and the full timeline stay as separate workspaces; the dry run stops being a tab and becomes part
of the editor, because that is where the decision is made.

### 5.2 Breadboard

Legend: `[token ▾]` is a clickable inline chip; `⚠` marks a safety-class badge; `✓`/`→` are dry-run
verdicts and predicted requests.

**1. Routines list — sentences, not pills**
Every row reads as the routine's own sentence, with authority and last-run facts underneath.

```text
Routines                                    [+ New routine]  [Refresh]

  ● Evening wind-down                                       [on]
    When it's 30 min after sunset
    only if someone's home
    then dim Living Ceiling to 25%
    runs on its own · touches 1 thing · last ran 21:40 yesterday

  ● Lock up at night                                        [on]
    When it's 22:00
    then lock Front Lock   ⚠ safety-critical
    asks you first, every time · touches 1 thing · last ran 22:00 yesterday

  ○ Light the garage on motion                             [off]
    As soon as motion is detected in Garage
    then turn on Main Door to 80%
    paused · never run
```

**2. New routine — the NL bar is optional and the starters are concrete**
A person who never types a word can still finish in three taps.

```text
New routine                                              [Close]

  Describe a routine, or a change to this one…
  ────────────────────────────────────────────────────────  [Parse]
  Try:  [Lights on at sunset]  [Lock up at night]  [Motion → light]
        [Tell me when the door opens]  [Everything off when vacant]

  WHEN   [ choose what starts this ▾ ]
  THEN   [ choose what it does    ▾ ]
```

**3. Simple routine — one sentence card, real pickers**
Tokens carry context and counts; nothing is a bare name.

```text
Evening wind-down                            [Test] [Undo] [Save]

  WHEN   it's [30 min after sunset ▾]
  THEN   [dim ▾] [Living Ceiling ▾] to [25% ▾]

  ── picker, anchored to the token ──────────────────────────────
  Search things…                                       4 matches
  Kitchen ▸ Counter          switch
  Kitchen ▸ Pendants         switch · brightness
  Living  ▸ Ceiling          switch · brightness
  Studio  ▸ Desk Lamp        switch · brightness
  ───────────────────────────────────────────────────────────────
  "Living Ceiling" is 1 thing · 3 of 4 things here can dim
```

**4. Progressive disclosure — one level, never a wizard**
Conditions, waits and extra steps appear in place; interdependent controls stay on one screen.

```text
  WHEN     it's [30 min after sunset ▾]
  ONLY IF  [someone's home ▾]            [+ condition]
  THEN     [dim ▾] [Living Ceiling ▾] to [25% ▾]
           [+ then wait…]   [+ add a step]
  ▸ Advanced   if it's already running: [skip ▾] · delivery: [latest ▾]
```

**5. A proposal is an object — nothing changes until you accept**
Per-item accept/reject, a stated scope, and staleness that fails closed.

```text
Proposal · nothing has changed yet
From: "also turn off the kitchen lights, but not on weekends"

  1  + ONLY IF  day is not Sat or Sun                  [Accept] [Reject]
  2  + THEN     turn off Kitchen Pendants               [Accept] [Reject]
  3    THEN     dim Living Ceiling to 25%               (unchanged)

  This proposal does not change what this routine is allowed to do.
  It would touch 1 more thing (Kitchen Pendants) and needs no new permission.
  [Accept all]  [Reject all]        Why? ▸      Edited just now · goes stale if you edit
```

**6. Test and replay — the prediction, with zero actuation**
Sample event for the common case; real history for the counterfactual question.

```text
Test "Evening wind-down"                     nothing is sent to your home

  (•) Sample event    ( ) Last 24 hours    ( ) Pick a moment

  Sample: sun goes below the horizon at 17:42 today
  ✓ trigger     sun above horizon → false
  ✓ condition   someone's home → true
  → would send  brightness@1   Living Ceiling     level 25%
  → would send  switch@1       Kitchen Pendants   off
  0 real requests sent · 2 predicted · no permission to act was used

  Last 24 hours: would have run 1 time (yesterday 17:41) · 0 skipped
```

**7. Safety and approval — exact, rare, and honest about failure**
The preview binds to this routine and this payload, and says what it does *not* authorise.

```text
Lock up at night                                       [Test] [Save]

  WHEN   it's [22:00 ▾]
  THEN   [lock ▾] [Front Lock ▾]   ⚠ safety-critical

  Before this can run on its own, approve exactly this:
  ────────────────────────────────────────────────────────────────
  Routine      Lock up at night
  Will do      lock Front Lock              safety class: critical
  Will not     unlock anything · change other routines · widen permissions
  When         every day at 22:00, starting tonight
  If it fails  it does nothing; the lock still works by hand
  After a run  you can undo it from the timeline
  ────────────────────────────────────────────────────────────────
  [Approve and save]   [Save, but ask me each time]   [Cancel]
```

**8. The non-AI path — the parser is the front door, the agent is optional**

```text
  Describe a routine, or a change to this one…
  ────────────────────────────────────────────────────────  [Parse]
  Parsed on this device — no assistant is installed.   [What it understands]

  "turn the living room lights off at 11pm"
   ✓ WHEN   every day at 23:00
   ✓ THEN   turn off Living Ceiling
   ? "living room lights" matched 1 of 1 dimmable things   [change]
  [Apply to the card]   [Edit the sentence instead]
```

**9. After a run — provenance and undo, indexed by thing**

```text
Timeline · Front Lock
  22:00  locked                     by routine "Lock up at night"
         approved by you at 21:58 · permission: this routine only
         [Undo this]   [Why did this happen?]
```

### 5.3 Grammar of the sentence card

| Clause | Token types | Lexicon (fixed in the component) |
| --- | --- | --- |
| **WHEN** | event source (thing + schema), event qualifier, time token | "as soon as …" for events; "while …" for sustained states; "it's [time / sunset ± n]" for time |
| **ONLY IF** | state thing + field + comparator + value; presence; time window; "not" | one row per condition, with an explicit "all of / any of" switch once there are two or more |
| **THEN** | verb (derived from the target's accepted schemas), target thing or group, parameters | verb list comes from `schemas_accepted`, never from a hardcoded device taxonomy |
| **THEN WAIT / THEN IF / RETRY** | duration, event, condition, retry policy | only after the first step exists; renders as extra clause rows |
| **Advanced** | execution mode, delivery class, debounce, deadline | one disclosure level, closed by default |

Rules: at most four clause groups visible by default (Cowan); trigger and condition rows use different
icons and different verbs; time has its own control; every target row shows parent path, accepted schemas
and a count; no drag-and-drop is required anywhere.

### 5.4 The NL bar

1. **Deterministic parse first.** A local grammar maps the sentence to clause slots using discovered
   things, schemas and labels. Ambiguity becomes a question, not a guess ("'lights' matched 3 things —
   which?").
2. **Agent fallback, same output.** If a parser cannot resolve a phrase and an agent adapter is installed
   and granted, the agent returns the *same* structured proposal — never prose that mutates anything.
3. **Proposal object.** `{ id, base_revision, status, items[], scope, reason, created_at }` where each item
   is an add/remove/change against the pinned revision. Nothing is applied until accepted; a stale
   proposal (base revision changed) is rejectable but not acceptable.
4. **Autonomy dial, tied to grants.** Per routine: *ask* (default for anything that widens authority or
   touches a critical schema), *review* (propose, I accept per item), *auto* (only for reversible,
   non-critical, already-granted changes). Never a single global switch.
5. **Scope statement in the review UI.** Say what the proposal does *not* cover: permissions, other
   routines, storage, other people's presence.

### 5.5 Proof: test, replay, and the counterfactual question

- **Sample event.** Build one synthetic event from the trigger's schema (kind + annotations), label it
  `basis: synthetic`, and run `simulate()`. Show per-clause verdicts and every predicted request with a
  human target name. State plainly that no permission to act was used.
- **Replay.** Run the pinned revision against a stored window and report "would have run N times" plus a
  diff against what actually happened. If no storage adapter is installed, say "history is off" instead
  of guessing.
- **Patch replay.** After a proposal or an edit, re-run the same window and show *what would have happened
  if this patch were applied* — the single best-evidenced repair affordance in the literature.
- **Honesty limits.** `simulate()` models neither grants nor approvals (`simulate.rs` is deliberately
  pure). The panel must therefore show authority separately, and must never claim "this will be allowed".

### 5.6 Safety, approval and undo

- **Badge from data, not from strings.** A `⚠ safety-critical` badge appears when any action's schema is
  `SafetyClass::Critical`; the approval note is derived from the grant decision (`allow` / `ask` / `deny`),
  never hardcoded.
- **Approval binds to an exact payload** and is single-use; an unanswered ask expires and denies.
- **Fire-time re-check.** Preconditions are re-verified when the routine runs, and revocation takes effect
  at actuation. The editor says so.
- **Undo ladder with honest limits.** Undo last edit → revert to a named revision with a compare view →
  revert all. For a *run*, "undo" means emitting the inverse request under a grant check; where an action
  is irreversible the UI says so instead of offering a fake undo.
- **Provenance everywhere.** Each run records who or what asked, which grant authorised it, the approval
  decision and the fire-time check. The timeline is indexed by thing and time, with a backward trace.
- **Critical actuation never depends on Totem.** Say it in the approval card: the lock still works by hand.

---

## 6. Component and state blueprint for Rune (`apps/totem-ui`)

Rune already ships everything this design needs; nothing here requires a new UI primitive.
Available in `rune_kit` (verified in the pinned revision `bf76824`):
`overlays::{Popover, Tooltip, Placement, scrim, body_text, popover::{anchored, raised, fit_scroll}}`,
`overlays::{Combobox, ComboboxState, ComboboxOption, ComboboxEvent}`, `overlays::{Select, PopupList, Menu,
MenuItem, Dialog, HoverCard, Toast, ToastStack}`,
`controls::{SegmentedControl, RadioGroup, Slider, NumberField, TimeField, DateTimeField, Checkbox, Switch,
TextInput, TextArea, Field, Button, IconButton}`,
`containers::{Card, Badge, BadgeVariant, Divider, Collapsible, Accordion, List, Table}`,
`feedback::{Spinner, Progress, Loader}`, and `diff::{FileDiff, DiffOptions, DiffView, DiffState}`.
`markdown`/`mermaid`/`math` are feature-gated and `syntax` is off (`default-features = false`), so do not
plan on `CodeEditor` highlighting.

### 6.1 Files

| File | Responsibility |
| --- | --- |
| `view/routines.rs` (existing) | workspace shell, header, list rows; **stop** owning the builder body |
| `view/routines_sentence.rs` (new) | clause rows, token chips, expanders, advanced disclosure |
| `view/routines_tokens.rs` (new) | token chip + anchored `Popover`/`Combobox` pickers, counts, safety badges |
| `view/routines_proposal.rs` (new) | proposal strip, per-item accept/reject, scope line, staleness |
| `view/routines_proof.rs` (new) | test / replay panel, predicted actions, "why" rows |
| `view/routines_trust.rs` (new) | authority summary, approval card, undo ladder, provenance row |
| `view/routines_dryrun.rs` (existing) | keep the report renderers; they are reused inside the proof panel |
| `state.rs` (existing) | `RoutineDraft`, clause model, proposal state, undo stack, proof state |
| `protocol.rs` (existing) | wire structs for proposal / sample-event / revision payloads |

### 6.2 State

```rust
/// A lossless, editable view over one FlowSpec. Never a second source of truth:
/// `to_spec` / `from_spec` must round-trip every field the engine supports.
pub struct RoutineDraft {
    pub base_revision: Option<String>,   // pinned version this draft started from
    pub name: String,
    pub clauses: Clauses,
    pub advanced: Advanced,
    pub dirty: bool,
    pub undo: Vec<Snapshot>,             // bounded; snapshot = clauses + advanced + name
    pub redo: Vec<Snapshot>,
    pub proposal: Option<Proposal>,
    pub proof: ProofState,
}

pub struct Clauses {
    pub trigger: TriggerClause,          // exactly one today (FlowSpec has one trigger_route)
    pub conditions: Vec<ConditionClause>,// "only if"; all_of / any_of once len > 1
    pub steps: Vec<StepClause>,          // "then", "then wait", "then if", "retry"
}

pub enum StepClause {
    Request { verb: Verb, target: TargetRef, params: Params },  // -> emit_actions / script step
    Wait { duration_ms: u64 },                                 // -> ScriptStep::Delay
    WaitFor { thing: ThingRef, schema: SchemaRef },            // -> ScriptStep::WaitForEvent
    If { predicate: Predicate, then: Vec<StepClause> },         // -> ScriptStep::Condition
    Retry { attempts: u8, step: Box<StepClause> },              // -> ScriptStep::Retry
}

pub struct TargetRef { pub thing_id: Option<ThingId>, pub path: Path, pub label: String,
                       pub covers: usize, pub safety: SafetyClass }

pub struct Proposal {
    pub id: String, pub base_revision: String, pub status: ProposalStatus,
    pub items: Vec<ProposalItem>,        // Add | Remove | Change { path, before, after }
    pub scope: ProposalScope,            // what it does NOT cover
    pub reason: Option<String>, pub source: ProposalSource, // Parser | Agent { model, turn_id }
}

pub struct ProofState {
    pub basis: ProofBasis,               // Sample | Window { from, to } | Moment(ts)
    pub running: bool,
    pub report: Option<DryRunReport>,    // reuse existing struct
    pub authority: AuthoritySummary,     // per-action grant decision + safety class + approver
}
```

`AuthoritySummary` is computed from schemas and grants, not from strings: for each action,
`{ schema, safety_class, decision: Allow | Ask | Deny, reason, approver_policy }`.

### 6.3 Clause → spec mapping (the contract the round-trip test pins)

| Clause | `FlowSpec` field | Constraint |
| --- | --- | --- |
| WHEN | `trigger_route` (`RouteFilter` target + schema, `DeliveryClass`, `ExecutionMode`) | one per flow today (`spec.rs:459`) |
| ONLY IF | `filter_predicates` (`FieldEquals`, comparisons, `TimeOfDay`, `OriginIs`, `EventKindIs`, `Not`/`Any`/`All`) | ≤64 predicates, bounded depth |
| THEN (plain) | `emit_actions` (`EmitRequest` / `EmitFact`) | ≤64; deadline within engine bounds |
| THEN WAIT / IF / RETRY | `transform: Script { steps }` | at most one script, must be last (`spec.rs:553`) |
| "for 5 minutes" | `transform: Hold { predicate, duration_ms, retrigger }` | |
| "not more than once an hour" | `transform: Debounce` | |
| Advanced: mode / delivery | `trigger_route.execution_mode`, `delivery` | |
| "ask me first" | **not a spec field** — a grant decision (`ask`) | the editor must not fake it |

### 6.4 Messages (additions to `Msg`)

`EditClause`, `SetTrigger`, `AddCondition`, `RemoveCondition`, `SetConditionCombinator`,
`AddStep`, `RemoveStep`, `MoveStep`, `SetStepVerb`, `SetStepTarget`, `SetStepParam`,
`SetAdvanced`, `UndoDraft`, `RedoDraft`, `SubmitPrompt`, `AcceptProposalItem(i)`, `RejectProposalItem(i)`,
`AcceptAllProposal`, `RejectAllProposal`, `RunProof { basis }`, `ClearProof`, `ApproveAndSave`,
`SaveAsking`, `RevertToRevision(id)`, `OpenWhy(event_id)`.

Handlers stay pure: mutate state, return `Vec<Effect>`; every hub call goes out as a management request
through the existing `management_effect` path, never a bespoke endpoint (`RULES.md` rule 8).

### 6.5 Components

| Component | Rune pieces | Notes |
| --- | --- | --- |
| `token_chip(key, label, kind, open)` | `el().role("button").focusable(true)`, `Badge` for safety | one chip type, three visual variants (event / state / value); `a11y` label includes the clause |
| `token_picker(anchor_key, options)` | `overlays::popover::anchored` + `Combobox` (search) + `PopupList` | rows show `parent ▸ name`, accepted schemas, count line; keyboard-first |
| `clause_row(kind, tokens, expanders)` | `row()` + `text()` + `icon()` | WHEN and ONLY IF get different icons and verbs |
| `expander("+ Only if…")` | `Collapsible` / ghost `Button` | one level only |
| `proposal_strip` | `Card` + `List` + `Button` per item + `Divider` | per-item accept/reject; "Accept all" is an explicit extra |
| `diff_view(old, new)` | `diff::FileDiff::from_texts` + `DiffView` | over the canonical text form of a revision |
| `proof_panel` | `SegmentedControl` (basis) + `List` + `Spinner` + `Badge` | reuses `routines_dryrun` row renderers |
| `approval_card` | `Dialog` or inline `Card` + `Divider` | typed fields only; no requester-supplied prose |
| `toast_undo` | `ToastStack` / `Toast` | after save and after a run |
| `why_trace` | `List` + `HoverCard` | walks `caused_by` backwards |

### 6.6 What must change outside the UI

1. **Proposal schema** (new, owned by an adapter): id, base revision, items, scope, status, source. Never
   a core type (`RULES.md` question 3).
2. **Sample-event builder**: construct a synthetic event from a schema's kind and annotations; label it
   `basis: synthetic`. Belongs in an adapter or the client, not in `simulate.rs`.
3. **Revision identity**: the UI needs a stable revision id to pin proposals and diffs. Today
   `flow.upsert` is replace-only and its response carries no revision (`spec.rs` response payload).
4. **Authority preview**: an adapter-side answer to "what would the bus decide for this action?" —
   `simulate()` must stay pure and grant-free.
5. **Flow names**: persist a name (a schema field), instead of deriving it from the id.
6. **Per-flow authority**: approvals today carry no `flow_id` (`GrantAskPayload`, `event.rs:375`) and
   flows run under the engine adapter's own manifest grants. If each routine is to be its own principal
   with install-time grants, that is a **decision record**, not a UI change.
7. **NL compiler**: a new adapter (parser first; agent optional), per `RULES.md` question 2.

### 6.7 Phased plan (PR-sized, each with an exit gate)

| PR | Scope | Exit gate |
| --- | --- | --- |
| **P0** | Stop the data loss: parse `spec` losslessly, refuse to save when a round-trip would drop fields; fix `rooms()` (namespace vs room); replace hardcoded light groups with discovered things; surface `SafetyClass`; add undo to the current builder | Round-trip test on a flow with a script, three predicates and four actions; no room named after an adapter namespace; no target that matches no Thing |
| **P1** | Sentence card v1 (WHEN / THEN), token chips + popover pickers, counts, list rows as sentences | A routine can be authored end-to-end without the NL bar; snapshot + state tests updated |
| **P2** | Conditions, multi-step, waits, advanced (mode/delivery) via the clause → spec mapping | Round-trip tests for each clause kind; engine `validate()` passes on every generated spec |
| **P3** | Proof panel: sample event, history window, patch replay; predicted actions with names; "0 real requests sent" guarantee | Test proves no request reaches an actuator-owning adapter during a proof run |
| **P4** | Proposal object + diff review + per-item accept/reject + staleness; deterministic parser; agent fallback behind a grant | AI-off acceptance test passes; a stale proposal cannot be accepted |
| **P5** | Trust: critical badge, approval card, fire-time re-check display, undo ladder, provenance in the timeline, cross-routine conflict warning | Approval binds to an exact payload; undo path covered by tests; timeline shows requester + grant |
| **P6** | Scenes: entry preview, rename, delete, persistence adapter | A captured scene can be inspected before activation and survives a restart |

### 6.8 Tests to add

- **Round-trip**: `from_spec(to_spec(x)) == x` for flows with scripts, multiple predicates, multiple
  actions, modes, idempotency keys and `enabled: false`.
- **Room derivation**: namespaces (`/weather/forecast`, `/adapters/...`, a bridged area) never become
  rooms; two prefixes with the same label are disambiguated.
- **Target resolution**: every offered target resolves to a Thing; an unresolvable target blocks save with
  a reason instead of degrading to local-only.
- **Proof purity**: a proof run emits no `request` to an actuator-owning adapter.
- **Proposal lifecycle**: pending → accepted/rejected; stale is rejectable, not acceptable; "accept all"
  is explicit.
- **Safety**: a `Critical` schema produces a badge and an approval card; a non-critical one does not.
- **A11y**: every token chip has a label that includes its clause; focus order follows the sentence;
  nothing depends on colour alone.
- Extend the existing headless snapshot runner (`apps/totem-ui/src/bin/totem-ui-snap.rs`, which renders
  verification PNGs at 1280×800 @2x with no display server, run as
  `cargo run --manifest-path apps/totem-ui/Cargo.toml --bin totem-ui-snap -- <out-dir>`) to cover the
  new views, and add state-level tests in `apps/totem-ui/src/lib.rs` alongside the existing ones.

---

## 7. Open questions for the founders

1. **Is "Routine" a presentation label for a flow, or its own schema?** `RULES.md` rule 10 fixes the
   vocabulary; `research/topics/28-proactive-agent-jarvis.md` already uses "routine" for a *learned*
   routine proposed as data. Proposal: keep "Routine" as a client-side label, keep the code and API
   saying `flow`.
2. **Per-routine authority.** Does each routine become its own principal with install-time grants (needs
   a decision record), or do flows keep running under the engine adapter's manifest grants? Approvals
   currently carry no `flow_id`, so they cannot be attributed to a routine.
3. **"When A or B".** One `FlowSpec` has one `trigger_route`. Do we compile an OR-trigger into N flows
   sharing a body (a revision group), or extend the engine?
4. **Who may approve an `ask`?** Household approver policy, self-approval, and what happens at 2am are
   open in `research/topics/41-households-multiuser.md` and `research/topics/22-security-capabilities.md`.
5. **Should the simulator model grants and approvals?** `simulate.rs` is pure by design; a separate
   adapter should answer "would the bus allow this?" — or we show authority only at save time.
6. **Day-of-week and local time.** There is no day-of-week predicate and the UI hardcodes UTC. Both need a
   schema or engine decision before "weekdays only" can be a token.
7. **History off.** With no storage adapter, replay and patch replay are impossible. What is the minimum
   history a routine needs to be explainable afterwards?
8. **Sentence vs form.** Run our own comparison and measure routine correctness. The literature does not
   settle it.
9. **What is an editor, architecturally?** Client adapter, tier-1 declarative panel, or tier-2 code panel
   is open in `research/topics/39-clients-presentation.md`.

---

## 8. Non-goals

- A node-and-wire canvas as the front door.
- A chat sidebar that holds state the editor does not show.
- YAML (or any text form) as the source of truth; the text form is a projection.
- Any path that requires an LLM to be installed or reachable.
- Device words in the core; per-device privacy toggles; an "intent" primitive; a "dashboard" primitive.
- Claiming a routine is safe because a dialog was shown.

---

## 9. Sources

All URLs below were fetched and returned HTTP 200 during this research unless marked. "Re-verified" means
checked independently in the final pass (Appendix B).

**Products**
- Apple Home automations — https://support.apple.com/en-us/102313 (re-verified)
- Shortcuts: action connections — https://support.apple.com/guide/shortcuts/action-connections-apda850ab0e1/ios
- Shortcuts: test your actions — https://support.apple.com/guide/shortcuts/test-your-actions-apda75604f37/ios
- Shortcuts: variables — https://support.apple.com/guide/shortcuts/intro-to-variables-apdb5506f698/ios
- Shortcuts: automation shortcuts — https://support.apple.com/guide/shortcuts/intro-to-automation-shortcuts-apd690170742/ios
- Home Assistant: automation editors — https://www.home-assistant.io/docs/automation/editor/ (re-verified)
- Home Assistant: testing automations — https://www.home-assistant.io/docs/automation/testing/ (re-verified)
- Home Assistant: troubleshooting — https://www.home-assistant.io/docs/automation/troubleshooting/
- Home Assistant: blueprints — https://www.home-assistant.io/docs/automation/using_blueprints/
- Home Assistant: sentence triggers — https://www.home-assistant.io/triggers/conversation/ (re-verified)
- Home Assistant: Roadmap 2024 H2 — https://www.home-assistant.io/blog/2024/11/15/roadmap-2024h2/ (re-verified)
- Home Assistant: 2025.9 — https://www.home-assistant.io/blog/2025/09/03/release-20259
- Home Assistant: 2025.10 (undo/redo) — https://www.home-assistant.io/blog/2025/10/01/release-202510/ (re-verified)
- Home Assistant: 2025.11 (target picker) — https://www.home-assistant.io/blog/2025/11/05/release-202511 (re-verified)
- HA frontend#11870 (naming) — https://github.com/home-assistant/frontend/issues/11870 (re-verified)
- HA community: revert the automation UI — https://community.home-assistant.io/t/option-to-revert-previous-automation-ui/927952
- HA community: trigger vs condition confusion — https://community.home-assistant.io/t/newbie-my-confusion-with-automations-dealing-entities-state-and-devices-in-the-gui/883643
- HA community: YAML for advanced blocks — https://community.home-assistant.io/t/parallel-actions-to-run-blocks-of-actions/431488
- HA community: traces UX — https://community.home-assistant.io/t/automation-traces-ux-is-awful-moddable/831310
- IFTTT glossary (filter = JavaScript) — https://help.ifttt.ai/hc/en-us/articles/4411016949403-Glossary (re-verified)
- IFTTT activity feed — https://help.ifttt.ai/hc/en-us/articles/115004914234-How-to-use-the-IFTTT-Activity-feed
- Google Home automations — https://support.google.com/googlehome/answer/16214649?hl=en (re-verified)
- Google Home script editor (YAML) — https://support.google.com/googlehome/answer/13323253?hl=en (re-verified)
- SmartThings routines — https://support.smartthings.com/hc/en-gb/articles/360051931952-Routines-in-SmartThings (re-verified)
- Samsung: test routine actions — https://www.samsung.com/us/support/answer/ANS10002640/ (re-verified)
- Hubitat Rule Machine — https://docs2.hubitat.com/en/apps/rule-machine

**NL + structured editors**
- Zapier Copilot best practices — https://help.zapier.com/hc/en-us/articles/45327353705997-Best-practices-for-using-Zapier-Copilot
- Zapier: use of AI (optional features) — https://help.zapier.com/hc/en-us/articles/26583719914381-Use-of-AI-within-Zapier (re-verified)
- Zapier: retired GPT/Actions — https://help.zapier.com/hc/en-us/articles/21076527967117-Boost-your-productivity-with-OpenAI-GPTs-and-Zapier
- Make Maia — https://www.make.com/maia (re-verified)
- Make: introduction to Maia — https://help.make.com/introduction-to-maia-by-make
- n8n Assistant — https://docs.n8n.io/build/ways-of-building-workflows/n8n-assistant (re-verified)
- n8n workflow reviews — https://docs.n8n.io/build/manage-workflows/workflow-reviews (re-verified)
- Notion suggested edits — https://www.notion.com/help/suggested-edits (re-verified)
- Notion approval modes — https://www.notion.com/help/choose-how-notion-agent-asks-for-your-approval
- Linear Triage Intelligence — https://linear.app/docs/triage-intelligence (re-verified)
- Raycast AI extensions (Show Command) — https://manual.raycast.com/ai/ai-extensions (re-verified)
- Figma prompt-to-edit — https://www.figma.com/solutions/prompt-to-edit/
- Cursor forum: apply before accept — https://forum.cursor.com/t/why-does-cursor-apply-diffs-immediately-before-the-user-accepts-them/145070
- Cursor forum: per-change apply — https://forum.cursor.com/t/bring-back-per-change-apply-inline-diff-review-you-re-throwing-away-your-best-ux-advantage/160856
- SemanticCommit (arXiv 2504.09283) — https://arxiv.org/html/2504.09283

**HCI**
- Shneiderman, Direct Manipulation (1983) — https://doi.org/10.1109/MC.1983.1654471
- Victor, *Inventing on Principle* — https://worrydream.com/InventingOnPrinciple/ (re-verified)
- Victor, *Learnable Programming* — https://worrydream.com/LearnableProgramming/
- Huang & Cakmak, UbiComp 2015 — https://hcrlab.cs.washington.edu/publications/huang2015ubicomp/ (re-verified)
- Ur et al., CHI 2014 — https://www.blaseur.com/papers/TriggerActionCHI14.pdf (re-verified)
- Ur et al., CHI 2016 (200,000 IFTTT recipes) — https://doi.org/10.1145/2858036.2858556
- Brackenbury et al., CHI 2019 — https://par.nsf.gov/servlets/purl/10106413 (re-verified)
- Zhang et al., IMWUT 2022 — https://par.nsf.gov/servlets/purl/10387467 (re-verified)
- Ko & Myers, Whyline (ICSE 2008 / CHI 2009) — https://doi.org/10.1145/1368088.1368130, https://doi.org/10.1145/1518701.1518942
- Amershi et al., Guidelines for Human-AI Interaction (CHI 2019) — https://www.microsoft.com/en-us/research/wp-content/uploads/2019/01/Guidelines-for-Human-AI-Interaction-camera-ready.pdf (re-verified)
- Horvitz, Mixed-Initiative (CHI 1999) — https://doi.org/10.1145/302979.303030
- Kazemitabaar et al., UIST 2024 — https://doi.org/10.1145/3654777.3676345
- Green & Chen, CSCW 2019 — https://doi.org/10.1145/3359152
- Bansal et al., HCOMP 2019 — https://doi.org/10.1609/hcomp.v7i1.5285
- Clark, Newman & Dutta, IMWUT 2017 — https://doi.org/10.1145/3132031
- Zeng & Roesner, USENIX Security 2019 — https://www.usenix.org/conference/usenixsecurity19/presentation/zeng (re-verified)
- AutoTap, ICSE 2019 — https://doi.org/10.1109/ICSE.2019.00043
- McCall et al., SOUPS 2023 — https://www.usenix.org/conference/soups2023/presentation/mccall (re-verified)
- De Russis & Corno, HomeRules (CHI 2015 EA) — https://iris.polito.it/handle/11583/2588215 (re-verified)
- Trigger-word study (arXiv 2310.06509) — https://arxiv.org/abs/2310.06509 (re-verified)
- Cowan, BBS 2001 — https://doi.org/10.1017/S0140525X01003922
- Nielsen, Progressive Disclosure — https://www.nngroup.com/articles/progressive-disclosure/ (re-verified)
- Celino & Re Calegari, IJHCS 2020 — https://doi.org/10.1016/j.ijhcs.2020.102410

**Trust, safety, reversibility**
- Anderson et al., polymorphic warnings (CHI 2015) — https://neurosecurity.net/media/Anderson_et_al._CHI_2015.pdf
- Anderson et al., warning to wallpaper (JMIS 2016) — https://neurosecurity.net/media/JMIS_Anderson_et_al_2016.pdf
- Akhawe & Felt, USENIX Security 2013 — https://www.usenix.org/conference/usenixsecurity13/technical-sessions/presentation/akhawe
- NN/g: confirmation dialogs — https://www.nngroup.com/articles/confirmation-dialog/ (re-verified)
- NN/g: user control and freedom — https://www.nngroup.com/articles/user-control-and-freedom/
- Gmail unsend — https://support.google.com/mail/answer/2819488 (re-verified)
- Anthropic, Building effective agents — https://www.anthropic.com/engineering/building-effective-agents (re-verified)
- Claude Code permission modes — https://code.claude.com/docs/en/permission-modes (re-verified)
- MCP tools spec — https://modelcontextprotocol.io/specification/2025-06-18/server/tools (re-verified)
- MCP elicitation — https://modelcontextprotocol.io/specification/2025-06-18/client/elicitation
- OpenAI Agents SDK, human-in-the-loop — https://openai.github.io/openai-agents-python/human_in_the_loop/ (re-verified)
- Terraform plan — https://developer.hashicorp.com/terraform/cli/commands/plan (re-verified)
- NIST IR 8330 — https://nvlpubs.nist.gov/nistpubs/ir/2020/NIST.IR.8330.pdf (re-verified)
- Palekar, Fernandes & Roesner (IEEE SPW 2019) — https://www.ieee-security.org/TC/SPW2019/SafeThings/papers/AnalysisoftheSusceptibilityofSmartHomeProgrammingI.pdf (re-verified)
- IoTGuard (NDSS 2019) — https://www.ndss-symposium.org/ndss-paper/iotguard-dynamic-enforcement-of-security-and-safety-policy-in-commodity-iot/ (re-verified)
- SafeChain (IEEE TIFS) — https://www.csie.ntu.edu.tw/~hchsiao/pub/2019_IEEE_TIFS_early_access.pdf
- ULSE on UL 325 — https://ulse.org/news/standards-and-engagement-standards-matter-automatic-garage-door-standards-helping-keep/ (re-verified)
- UK smart-home trust survey (PLOS One 2020) — https://journals.plos.org/plosone/article?id=10.1371/journal.pone.0231615
- Smart-lock automation perceptions (EuroS&P Workshops 2024) — https://eurousec24.kau.se/pre-proceedings/92.pdf
- Voice-assistant history review (NDSS USEC 2024) — https://www.ndss-symposium.org/wp-content/uploads/usec2024-39-paper.pdf
- Explaining Automations in IoT Settings — https://iris.cnr.it/bitstream/20.500.14243/554530/1/Explaining_Automations_in_IoT_Settings.pdf
- Incident report: uncommanded door openings — https://github.com/ratgdo/esphome-ratgdo/issues/215
- EU AI Act Art. 14 / 50 / 2 / 6 — https://artificialintelligenceact.eu/article/14/ (re-verified), https://artificialintelligenceact.eu/article/50/, https://artificialintelligenceact.eu/article/2/, https://artificialintelligenceact.eu/article/6/

**Could not be verified (not relied on)**
- Apple HIG, Material Design, Microsoft Fluent dialog guidance (client-rendered / 404).
- `dl.acm.org` and `doi.org` redirects to ACM return 403 to automated fetches; author-hosted or NSF-PAR
  copies are cited instead. Cowan's DOI returned HTTP 500 to fetch; cited by DOI from the research pass.
- US CPSC garage-door page returned 403; ULSE is cited instead.
- HomeRules' individual guideline wording was read from the author-hosted PDF, not re-extracted here; the
  repository record is verified.
- Two Cursor help URLs redirect to a differently branded docs host in this environment; the forum threads
  resolve normally and are the cited evidence.

---

## Appendix A — audit detail (repo-relative)

- `apps/totem-ui/src/view/routines.rs` — `HOUSEHOLD_LIGHTS` `:26`; builder column `:208`; trigger chips
  `:427`; action chips `:446`; room chips `:594`; light targets `:614`, `:642`; brightness `:661`;
  `choice_chip` `:732`; stepper `:783`; preview strip `:886`; hardcoded approval notes `:536`, `:556`.
- `apps/totem-ui/src/state.rs` — `DEFAULT_REQUEST_DEADLINE_MS` `:26`; `LOCAL_ONLY_STATUS` `:32`;
  `TriggerKind` `:237`; `ActionKind` `:264`; `RoutineSpec` `:286`; default target `:310`;
  `preview_sentence` `:375`; `RoutineBuilderState` `:419`; `DryRunState` `:520`; `is_critical_schema`
  `:919` (no callers); `rooms()` `:932`; `RunDryRun` `:1607` (refusal `:1639`); `OpenNewRoutine` `:1675`;
  `EditRoutine` `:1696`; `SetRoutineActionKind` `:1739`; `SaveRoutine` `:1791` (local-only `:1853`);
  `DeleteRoutine` `:1858`; `flow_summary_from_spec` `:2471` with `spec: None` `:2481`;
  UTC predicate `:2880`; `resolve_trigger` `:2852`; `resolve_action` `:2945`; `find_target_thing` `:3010`;
  `synthesise_flow_spec` `:3043`; `is_home_thing` `:3409` with `INFRA_PREFIXES` `:3419`,
  `INFRA_ROOMS` `:3444`, `UTILITY_PREFIXES` `:3470`, `UTILITY_SEGMENTS` `:3503`,
  `DIAGNOSTIC_KEYWORDS` `:3530`; `human_thing_name` `:3563`; `human_room_name` `:3606`;
  `parent_prefix` `:3618`.
- `apps/totem-ui/src/protocol.rs` — `MAX_DRY_RUN_EVENTS = 32` `:44`.
- `apps/totem-ui/src/view/routines_dryrun.rs` — `MAX_ROWS = 50` `:23`; "not mounted" tag `:259`;
  `plain_reason` `:422`.
- `apps/totem-ui/src/view/routines_scenes.rs` — capture-only rows `:131`.
- `crates/totem-adapter-flow/src/spec.rs` — `TriggerRoute` `:142`; `FilterPredicate` `:198`;
  `TimeOfDay` `:236`; `TransformSpec` `:361`; `EmitAction` `:419`; `FlowSpec` `:455`; `validate` `:469`;
  script placement `:553`.
- `crates/totem-adapter-flow/src/script.rs` — `ExecutionMode` `:80`; `ScriptStep` `:172`.
- `crates/totem-adapter-flow/src/simulate.rs` — `MAX_SIMULATION_EVENTS` `:55`; `SimulationRequest` `:147`;
  `SimulationOptions` `:160`; `PredictedAction` `:188`; `ConditionTrace` `:222`;
  `SuppressedTrigger` `:237`; `SimulationReport` `:248`; `simulate` `:275`; `simulate_request` `:315`.
- `crates/totem-adapter-flow/src/scene.rs` — `SceneSpec` `:167`.
- `crates/totem-core/src/schema.rs` — `SafetyClass` `:232`. `crates/totem-core/src/event.rs` —
  `GrantAskPayload` `:375`. `crates/totem-core/src/grant.rs` — `AskReason` `:881`;
  `GrantDecision` `:902`.
- `crates/totem-adapter-weather/src/host.rs:86`, `codec.rs:42` — default prefix `/weather`, thing key
  `forecast`. `crates/totem-adapter-energy/src/lib.rs:60` — default prefix `/adapters/energy`.

## Appendix B — method and verification log

- **Tracks:** (1) UI state-layer audit, (2) flow-engine audit, (3) Apple/HA/IFTTT/Google/SmartThings/
  Hubitat UX, (4) NL + structured-editor products, (5) HCI literature, (6) trust/safety/reversibility,
  (7) repo-constraints digest against `PRINCIPLES.md`, `RULES.md`, `research/PRIMITIVES.md`,
  `research/NOTES.md`, topics 13/21/22/26/28/32/34/39/41 and the existing swarm docs.
- **Independent re-verification:** every code claim in §4 and Appendix A was re-read in the working tree
  (line numbers above are from this pass, not from the audit reports). 41 URLs were re-fetched; all
  returned 200 except the ones listed under "Could not be verified".
- **Corrections made during verification:** the audit reports' line numbers drifted by up to ~40 lines in
  the later parts of `state.rs`; the numbers here are the verified ones. Ur et al. CHI 2016 is
  "200,000 IFTTT Recipes", not 200. Two CSCW papers on end-user smart-home programming that the brief
  suggested could not be verified and are **not** cited.
- **Not done:** no code changed, nothing committed, no user testing. The sentence-vs-form question
  remains open by design.
