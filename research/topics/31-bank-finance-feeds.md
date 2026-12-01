# Bank and finance feeds

## Summary

- A bank feed is a read-only mirror of an account someone else owns. Every route to one —
  Plaid, SimpleFIN, GoCardless, Teller, MX, an OFX file — exposes the same three things
  (accounts, balances, transactions) with different identifiers, consent clocks and refresh
  quotas [1][4][8][19][24].
- Identifiers are the hard part. Each provider scopes its transaction id differently and
  several make it optional, so an adapter has to mint its own identity and keep the provider
  key as data [1][4][11][15][24].
- Pending and posted are usually two records, not one record changing state. Plaid removes the
  pending transaction and adds a posted one linked by `pending_transaction_id`; OFX has a
  separate pending aggregate and a correction tag [5][24].
- Consent is the second clock: UK access needs re-authentication at least every 90 days [12],
  EU access on first use and again after more than 180 days [13], and the US rule that would
  force banks to expose APIs is stayed and being rewritten as of late 2026 [17][18].
- Reliable delivery comes from a durable cursor plus an overlap window, not from webhooks.
  Plaid's cursor is valid for at least a year, SimpleFIN has no cursor at all, and every
  provider's guidance assumes duplicates [2][4][19].

## How it works

### Six routes to the same data

| Route | Shape | Auth | Refresh model |
| --- | --- | --- | --- |
| SimpleFIN | Read-only JSON over HTTP from a bank-run server, or the SimpleFIN Bridge where a bank has none [1] | Basic auth in a claimed Access URL [1] | Bridge expects 24 requests or fewer per day and provides roughly daily updates [2] |
| Plaid | Aggregator API; one Item per connection, incremental `/transactions/sync` with a cursor [4] | Plaid Link; per-Item access token [4][7] | Plaid checks one to four times per day depending on the institution; `/transactions/refresh` forces a check [4] |
| GoCardless (formerly Nordigen) | PSD2 account information from a licensed AISP; 24 months of history, up to 90 days of continuous access [8] | User secret, then a consent redirect that returns a requisition id [8][9] | Bank-dependent quotas, documented as low as four calls per day per account per endpoint [8] |
| Teller | US aggregator; `/accounts/{id}/transactions`, webhook `transactions.processed` [19] | Mutual TLS client certificate plus an access token [19][20] | Teller refreshes enrollments at least once per day [19] |
| MX | Platform API with users, members and accounts [21][22] | Platform credentials plus a member connection per institution [23] | Background aggregation about every 24 hours, with a three-hour throttle between standard aggregations [23] |
| OFX | File-based statement download (SGML or XML), the Quicken `.QFX` variant included [24][25] | The bank's own website login; the file carries no credential | Whatever the client schedules |

The regulatory position of each matters more than its API. GoCardless operates as an
authorised AISP in the EEA [8]. SimpleFIN's position is that banks should run their own server,
with the Bridge as a fallback for those that do not [1]. In the US, third-party access still
depends on commercial aggregators because the open banking rule has not taken effect [17][18].

### What a transaction is

The common shape is small: an id, a posted date, an amount, a description, sometimes a
transaction date and a pending flag [1]. Providers add merchant enrichment, categories, running
balances and counterparties on top [19][22].

Amount sign conventions are not shared. SimpleFIN treats a positive amount as money
deposited into the account [1]; OFX signs amounts from the customer's perspective, so a
credit card purchase is negative [24]. Currency is an ISO 4217 code in both [1][24], and
SimpleFIN returns amounts as numeric strings rather than numbers [1].

Transaction identity is the part no two providers agree on:

| Provider | Id | Scope and stability |
| --- | --- | --- |
| SimpleFIN | `id` | Unique within an account; may be reused across accounts; never reused within one account [1] |
| Plaid | `transaction_id` | Unique per Plaid Item; the posted transaction gets a new id, with `pending_transaction_id` pointing at the removed pending one [5] |
| GoCardless | `internalTransactionId` (GoCardless) and `transactionId` (bank) | `internalTransactionId` stays the same for the lifetime of a requisition; the bank's `transactionId` is optional [10] |
| UK Open Banking | `TransactionId` | Optional (0..1) in the v4.0.1 model, and where present "unique and immutable" within the servicing institution [11] |
| Berlin Group | `transactionId`, `entryReference` | `transactionId` is an access id for a details call; `entryReference` is the model's reference for "delta function on application level" [15] |
| Teller | `id` | Stable, except when a pending transaction changes significantly on posting and is recreated with a new id [19] |
| MX | `guid`, `revision` | MX-defined id plus a revision number on the record [22] |
| OFX | `FITID` | Unique within an institution and account, not across institutions; the spec's client key is FI + `ACCTID` + `FITID` [24] |

### Pending and posted

Plaid models the transition as a removal and an addition: the pending `transaction_id` appears
in `removed`, the posted transaction appears in `added`, and `pending_transaction_id` links
them when Plaid could match them [5]. The two versions need not agree — a restaurant charge
gains its tip on posting — and some pending transactions never post at all, for example an
authorisation hold at a hotel or petrol station [5]. Matching can fail, in which case the posted
transaction has no `pending_transaction_id` [5].

OFX has the same idea in a different shape: `STMTTRNP` is used exclusively for pending
transactions "which are not fully settled and may change or be removed from the account
entirely", and it is returned only inside `BANKTRANLISTP` [24].

UK Open Banking names the problem directly. A `PDNG` transaction is mutable; a `BOOK`
transaction is immutable unless the `TransactionMutability` flag says otherwise, a flag added
in version 3.1.5 because integrations had been inferring mutability from the status [11].
Berlin Group's NextGenPSD2 framework reached implementation guidelines 1.3.16 on 2
December 2025 [14]; its transaction model uses ISO 20022 entry statuses `BOOK`, `PNDG` and
`INFO`, and says a pending entry "will be included with status Booked in subsequent
account report or statement" — the same record, resubmitted under a new status [15].

GoCardless returns `booked` and `pending` arrays separately; in its documented example the
pending entries carry no `transactionId` at all [9]. SimpleFIN excludes pending transactions
by default and returns them only with `pending=1`, with `posted` possibly `0` [1].

### Cursors, windows and quotas

| Provider | Delta mechanism | Documented quota or window |
| --- | --- | --- |
| Plaid | `cursor` over `added`, `modified`, `removed`; `count` 1–500; cursor valid at least one year; restart the whole pagination loop on `TRANSACTIONS_SYNC_MUTATION_DURING_PAGINATION` [4] | `/transactions/sync` 50 per minute per Item, 2,500 per minute per client; `/transactions/refresh` 2 per minute, 120 per hour, 2,880 per day per Item [6] |
| SimpleFIN | None; `start-date` and `end-date` only, ordered by `posted` [1] | 24 requests or fewer per day per Access URL, plus a separate per-account quota; maximum 90-day window; overlap windows by about five days [2] |
| GoCardless | Date filters, not a cursor [8] | Bank-set, down to four calls per day per account per endpoint; rate-limit headers on every response [8] |
| Teller | `start_date`/`end_date`, or `from_id` pagination [19] | No request quota documented on the pages read (unverified whether one exists); refresh at least daily [19] |
| MX | List transactions updated between two dates [22] | Aggregation throttle three hours by default; balance checks five per member every two hours; platform GET 2,000 per second [21][23] |
| OFX | None; download a statement and dedupe by `FITID` [24] | None |

The quotas are generous relative to how often the data actually changes: Plaid checks one to
four times per day [4], MX aggregates about every 24 hours [23], Teller at least daily [19], and
the SimpleFIN Bridge is built for daily updates [2]. Polling faster spends quota and returns the
same rows.

### Consent and expiry

In the EU, the RTS exemption, as amended by Commission Delegated Regulation (EU) 2022/2360,
allows balance and the last 90 days of transactions without strong customer authentication,
but requires it on first access and again once more than 180 days have passed: Article 10a for
access through an AISP, Article 10 for direct access [13][26]. The UK Customer Experience
Guidelines describe the same shape with a 90-day clock: authentication at least every 90 days,
and a fresh authentication to reach more than 90 days of history [12].

GoCardless documents "up to 90 days of continuous access" [8]. Plaid exposes
`consent_expiration_time` on an Item and recommends the `PENDING_EXPIRATION` (UK/EU) or
`PENDING_DISCONNECT` (US/CA) webhook so the app can refresh consent before the Item breaks
[7]. A broken login surfaces as `ITEM_LOGIN_REQUIRED`, repaired through Link's update mode or
reported by the `LOGIN_REPAIRED` webhook [7].

In the US, the CFPB's Personal Financial Data Rights rule implementing section 1033 was
published on 18 November 2024, effective 17 January 2025, with compliance dates running from
1 April 2026 to 1 April 2030 [16]. Its compliance dates were stayed on 29 October 2025 in
Forcht Bank v. CFPB, and the Bureau was enjoined from enforcing the rule until it finishes
reconsidering it [17][18]. As of the 24 November 2026 status report in the Sixth Circuit, the
Bureau had sent a replacement notice of proposed rulemaking for Executive Order 12866 review on
4 August 2026, briefing remains in abeyance, and no new final rule had been published [18].

### Corrections, removals and duplicates

Every provider lets a transaction change after it has been delivered. Plaid states that a posted
transaction "cannot necessarily be considered immutable" — a refund or a recategorisation can
modify it — which is why `modified` and `removed` must be applied, not just `added` [5].
MX exposes a `revision` field on transaction records [22]. OFX has the most explicit
model: `CORRECTFITID` names a previously delivered transaction and `CORRECTACTION` is
`REPLACE` or `DELETE` [24].

Duplicates are expected everywhere. SimpleFIN's five-day overlap advice exists to catch
transactions that shift date [2]; Teller recommends a seven-to-ten-day overlap because a pending
transaction's date usually changes to the posting date [19]; Plaid's pagination error forces a
restart rather than a partial retry [4]. Deduplication therefore cannot be an afterthought: it
is the difference between at-least-once delivery and a doubled budget.

The OFX specification is blunt about why amount-and-date matching fails: `FITID` exists
because a client must detect duplicate downloads, and its uniqueness is scoped to the
institution and account [24]. Two identical purchases on the same day are still two
transactions.

### OFX and QFX

OFX is the file-drop ancestor of all of this: a request/response message pair, with a bank
statement download carrying `STMTTRN` aggregates [24]. `.QFX` is the extension Quicken gives
the Web Connect file it downloads from a bank's site [25], and the underlying statement content
is the same OFX model. For Totem it is the cheapest possible adapter to demonstrate: no OAuth,
no quota, no consent — just a file that has to be deduped by `FITID`.

## What it means for Totem

**Adapters stack exactly as the Hue example does.** A provider adapter holds the credential and
the cursor; it starts a connection adapter per login (Plaid Item, SimpleFIN connection,
GoCardless requisition); that adapter starts one child thing per account. The account thing owns
`/money/<provider>/<connection>/<account>` and is the only thing flows need to know about. This
is the same three-level shape as bridge → light, with the same consequence: the provider's
login lifecycle is not the account's identity.

**An account is a thing; a transaction is an event.** The account advertises `balance@1` and
`transaction@1` (plus a pending and a correction schema). It emits `balance@1` as a retained
value, because a late subscriber needs the current balance and nothing more. It emits
transactions as events, because a transaction is something that happened, not a value that is
currently true. Nothing about "account" or "transaction" belongs in the core; both are schemas
on an ordinary thing.

**Pending is a different event, not a flag on the same one.** If a pending transaction and its
posted version share a schema, every consumer has to filter, and a naive budget double-counts
for a day. Separate schemas (`transaction.pending@1`, `transaction.posted@1`) make the
distinction structural. When the adapter can match them, the posted event's `caused_by` points
at the pending event; when it cannot — Plaid says matching can fail [5] — they are two
independent events and reconciliation is a flow decision, not a core one.

**Corrections map cleanly onto the event model.** OFX's `CORRECTFITID`/`CORRECTACTION` and
Plaid's `modified`/`removed` are the same idea: a later event that supersedes an earlier
one. `transaction.corrected@1` and `transaction.removed@1`, each carrying the provider key
and the reason, are enough. History is appended, never rewritten: the correction is a new
fact about the old one.

**A cursor is adapter state, and it needs a home.** The durability contract in SYNTHESIS.md
§4.2 already says cursors live in the `CommitStore` when one is installed. A bank adapter is
the clearest case: the cursor is the only thing that makes at-least-once delivery possible,
and losing it means refetching a window and re-emitting rows that consumers must dedupe.
Without a store, the adapter must be able to say "I lost my place" rather than pretend it is
current.

**Reliability is a route property, not a provider property.** These are the events invariant 4
was written for: `reliable` delivery, an idempotency key on every transaction event, and a
spool that refuses to accept the route when no store is installed. The provider offers
at-least-once at best; Plaid's cursor and OFX's `FITID` are both acknowledgement that the same
row will arrive twice.

**Push is a hint, not a data path.** Plaid's `SYNC_UPDATES_AVAILABLE` and Teller's
`transactions.processed` tell the adapter that something changed; the data still comes from a
pull [4][19]. That is precisely principle 5's "outbound poll that produces inbound data is just
another adapter": flows see `transaction@1` and never learn whether a webhook or a timer
started the fetch. A webhook that never arrives must degrade to the next scheduled poll, not to
silence.

**Descriptions are untrusted text.** A transaction description is written by the institution or
the counterparty, and it reaches flows and potentially an LLM adapter with an agent's grants.
Under invariant 9 this is `external_untrusted` provenance, and the taint should follow the
event into anything the agent derives from it. It is a cheap, concrete test of the provenance
model: a merchant name is a string an attacker chooses.

**Grants have to be narrow by default.** `transaction@1` is one of the most sensitive schemas after
credentials: it reveals where someone was, what they bought and when. It
should be `private` in the sense of the proposed C5 — never delivered to an LLM adapter
unless a grant names the schema — and account numbers should never be on the bus at all,
only a masked last-four if a UI needs one. Balance is less sensitive but still private;
`/money/**` is a subtree most adapters should not be able to observe.

**Two clocks, again.** A bank transaction has a booking date, a value date and a provider
timestamp, and they disagree across providers [1][11][15][24]. The event envelope needs the
provider's own time (untrusted, never used to order the bus) beside bus time, as SYNTHESIS.md C1
proposes. A feed that reports "posted 14:03" when the bank booked it yesterday is a feed whose
flows will compute the wrong daily total.

**Nothing here needs a seventh primitive.** The bank-feed app in PRIMITIVES reduces to an
adapter stack, a handful of schemas, `reliable` routes, a cursor in adapter state and grants
on `/money/**`. The only thing the draft does not already provide is a durable home for the
cursor, which is SYNTHESIS.md §4.2's problem rather than a bank problem.

## Design implications

1. **Ship one adapter per provider, never one "bank" adapter.** Plaid, SimpleFIN, GoCardless,
   Teller and OFX differ in identity, consent and quota; a single adapter with five branches
   would put provider policy in one place and make the first new provider a rewrite. Each
   adapter owns its own paths and children, and none of them is privileged.

2. **Mint the Totem id at first sight.** The account thing gets a Totem id; each transaction
   gets a Totem id derived from `(provider, connection, account, provider_transaction_id,
   provider_revision)`. Keep the provider key in the payload. Provider ids are scoped
   differently and sometimes absent [10][11][15]; a re-link that changes the provider's id must
   not create a second history of the same purchase.

3. **Never derive a key from amount, date and description.** OFX scopes `FITID` to institution
   and account for exactly this reason [24], and two identical purchases are two transactions.
   Where the provider gives no id — GoCardless pending rows [9], an OBIE transaction without a
   `TransactionId` [11] — synthesise a provisional key, mark the event `quality: assumed`, and
   reconcile it explicitly when the posted row arrives.

4. **Model pending, posted, corrected and removed as four schemas.** `transaction.posted@1`,
   `transaction.pending@1`, `transaction.corrected@1` and `transaction.removed@1`, all keyed
   by the Totem id and carrying the provider's own operation where it has one (`CORRECTACTION`,
   Plaid's `removed`) [5][24]. Consumers then need one rule — apply in bus order — instead of a
   per-provider merge algorithm.

5. **Give the cursor a durable home and an overlap window.** Store the cursor or the last
   successful `posted` watermark in the `CommitStore`; on a cold start, refetch the overlap the
   provider recommends (about five days for SimpleFIN [2], seven to ten for Teller [19]) and
   re-emit with the same idempotency keys. If no store is installed, the adapter must emit
   `feed.status@1` saying it cannot guarantee continuity.

6. **Use the `reliable` delivery class with an explicit idempotency key.** Hash the Totem id
   plus the provider revision, or use a monotonic per-account sequence, and let consumers
   dedupe. This is the bank case invariant 4 names; an in-memory at-least-once ack without a
   spool is not enough for money (SYNTHESIS.md C8).

7. **Emit availability and freshness as events, with reasons.** One `feed.status@1` carrying
   `up`, `stale` or `down`, the last successful sync, the provider's own error code and the
   next retry. Providers already give structured reasons worth passing through: SimpleFIN's
   `con.auth`, `act.failed` and `act.missingdata` [1], Plaid's `ITEM_LOGIN_REQUIRED` [7],
   a 429 from any quota [6][8]. A silent feed is indistinguishable from a quiet account.

8. **Treat consent as a grant with an expiry, not a boolean.** Emit `consent@1` with
   `expires_at` and a warning event seven days out; the renewal itself is a request that needs a
   human, so it is an `ask` grant with a deadline, and the feed goes `stale` rather than
   `down` while it waits. The consent clock is a property of the connection, not of the flow
   [12][13].

9. **Schedule below the provider's refresh rate, with jitter.** Four polls a day fits
   the SimpleFIN and Plaid quotas and sits at the documented GoCardless floor, and it is
   above most upstream refresh rates [2][4][8][19][23]. Back off on 429, honour rate-limit
   headers where they exist [8], and never let a flow trigger an on-demand refresh as a
   side effect of rendering a dashboard.

10. **Keep raw provider payloads out of the core and out of the log.** Normalise to
    `transaction@1` and keep the raw JSON only if a storage adapter is installed and the user
    asked for it. Descriptions, counterparties and merchant data are personal data; the audit
    trail needs the event and the decision, not a second copy of the bank statement.

11. **Make the OFX adapter the first one, and the reference test.** It needs no API
    account, no quota and no consent grant, and it exercises the three things that
    actually matter: `FITID` scoping, pending rows and corrections [24]. If the primitives
    can carry an OFX import without a special case, a Plaid Item is only a harder
    transport.

## Open questions

1. **Which providers ship first?** Options: SimpleFIN (personal subscription, about
   $1.50 a month [3]), GoCardless (EEA and UK, licensed AISP [8]), Plaid (commercial
   aggregator, per-Item quotas [6]), OFX (file import, no account). Recommendation: OFX
   and SimpleFIN first, because both can be tested with one person's data and no
   commercial agreement; GoCardless next for the EU/UK case; Plaid deferred until a user
   needs an institution the others cannot reach.

2. **Does Totem ever become a licensed AISP or a registered aggregator?** Options: never, always
   through an adapter to a licensed provider; or one day hold its own licence. Recommendation:
   never in the research phase. Being an AISP brings ongoing regulatory obligations and a
   security bar that a two-person team cannot carry, and principle 1 makes the provider adapter
   the natural seam.

3. **Are pending transactions events by default?** Options: yes, in a separate schema; no, only
   posted rows; per-adapter configuration. Recommendation: emit both, but require the posted
   event in any flow that acts on money, because pending amounts change and sometimes vanish
   [5]. The separate schema makes the choice safe.

4. **Where does transaction deduplication live?** Options: in the bus (needs storage and
   violates "the core stores nothing"), in each consumer, or in a dedupe adapter. Recommendation:
   an idempotency key plus a small dedupe adapter that a `reliable` route can name, so the
   recorder and the budget flow share one implementation rather than two.

5. **How should a re-linked account behave?** A new Plaid Item or a new GoCardless requisition
   can change account and transaction ids [4][10]. Options: mint a new account thing (clean,
   loses history), or map the new connection onto the existing thing after a user-confirmed
   match (keeps history, needs a migration event). Recommendation: the second, with the match
   proposed by the adapter and confirmed by a person, mirroring SYNTHESIS.md §4.1's rule that
   fusion is never automatic.

6. **Does payment initiation belong in scope?** PSD2 and UK Open Banking define payment
   initiation as a separate service from account information, and none of the account-info APIs
   here can move money [8][11]. Recommendation: out of scope until the read path ships; when it
   comes, it is a separate adapter with a different risk class, not a flag on the feed adapter.

7. **What is the default retention for transaction events?** The SYNTHESIS.md draft
   leaves retention open (4.2). A budget needs a year or more; a privacy-first default
   might be 90 days. Recommendation: no default in the core; ship a recorder with a
   documented retention setting and let the user choose at onboarding.

## Sources

1. https://www.simplefin.org/protocol.html
2. https://beta-bridge.simplefin.org/info/developers
3. https://bridge.simplefin.org/
4. https://plaid.com/docs/api/products/transactions/
5. https://plaid.com/docs/transactions/transactions-data/
6. https://plaid.com/docs/errors/rate-limit-exceeded/
7. https://plaid.com/docs/errors/item/
8. https://docs.gocardless.com/docs/bank-account-data
9. https://docs.gocardless.com/docs/bank-account-data/quickstart-guide
10. https://docs.gocardless.com/docs/bank-account-data/output-transaction-details
11. https://openbankinguk.github.io/read-write-api-site3/v4.0.1/resources-and-data-models/aisp/Transactions.html
12. https://standards.openbanking.org.uk/customer-experience-guidelines/appendices/90-days-reauthentication-delegated-sca/latest/
13. https://eur-lex.europa.eu/legal-content/EN/TXT/HTML/?uri=CELEX:02018R0389-20230912
14. https://berlin-group.org/standard/open-banking-nextgenpsd2/
15. https://berlin-group.org/wp-content/uploads/2026/09/Berlin-Group-Transactions-Data-Model-V2-1.0-Architecture-Document-2022-11-16.pdf
16. https://www.federalregister.gov/documents/2024/11/18/2024-25079/required-rulemaking-on-personal-financial-data-rights
17. https://www.consumerfinance.gov/compliance/compliance-resources/other-applicable-requirements/personal-financial-data-rights/
18. https://storage.courtlistener.com/recap/gov.uscourts.ca6.157270/gov.uscourts.ca6.157270.30.0.pdf
19. https://teller.io/docs/api/account/transactions/
20. https://teller.io/docs/api/authentication/
21. https://docs.mx.com/api-reference/platform-api/v20260929/overview/rate-limits
22. https://docs.mx.com/api-reference/nexus/reference/01-transactions-overview
23. https://docs.mx.com/api-reference/platform-api/v20260929/overview/aggregation
24. https://financialdataexchange.org/wp-content/uploads/2025/12/OFX-2.2.pdf
25. https://www.quicken.com/support/how-do-i-import-data-quicken-windows/
26. https://eur-lex.europa.eu/legal-content/EN/TXT/HTML/?uri=CELEX:32022R2360
