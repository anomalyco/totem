# Scoped routine replay and review

Status: proposed.

A household assistant may ask the routines engine to simulate, explain and draft.
Each grant names the engine path and one request schema. There is no recorder
grant, live installation, manual run, removal or promotion authority. The existing
household rate, hop and taint rules apply to staging.

Replay uses the requester's current Receive decision on the exact recorded path,
schema and Thing generation, before limiting rows. System data, management
payloads and ephemeral events are excluded. A missing, hidden or expired parent
ends a causal chain without naming a root. Scoped management answers go to the
correlated requester, not to another household member's passive stream.

A draft includes the result of replaying seven days from the recorder. The caller
cannot supply that result or substitute synthetic events. Missing coverage and
caps are explicit. Drafts are bounded and held by the running engine; they expire
on restart. Shadow observations are activity only and never start other routines.
An untainted administrator reviews a specific draft and promotes it through the
same validated, write-through installation path as a manual save. A changed
replacement target requires a new review.
