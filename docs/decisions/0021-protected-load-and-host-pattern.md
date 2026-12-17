# 0021: Preserve load protection and host limits across permission checks

Status: Proposed

## Problem

A Thing can be both Critical and a protected load. Keeping only the higher
hazard hid the protection from the approval gate. It also made adding
protection while an Ask was pending invisible at dispatch.

The grant intersection treated `*` as unrestricted and let `*.example.com`
delegate `example.com`. The vault refused both matches, so a child could
reach a host its parent could not.

## Choice

Track critical severity and load protection independently in observations,
plans and pending approvals. Keep `hazard` as the existing display summary
and expose `protected` on the plan. Both the bus and replay kernel check
the original and current restrictions. Only the hub owner can decide an
Ask for a protected Critical load, even though an administrator can decide
an ordinary Critical Ask. A new restriction invalidates the old approval
before dispatch, even if the owner answered it.

Use one host pattern parser and containment rule in the core for grant
intersection and vault matching. A wildcard covers strict subdomains and
equal or narrower wildcard patterns. An exact host covers only itself.
Ignore ASCII case and trailing DNS dots. Invalid patterns grant nothing.

## Cost

Clients need the extra field to distinguish a protected Critical load.
A change in protection can require a fresh request. A parent that intends
to delegate both a domain and its subdomains must list both explicitly.
