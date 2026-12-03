# Security policy

Totem controls locks, garage doors and alarms, so we take security reports seriously.

## Reporting a problem

Report a security problem privately through a GitHub security advisory:

<https://github.com/anomalyco/totem/security/advisories/new>

Please do not open a public issue for a security problem. Include:

- what an attacker can do, and what they need first (network access, a token, physical access),
- the steps to reproduce it, and the version or commit you tested,
- any logs, with access tokens and passwords removed.

We aim to acknowledge a report within a week and to agree on a disclosure date with you.

## Supported versions

Totem is at version 0.1.0 and has no release branches. Fixes go into the `dev` branch.

## What is in scope

The hub (`totemd`), its HTTP API, the app, the command-line tools, the integrations in `crates/`,
and the files in `deploy/`, `Dockerfile` and `compose.yaml`. How the hub protects your home is
described in [docs/security.md](docs/security.md).
