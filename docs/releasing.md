# Releasing Totem

One run of the **Release** workflow (`.github/workflows/release.yml`) builds, verifies, attests, and publishes Totem from a single exact commit on `dev`.

Building is separated from publishing:

- **Build and smoke-test jobs** (`build-web`, `build-linux-x64`, `build-linux-arm64`, `build-macos-arm64`, `build-macos-x64`, `build-docker-amd64`, `build-docker-arm64`, `verify-tarball`) run repository code (`cargo`, `apps/totem-ui/web/build.sh`, `scripts/package-release.sh`, `docker buildx build`) with no deployment environment, no secrets, and no OIDC token. Each uploads its output through `.github/release/upload` and exports the `SHA256SUMS` digest.
- **Attestation and publish jobs** (`attest`, `publish-ghcr`, `publish-release-service`, `github`) run in the `release` environment (restricted to `dev`). They sparse-checkout only `.github/release/` (plus `docs/releases/` for release notes) with `persist-credentials: false`, verify every artifact against the digest reported by the job that built it (`.github/release/verify-artifacts.sh`), and treat downloaded artifacts strictly as data.
- **Boundary ownership**: `.github/CODEOWNERS` assigns `/.github/` to `@thdxr`, paired with a `dev` branch ruleset requiring pull requests and code-owner review.

## Workflow graph

```text
Release (push to dev ignoring docs and Markdown, or workflow_dispatch on dev)
├─ plan                      .github/release/plan.sh: version, channel, tag, notes URL
├─ build-web                 apps/totem-ui/web/build.sh static bundle                 [build]
├─ build-linux-{x64,arm64}   totemd, totem, totem-mcp + web UI + systemd deploy files [build]
├─ build-macos-{arm64,x64}   totemd, totem, totem-mcp + web UI + launchd deploy file  [build]
├─ build-docker-{amd64,arm64} OCI .tar exports + .github/scripts/check-docker.sh      [build]
├─ verify-tarball            unpacks linux-x64 tarball, checks /v1/health and /       [build]
├─ attest                    Sigstore build provenance over tarballs and OCI archives [release]
├─ publish-ghcr              multi-arch index (crane) to ghcr.io/anomalyco/totem      [release]
├─ publish-release-service   pure OIDC publish to https://anoma.ly/release (hub)      [release]
└─ github                    tag v<version> last + GitHub Release (beta/stable)       [release]
                             check: push and delete throwaway v0.0.0-test-<run> tag
```

## Channels

| Channel | Trigger | Version | Published targets |
| --- | --- | --- | --- |
| `check` | `workflow_dispatch` on `dev` (default) | `0.0.0-dev-<run>` | None (dry-run GHCR index check, dry-run release service check, throwaway `v0.0.0-test-<run>` tag push and delete) |
| `dev` | `push` to `dev` (ignoring `docs/**` and `**.md`) or manual dispatch | `0.0.0-dev-<run>` | `ghcr.io/anomalyco/totem` (`dev`, `0.0.0-dev-<run>`, `sha-<short>`), `https://anoma.ly/release` (`totem/hub/dev`) |
| `beta` | `workflow_dispatch` on `dev` | `<X.Y.Z-beta.N>` | Same plus `ghcr.io/anomalyco/totem:beta`, `https://anoma.ly/release` (`totem/hub/beta`), tag `v<version>`, GitHub prerelease |
| `stable` | `workflow_dispatch` on `dev` | `<X.Y.Z>` | Same plus `ghcr.io/anomalyco/totem:latest` and `<X.Y>`, `https://anoma.ly/release` (`totem/hub/stable`), tag `v<version>`, Latest GitHub Release |

Tags never trigger workflows. The `github` job tags `v<version>` only after GHCR and release-service publishing have both succeeded, so a failed run leaves no tag behind.

## Credentials and OIDC

No static repository secrets or AWS roles are required for hub tarballs, GHCR images, or `https://anoma.ly/release`:

| Job | Environment | Permissions | Mechanism |
| --- | --- | --- | --- |
| Build and smoke-test jobs | none | `contents: read` | None |
| `attest` | `release` | `contents: read`, `id-token: write`, `attestations: write` | GitHub OIDC (Sigstore) |
| `publish-ghcr` | `release` | `contents: read`, `packages: write`, `id-token: write`, `attestations: write` | `GITHUB_TOKEN` + Sigstore |
| `publish-release-service` | `release` | `contents: read`, `id-token: write`, `attestations: read` | Pure GitHub OIDC via vendored `.github/release/release-client.sh` |
| `github` | `release` | `contents: write`, `attestations: read` | `GITHUB_TOKEN` |

All third-party GitHub Actions across `.github/workflows/ci.yml`, `.github/workflows/verify-adapter.yml`, `.github/workflows/release.yml`, `.github/release/upload/action.yml`, and `.github/release/download/action.yml` are pinned to full 40-character commit SHAs.

## Artifacts

Each release tarball (`totem-<version>-<target>.tar.gz` for `linux-x64`, `linux-arm64`, `macos-arm64`, and `macos-x64`) contains only allow-listed files assembled by `scripts/package-release.sh` and verified again by `.github/release/assemble.sh`:

- `bin/totemd`, `bin/totem`, `bin/totem-mcp`
- `share/totem/ui/` (static web bundle discovered automatically beside `bin/totemd`)
- `deploy/` (`install.sh`, `uninstall.sh`, `systemd/` on Linux; `macos/start-at-login.sh` on macOS)
- `LICENSE-APACHE`, `LICENSE-MIT`

The multi-arch container image `ghcr.io/anomalyco/totem` ships `linux/amd64` and `linux/arm64` with `totemd`, `totem`, `totem-mcp`, and `/usr/share/totem/ui`.

## Cutting a release

1. Confirm workspace versions match in `Cargo.toml` (`[workspace.package]`) and `apps/totem-ui/Cargo.toml` (`[package]`).
2. Add release notes at `docs/releases/<version>.md` (for example [docs/releases/0.1.0-beta.1.md](releases/0.1.0-beta.1.md)) and merge to `dev`.
3. Run a full dry run on `dev`:

   ```sh
   gh workflow run release.yml -R anomalyco/totem --ref dev -f channel=check
   ```

4. Dispatch the beta or stable release from `dev`:

   ```sh
   gh workflow run release.yml -R anomalyco/totem --ref dev -f channel=beta -f version=0.1.0-beta.1
   ```

5. Verify the published GitHub Release assets (`SHA256SUMS` and `gh attestation verify`) and the multi-arch GHCR manifest (`ghcr.io/anomalyco/totem`).

## One-time repository setup

1. Create branch ruleset `release boundary (.github needs Dax)` on `refs/heads/dev` requiring pull requests and code-owner review (`.github/CODEOWNERS`), with `@thdxr` as bypass actor.
2. Create GitHub Actions environment `release` restricted to selected branch `dev` with no required reviewers and no static secrets.
3. Under repository Actions settings, enable **Require actions to be pinned to a full-length commit SHA**.
4. Register `totem` (`artifact: hub`, channels `dev`, `beta`, `stable`) in `anomalyco/release` so `publish-release-service` OIDC sessions are accepted on `https://anoma.ly/release`.
5. After the first container push, confirm `ghcr.io/anomalyco/totem` is linked to `anomalyco/totem` and set package visibility to Public.
