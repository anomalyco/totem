# Releasing Wrath

One run of the **Release** workflow (`.github/workflows/release.yml`) builds, signs, verifies, attests, and publishes Wrath from a single exact commit on `dev`.

Building is separated from signing and publishing:

- **Build and verification jobs** (`build-web`, `build-linux-x64`, `build-linux-arm64`, `build-macos-arm64`, `build-macos-x64`, `build-macos-app`, `build-docker-amd64`, `build-docker-arm64`, `verify-tarball`, `verify-macos`) run repository code (`cargo`, `apps/wrath-ui/web/build.sh`, `apps/wrath-ui/macos/bundle.sh`, `scripts/package-release.sh`, `docker buildx build`) with no deployment environment, no secrets, and no OIDC token. Each build job uploads its output through `.github/release/upload` and exports the `SHA256SUMS` digest.
- **Signing, attestation, and publish jobs** (`sign-macos`, `attest`, `publish-ghcr`, `publish-release-service`, `github`) run in the `release` environment (restricted to `dev`). They sparse-checkout only `.github/release/` (plus `docs/releases/` for release notes) with `persist-credentials: false`, verify every artifact against the digest reported by the job that built it (`.github/release/verify-artifacts.sh`), and treat downloaded artifacts strictly as data.
- **Boundary ownership**: `.github/CODEOWNERS` assigns `/.github/` to `@thdxr`, paired with a `dev` branch ruleset requiring pull requests and code-owner review.

## Workflow graph

```text
Release (push to dev ignoring docs and Markdown, or workflow_dispatch on dev)
├─ plan                       .github/release/plan.sh: version, channel, tag, notes URL
├─ build-web                  apps/wrath-ui/web/build.sh static bundle                 [build]
├─ build-linux-{x64,arm64}    wrathd, wrath, wrath-mcp + web UI + systemd deploy files [build]
├─ build-macos-{arm64,x64}    wrathd, wrath, wrath-mcp + web UI + launchd deploy file  [build]
├─ build-macos-app            apps/wrath-ui/macos/bundle.sh unsigned Wrath.app (arm64) [build]
├─ build-docker-{amd64,arm64} OCI .tar exports + .github/scripts/check-docker.sh       [build]
├─ verify-tarball             unpacks linux-x64 tarball, checks /v1/health and /       [build]
├─ sign-macos                 Developer ID sign, notarize, staple, package .dmg + .zip [release]
├─ verify-macos               codesign, Gatekeeper spctl, stapler, and --version check [build]
├─ attest                     Sigstore provenance over tarballs, OCI tars, .dmg, .zip  [release]
├─ publish-ghcr               multi-arch index (crane) to ghcr.io/anomalyco/wrath      [release]
├─ publish-release-service    OIDC publish to https://anoma.ly/release (hub + desktop) [release]
└─ github                     tag v<version> last + GitHub Release (beta/stable)       [release]
                              check: push and delete throwaway v0.0.0-test-<run> tag
```

## Channels

| Channel | Trigger | Version | Published targets |
| --- | --- | --- | --- |
| `check` | `workflow_dispatch` on `dev` (default) | `0.0.0-dev-<run>` | None (dry-run GHCR index check, dry-run release service check, throwaway `v0.0.0-test-<run>` tag push and delete; skips macOS signing cleanly until `MACOS_SIGNING=true` is set) |
| `dev` | `push` to `dev` (ignoring `docs/**` and `**.md`) or manual dispatch | `0.0.0-dev-<run>` | `ghcr.io/anomalyco/wrath` (`dev`, `0.0.0-dev-<run>`, `sha-<short>`), `https://anoma.ly/release` (`wrath/hub/dev` and `wrath/desktop/dev`; requires `MACOS_SIGNING=true`) |
| `beta` | `workflow_dispatch` on `dev` | `<X.Y.Z-beta.N>` | Same plus `ghcr.io/anomalyco/wrath:beta`, `https://anoma.ly/release` (`wrath/hub/beta` and `wrath/desktop/beta`), tag `v<version>`, GitHub prerelease |
| `stable` | `workflow_dispatch` on `dev` | `<X.Y.Z>` | Same plus `ghcr.io/anomalyco/wrath:latest` and `<X.Y>`, `https://anoma.ly/release` (`wrath/hub/stable` and `wrath/desktop/stable`), tag `v<version>`, Latest GitHub Release |

Tags never trigger workflows. The `github` job tags `v<version>` only after GHCR and release-service publishing have both succeeded, so a failed run leaves no tag behind.

## Credentials, variables, and OIDC

No static repository secrets are stored in GitHub. Signing credentials come from AWS Secrets Manager over GitHub OIDC (`arn:aws:iam::604439173067:role/github/wrath-release`, configured in `anomalyco/secrets`), using step-scoped AWS credentials (`output-env-credentials: false`, `output-credentials: true`) passed only to `.github/release/with-secrets.sh`, which masks every line, drops the AWS session, and invokes `.github/release/macos-credentials.sh`.

| Job | Environment | Permissions | Mechanism |
| --- | --- | --- | --- |
| Build and verify jobs | none | `contents: read` | None |
| `sign-macos` | `release` | `contents: read`, `id-token: write` | AWS OIDC (`role/github/wrath-release`) reading `shared/APPLE_SIGNING_CERTIFICATE` and `shared/APPLE_NOTARY_KEY` (team `5NZ4Q7NXJ4`) |
| `attest` | `release` | `contents: read`, `id-token: write`, `attestations: write` | GitHub OIDC (Sigstore) |
| `publish-ghcr` | `release` | `contents: read`, `packages: write`, `id-token: write`, `attestations: write` | `GITHUB_TOKEN` + Sigstore |
| `publish-release-service` | `release` | `contents: read`, `id-token: write`, `attestations: read` | Pure GitHub OIDC via vendored `.github/release/release-client.sh` |
| `github` | `release` | `contents: write`, `attestations: read` | `GITHUB_TOKEN` |

### Non-secret variables (`release` environment or repository variables)

Set these variables in the `release` environment (or as repository variables) to enable signed and notarized macOS desktop builds:

| Variable | Value | Purpose |
| --- | --- | --- |
| `MACOS_SIGNING` | `true` | Gate for `sign-macos`. Until set to `true`, `channel=check` succeeds without signing while `dev`, `beta`, and `stable` fail before publishing. |
| `APPLE_NOTARY_KEY_ID` | App Store Connect API key ID | Passed to `xcrun notarytool` for notarizing `Wrath.app` and the `.dmg`. |
| `APPLE_NOTARY_ISSUER_ID` | App Store Connect API issuer UUID | Passed to `xcrun notarytool` for notarizing `Wrath.app` and the `.dmg`. |

All third-party GitHub Actions across `.github/workflows/ci.yml`, `.github/workflows/verify-adapter.yml`, `.github/workflows/release.yml`, `.github/release/upload/action.yml`, and `.github/release/download/action.yml` are pinned to full 40-character commit SHAs.

## macOS signing and notarization

`build-macos-app` builds `Wrath.app` for `aarch64-apple-darwin` using `apps/wrath-ui/macos/bundle.sh`, checks that `apps/wrath-ui/macos/wrath.entitlements` matches `.github/release/wrath.entitlements`, verifies `Wrath.app/Contents/MacOS/Wrath --version`, and uploads the unsigned bundle archive with its `SHA256SUMS` digest.

`sign-macos` runs in `environment: release` with a sparse checkout of `.github/release/` only:

1. Imports `shared/APPLE_SIGNING_CERTIFICATE` into a throwaway keychain and writes `shared/APPLE_NOTARY_KEY` (`.p8`) with `umask 077` via `.github/release/with-secrets.sh` and `.github/release/macos-credentials.sh`.
2. Verifies `Wrath.app` contains only the expected `arm64` Mach-O executable (`Contents/MacOS/Wrath`) and matching `Info.plist` (`ai.opencode.wrath`, `$WRATH_VERSION`).
3. Signs `Wrath.app` inside-out with Developer ID Application, hardened runtime (`--options runtime`), secure timestamp (`--timestamp`), and `.github/release/wrath.entitlements`.
4. Submits `Wrath.app` to `xcrun notarytool submit --wait`, staples and validates the ticket on `Wrath.app`, packages `wrath-<version>-macos-arm64.zip` and `wrath-<version>-macos-arm64.dmg` (APFS ULFO with `/Applications` symlink), signs and notarizes the `.dmg`, and staples and validates the `.dmg`.
5. Deletes the throwaway keychain and temporary credentials directory in an `if: always()` step.

`verify-macos` then runs unprivileged on `macos-15` to verify `xcrun stapler validate`, `spctl --assess --type open` on the `.dmg`, byte-for-byte identity between the `.dmg` and `.zip` copies of `Wrath.app`, `codesign --verify --deep --strict --verbose=2`, team ID and hardened-runtime flags, `spctl --assess --type execute --verbose=4`, `xcrun stapler validate` on `Wrath.app`, and `Wrath.app/Contents/MacOS/Wrath --version`.

## Artifacts

Each release tarball (`wrath-<version>-<target>.tar.gz` for `linux-x64`, `linux-arm64`, `macos-arm64`, and `macos-x64`) contains only allow-listed files assembled by `scripts/package-release.sh` and verified again by `.github/release/assemble.sh`:

- `bin/wrathd`, `bin/wrath`, `bin/wrath-mcp`
- `share/wrath/ui/` (static web bundle discovered automatically beside `bin/wrathd`)
- `deploy/` (`install.sh`, `uninstall.sh`, `systemd/` on Linux; `macos/start-at-login.sh` on macOS)
- `LICENSE-APACHE`, `LICENSE-MIT`

The macOS desktop release ships signed, notarized, and stapled `Wrath.app` (Apple Silicon `arm64`):

- `wrath-<version>-macos-arm64.dmg` (published on `https://anoma.ly/release/wrath/desktop/<channel>` as target `macos-arm64-dmg`, filename `Wrath.dmg`)
- `wrath-<version>-macos-arm64.zip` (published on `https://anoma.ly/release/wrath/desktop/<channel>` as target `macos-arm64`, filename `Wrath.zip`)

All hub tarballs and macOS desktop artifacts are included in `SHA256SUMS`, attested in `attestation.sigstore.json`, published to `https://anoma.ly/release` (`--app wrath --artifact hub` and `--app wrath --artifact desktop`), and attached to beta/stable GitHub Releases.

The multi-arch container image `ghcr.io/anomalyco/wrath` ships `linux/amd64` and `linux/arm64` with `wrathd`, `wrath`, `wrath-mcp`, and `/usr/share/wrath/ui`.

## Cutting a release

1. Confirm workspace versions match in `Cargo.toml` (`[workspace.package]`) and `apps/wrath-ui/Cargo.toml` (`[package]`).
2. Add release notes at `docs/releases/<version>.md` (for example [docs/releases/0.1.0-beta.1.md](releases/0.1.0-beta.1.md)) and merge to `dev`.
3. Run a full dry run on `dev`:

   ```sh
   gh workflow run release.yml -R anomalyco/wrath --ref dev -f channel=check
   ```

4. Dispatch the beta or stable release from `dev`:

   ```sh
   gh workflow run release.yml -R anomalyco/wrath --ref dev -f channel=beta -f version=0.1.0-beta.1
   ```

5. Verify the published GitHub Release assets (`SHA256SUMS` and `gh attestation verify`), macOS DMG/ZIP Gatekeeper checks, and the multi-arch GHCR manifest (`ghcr.io/anomalyco/wrath`).

## One-time repository setup

1. Create branch ruleset `release boundary (.github needs Dax)` on `refs/heads/dev` requiring pull requests and code-owner review (`.github/CODEOWNERS`), with `@thdxr` as bypass actor.
2. Create GitHub Actions environment `release` restricted to selected branch `dev` with no required reviewers and no static secrets.
3. Add environment variables `MACOS_SIGNING=true`, `APPLE_NOTARY_KEY_ID`, and `APPLE_NOTARY_ISSUER_ID` in the `release` environment once `arn:aws:iam::604439173067:role/github/wrath-release` is deployed from `anomalyco/secrets`.
4. Under repository Actions settings, enable **Require actions to be pinned to a full-length commit SHA**.
5. Register `wrath` (`artifacts: hub, desktop`, channels `dev`, `beta`, `stable`) in `anomalyco/release` so `publish-release-service` OIDC sessions are accepted on `https://anoma.ly/release`.
6. After the first container push, confirm `ghcr.io/anomalyco/wrath` is linked to `anomalyco/wrath` and set package visibility to Public.
