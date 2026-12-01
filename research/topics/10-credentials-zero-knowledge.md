# Credentials and a server that knows nothing

## Summary

- Home Assistant keeps OAuth tokens in config entry data, written as plain JSON to `.storage/core.config_entries`, and OAuth client secrets in `.storage/application_credentials`; the store helper writes 0644 unless a private flag is set, and the config entry store does not set it [1][3][5][6][7].
- Token refresh is centralised in one helper that serialises refreshes per entry behind a lock and maps failures to reauthentication (4xx) or retry (429, 5xx) [1][3].
- The OAuth specifications now supply what is needed to avoid a central holder of usable secrets: PKCE for public clients, the device grant for headless boxes, DPoP sender-constraining, and token exchange for delegation [11][12][13][14][15].
- Four ways exist to make a secret usable by exactly one adapter: descriptor-scoped credentials handed to a process (systemd), write-only sealing to a recipient key (Sealed Secrets), non-exportable keys (Secure Enclave, KMS, TPM), and possession-bound capability tokens (DPoP, Biscuit, macaroons) [12][16][18][23][24][25][30].
- Recommendation: the core stores credential handles and metadata only; the owning adapter holds the secret; a broker adapter mints short-lived scoped capabilities; secret values never enter an event, a flow, a log or a model context.

## How it works

"Server knows nothing" here means the core holds no secret material and no key that decrypts it. It is not zero-knowledge in the cryptographic sense; a machine running an adapter can still be compromised. The design question is what a compromised core, a stolen disk, or a malicious adapter each gets.

### Home Assistant: one config directory, one trust boundary

Home Assistant's unit of persisted configuration is the config entry: data created by a UI-driven config flow, stored by the core, reloaded at startup [2]. Integrations that talk to a cloud account implement an OAuth 2.0 config flow on a shared helper that supports the authorization code flow, a PKCE variant, and the device grant [1].

The token lifecycle is explicit in the source. The token is a dictionary stored as `token` inside the config entry's data. A session wrapper reads it from there, treats it as valid while `expires_at` is more than 20 seconds away, and otherwise refreshes it under a per-entry lock and writes the new token back onto the entry [3]. That write-back goes through the config entry manager, so it lands in the same persisted record as the rest of the integration's configuration [3][5]. The lock matters: with rotating refresh tokens two concurrent refreshes can invalidate each other [11].

Failure handling is centralised. A 4xx response other than 429 means the grant is gone and starts reauthentication; 429 and 5xx are transient and lead to a retry; a response with no usable token is a connection problem [1]. The quality scale requires reauthentication to be reachable from the UI, so a revoked account produces a prompt rather than a silently dead entry [10].

Client credentials are handled separately from user tokens. An integration declares a dependency on the `application_credentials` component and supplies its authorization and token endpoints; the user registers their own OAuth client with the provider and pastes the client ID and secret into Home Assistant [1]. This is mandatory for OAuth integrations; linking through Nabu Casa's cloud, where the project owns the registration, is the recommended alternative [1]. PKCE implementations may run with an empty client secret, i.e. as a public client [1]. The device grant is explicitly public: requests carry the client ID and never a secret, and a token response without `expires_in` is treated as valid for ten years so providers issuing non-expiring tokens keep working [3].

Where the bytes sit:

| What | Where | Protection |
| --- | --- | --- |
| Access and refresh tokens | `token` in config entry data, storage key `core.config_entries` [3][5] | JSON in `.storage`; 0644 unless the store sets a private flag, which the config entry store does not [5][6][7] |
| OAuth client ID and secret | `.storage/application_credentials`, same store helper [4][6] | Same file-level protection |
| YAML secrets | `secrets.yaml`, referenced with `!secret` [8] | The docs present this as separation from a plain-text `configuration.yaml`, not encryption [8] |
| Backups | Installation archive | AES-128, encrypted by default since 2025.1, with a mandatory generated key [9] |

The 2025.1 release notes give the reason: backups "not only contain the access credentials to your smart home devices but also the history of your home" [9]. Home Assistant therefore encrypts credentials at rest only in the backup copy; live config storage is readable JSON. Inference, not a documented promise: since all integrations run in one process over one directory, nothing stops one reading another's token. The trust boundary is the host, not the integration.

### What the OAuth specifications require

A refresh token is the valuable half of a grant: it carries the full consented scope, is not bound to a particular resource, and an attacker who replays it can mint access tokens [11]. RFC 9700 (Best Current Practice 240, January 2025) restates the baseline as confidentiality of refresh tokens in transit and in storage, and requires authorization servers to detect replay for public clients by sender-constraining or rotating refresh tokens [11].

- **PKCE** (RFC 7636) is mandatory for public clients and recommended for confidential ones, because it also blocks authorization code injection and CSRF [11].
- **Native apps** should run authorization in an external user agent, not an embedded web view [13].
- **The device grant** (RFC 8628) serves devices with no browser or too little input, moving user interaction to a separate device [14].
- **DPoP** (RFC 9449) binds a token to a client key pair: each use carries a signed proof, so a stolen token is useless without the private key, and a non-extractable key makes exfiltrated tokens alone unusable [12].
- **Token exchange** (RFC 8693) obtains a token for a downstream service and separates delegation (the caller keeps its identity, annotated as acting for someone) from impersonation (the caller becomes the subject) [15].

Home Assistant also demonstrates a redirect decision worth copying or rejecting deliberately: when the "my" component is loaded the default callback is a hosted URL under `my.home-assistant.io`, otherwise the instance's own base URL plus a fixed path [3]. A hosted redirector removes the need for every installation to be reachable during setup, at the cost of a third party in the authorization path.

### Where secrets can live

| Store | What it is | Who can decrypt | Notes |
| --- | --- | --- | --- |
| macOS / iOS keychain | SQLite database managed by `securityd`; per-item access decided from the calling process's entitlements [17] | The authorised app on that device; ACLs are evaluated inside the Secure Enclave and the secret key round-trips through it [17] | Entitlement-based, so a daemon needs a signed identity; "this device only" classes block migration [17] |
| Linux Secret Service | D-Bus API with service, collection, item and session objects, plus locking and prompts; current document is a 0.2 draft dated 2026-11-20 [20] | Any client that can reach the session bus and unlock the collection | Fine on a desktop session; awkward for a headless service with no unlocked keyring |
| Windows DPAPI | Encrypts a blob so typically only a user with the same logon credential on the same computer can decrypt it; a machine-scope flag widens that to any user on the box [19] | That user profile, or any user under the machine flag [19] | Ties secrets to a profile; service accounts need thought |
| systemd credentials | Files handed to a service at activation, read via `$CREDENTIALS_DIRECTORY`; kernel access check per read, no inheritance by child processes, non-swappable memory, optional TPM2 sealing [16] | Only the service's user; other services cannot see them under file-system namespacing [16] | Closest thing to "only this adapter" on Linux; needs no code beyond reading a file |
| age | File format: a random file key per file, wrapped separately per recipient, pluggable recipient types [26] | Holders of any listed identity | Good for at-rest files and sealing to a machine key; no access control once decrypted |
| SOPS | Encrypts leaf values of YAML, JSON, ENV and INI, using the tree for integrity, with a MAC; keys from KMS, age, PGP or Vault [27][29] | Holders of the wrapping key | Good for config in git; still plaintext in the reading process |
| Vault / OpenBao | Server with an encryption barrier in front of untrusted storage; starts sealed and needs unseal shards (Shamir by default) or a KMS/HSM [21] | The server once unsealed; clients by policy | Strong, but another always-on service and another bootstrap secret |
| Cloud KMS / HSM | Keys generated inside an HSM and designed never to be exported in plaintext; decryption inside the HSM [30] | Callers authorised by key policy, and the HSM [30] | Root of trust off the box, at the cost of a network dependency |
| Secure Enclave / TPM | Hardware key store that generates keys internally and performs operations with them; Apple keys must be created inside and existing keys cannot be imported [18] | The hardware, gated by access control and optionally biometrics [18] | Best "the key never exists in RAM" story on client hardware; not portable |

Three properties get conflated and should not be: encryption at rest (age, SOPS, an encrypted backup), access control on read (keychain, Secret Service, systemd), and non-exportability (Secure Enclave, KMS, TPM). Only the third survives a fully compromised host, and only for keys generated inside the hardware.

### Making a secret usable by exactly one adapter

**Descriptor-scoped credentials.** systemd passes a credential as a file whose path is in an environment variable, checks access on every read rather than at open, does not propagate it to child processes, keeps it out of swap, and can encrypt it with a key derived from a local TPM2 chip or from a host key so it is unreadable at rest [16]. The unit of protection is the service, which maps onto one adapter process.

**Write-only sealing.** Sealed Secrets encrypts to a controller's public key, so anyone can deposit a secret and only the controller can decrypt it; the project calls the result a "write only" device, and binds each sealed value to its namespace, and by default its name, so it cannot be moved somewhere the depositor can read [23]. The platform equivalent is sealing each credential to the identity key of the instance that will use it.

**Non-exportable keys.** A Secure Enclave key is created inside the hardware, limited to NIST P-256, usable only through sign and key-agreement operations; there is deliberately no way to import or export plaintext key material [18]. AWS KMS has the same shape: the HSM backing key is generated on an HSM and designed never to leave it in plaintext, with decryption performed inside the HSM [30].

**Possession-bound tokens.** DPoP binds a token to a public key and requires a fresh proof per request, so a database dump of tokens cannot be replayed without the private key [12]. It is the one pattern where the core can hold a token and still not spend it.

**Capability tokens.** A macaroon is a bearer token whose caveats are chained HMACs: the holder can append restrictions but not remove them, and third-party caveats can require another service to discharge a predicate [24]. The catch is in the same document: the issuer can verify the proof, "but others cannot" [24]. Verification needs the root key, which in a local-first system means sharing it or calling home. Biscuit fixes this: anyone with the root public key can verify, attenuation is offline, and a sealed variant stops further attenuation [25]. Both beat handing over a provider credential, because damage is bounded by scope and expiry rather than by the account.

**Wrapping.** Vault's response wrapping returns a single-use token with its own, usually shorter, lifetime in place of the secret; exactly one party can unwrap it, and a party that cannot learns something is wrong [22]. This is how a broker should hand a secret to an adapter across an untrusted channel.

| Mechanism | Protects against | Does not protect against |
| --- | --- | --- |
| systemd credential | Other services, child processes, disk and swap [16] | Root on the host, or a compromised adapter |
| Sealed secret | Anyone reading the stored blob, including the author [23] | The controller once it decrypts; a stolen controller key |
| Secure Enclave / KMS | Key extraction, even with full disk access [18][30] | Being asked to sign for an attacker through a compromised caller |
| DPoP | Token replay after a database theft [12] | A compromised adapter holding the key |
| Macaroon / Biscuit | Over-broad delegation and unbounded lifetime [24][25] | The provider credential behind the capability, if it leaks separately |

### The bootstrap problem

Every scheme rests on one secret it cannot itself protect. SOPS's security notes name it: the hard part is "establishing the initial trust of a system that just joined the infrastructure", done in practice by a human approving it or by delegating trust to a cloud role model [28]. Vault says the same operationally: it starts sealed and needs enough unseal shards, or a KMS/HSM, before decrypting anything [21]. systemd acquires credentials from the host at activation — a file, another service over a socket, the hypervisor, UEFI, or an instance metadata service [16].

So the design must answer what a freshly installed adapter presents to receive its first secret: a human approval, a machine identity issued at install, or a cloud role. There is no fourth option that avoids a root of trust.

### Licences

Vault is Business Source License 1.1 from version 1.15.0, changing to MPL 2.0 four years after publication [31]; OpenBao is the MPL 2.0 fork [32]. SOPS is MPL 2.0 and a CNCF sandbox project since 2023 [29]; age is BSD-3-Clause [33].

## What it means for Totem

**Adapters.** A credential belongs to the adapter that owns the connection, not to the core. Principle 8 already says adapters hold the secure connections; the consequence is that a credential is private adapter state, addressed from outside only by an opaque handle. An adapter that wants to share access does not share its secret; it exposes an input that mints a capability.

**Flows.** A flow wires adapter outputs to adapter inputs, and a flow is data that can be exported, displayed and edited. It therefore never carries a secret. It carries a handle the receiving adapter can resolve only if it owns it, or a short-lived capability with a scope, expiry and audience. That is what keeps flows safe to show in a UI and to an agent.

**Events.** Credential lifecycle is eventful; secret values are not. "Granted", "refreshed", "expiring in three days", "refresh failed", "revoked", "use denied for this flow" are worth recording; an access token never is. Principle 3 says everything emits events, so the rule needs stating the other way round: an event payload is broadcast to every subscriber and so can never contain secret material. Audit records name the handle, adapter, flow, principal and outcome — enough to answer "who used this" without answering "what was it".

**Things.** A credential can be a thing whose parameters are subject, scopes, issuer, expiry and last use: metadata a dashboard or an agent may read. The secret is not a parameter, because parameters are observable state. A person is also a thing, and that is how reauthentication fits without a special case: an adapter emits `credential.reauth_required`, and a flow asks a person thing to approve, as it would ask any other thing to do something.

**Principle 8, read strictly.** "The server knows nothing by default" is achievable for the core, not for the machine. The honest version: the core holds no secret material, no key that unwraps it, and no code path that turns a handle into a usable credential. Storage adapters may persist handles, metadata and events. Adapters persist their own secrets wherever they were configured — which is why removing the storage adapter does not lose credentials. They were never in it.

## Design implications

1. **Store handles in the core, secrets in adapters.** Persist at most an adapter ID, credential name, subject, granted scopes, expiry and revocation ID — nothing replayable. The test for the design: export the core's database and confirm it cannot reach any provider.

2. **Define one secret-provider interface and make every store an adapter behind it** — OS keychain, systemd credentials, age, SOPS, Vault/OpenBao, cloud KMS. The core declares the interface and must not link a particular store, for the same reason it must not link a particular protocol.

3. **Give every adapter instance an identity key pair at install and seal secrets to it.** The Sealed Secrets shape: the platform can hand an instance a blob only that instance can open [23]. Reinstalling creates a new key and old blobs become inert, which turns uninstall into real revocation.

4. **Ship a credential-broker adapter for OAuth, and never expose the refresh token through it.** The broker owns the client registration, runs authorization code with PKCE or the device grant, refreshes, and exposes one operation: mint a capability for a named scope and audience. PKCE always, even for confidential clients, because the BCP recommends it and it costs nothing [11].

5. **Serialise refresh per credential.** One in-flight refresh per handle with waiters is not an optimisation; with rotating refresh tokens a second concurrent refresh can invalidate the first [11], and Home Assistant does exactly this with a per-entry lock [3].

6. **Make reauthentication a flow, not an exception.** Emit an event, let a flow involve a person thing, and keep the credential in a visible "needs attention" state. Home Assistant makes this mandatory for the same reason: a revoked account should produce a prompt, not a dead integration [10].

7. **Prefer capabilities over credentials at every boundary.** For a flow acting on one thing, mint a Biscuit scoped to that thing, action, adapter and a short expiry rather than passing the provider token [25]. Prefer Biscuit to macaroons because verification needs only a public key, so it works offline; macaroon verification needs the issuer's root key [24][25].

8. **Bind tokens to the adapter's key where the provider supports it.** With DPoP the core can store and route a token it cannot spend [12]; where a provider does not support it, treat the token as a bearer secret and keep it out of the core entirely.

9. **Keep secrets out of the event schema by construction.** A secret type that serialises to a fixed placeholder, cannot be formatted into a log line, and is rejected by the event encoder. Redaction rules fail eventually; a type that cannot be serialised does not.

10. **Declare credential requirements in the adapter manifest.** Type (authorization code, device grant, API key, basic, mTLS), scopes, whether setup needs a person, whether it can reauthorise headlessly, and what the redirect needs. Home Assistant gets real mileage from this: the manifest dependency plus an authorization-server declaration is what lets one UI drive every OAuth integration [1].

11. **Decide the redirect endpoint per deployment mode.** An authorization code flow needs a browser to land somewhere. Per-adapter loopback listeners need no infrastructure and no third party; a hosted redirector works behind NAT but puts someone else in the authorization path [3].

12. **Audit credential use, not just credential changes.** Record handle, adapter, flow, principal, action, outcome and time for every use. Use token exchange's actor model as the vocabulary: a delegated action names both subject and actor, so "the agent did this on behalf of a person" is representable [15].

13. **Publish the threat model.** State what a compromised core gets (handles and metadata), a compromised adapter (its own secrets and whatever its capabilities allow), a stolen disk (sealed blobs without the instance key), and a stolen backup. Home Assistant's release notes show the value of saying this plainly [9].

14. **Do not invent a secret format.** Use age for files and SOPS for structured config so existing tooling keeps working [26][27], behind the secret-provider interface rather than a Totem envelope.

## Open questions

1. **Who owns the OAuth client registration?** Home Assistant supports both: users register their own client as the mandatory baseline, and Nabu Casa provides shared credentials as a convenience [1]. Shipping Totem's own client means owning rate limits, provider terms and abuse liability; requiring user registration means every setup starts in a developer console. Recommendation: user-supplied first, with the client ID configurable per instance so a hosted offering can be added later without a schema change.

2. **Is the default install allowed to create a key it cannot export?** If the instance key lives only in a TPM or Secure Enclave, a motherboard failure loses every sealed credential. Options: an exportable key file plus passphrase, a hardware key with an explicit "credentials are lost if this machine dies" warning, or both. Recommendation: exportable key in the OS store by default, hardware binding as opt-in hardening.

3. **Do credentials belong to the instance or to a person?** Layered permissions imply more than one principal, but an OAuth grant is usually per account, not per platform user. Recommendation: instance-owned credentials with per-principal grants to *use* them, so revoking a person does not require reauthorising the account.

4. **Can an agent ever see a secret?** An agent may need to act with a credential but should never read one. Capabilities solve the action case; there is no safe read case. Recommendation: no read path in the API at all, for any principal.

5. **What happens when the core is offline?** Local-first means a capability may stay usable while the core is down, which conflicts with central revocation. Options: capabilities valid only while the core is reachable, or an offline grace period bounded by expiry. Recommendation: expiry-bounded offline use with revocation at next contact, and the trade-off documented.

6. **Does Totem need macaroons at all?** Biscuit covers attenuation with public-key verification and has a Rust implementation; macaroons add third-party discharge but need the root key to verify [24][25]. Recommendation: Biscuit only, unless a provider already speaks macaroons.

7. **What is the retention rule for audit events?** Credential-use records are the security-relevant part of the stream, but principle 8 says nothing is stored without a storage adapter, so a purely real-time system has no audit trail. Recommendation: the audit sink is its own adapter with its own retention, so real-time operation can still keep a security log elsewhere.

8. **Where does the first secret come from on a headless box with no TPM?** Options: an operator-placed file, a systemd credential from the host, or a cloud instance identity [16][28]. Recommendation: any of the three, but the install flow must state which one it used, because that is the real trust anchor for everything sealed afterwards.

## Sources

1. https://contributors.home-assistant.io/core/integrations/oauth2/
2. https://contributors.home-assistant.io/core/integrations/config-entries/
3. https://github.com/home-assistant/core/blob/dev/homeassistant/helpers/config_entry_oauth2_flow.py
4. https://github.com/home-assistant/core/blob/dev/homeassistant/components/application_credentials/__init__.py
5. https://github.com/home-assistant/core/blob/dev/homeassistant/config_entries.py
6. https://github.com/home-assistant/core/blob/dev/homeassistant/helpers/storage.py
7. https://github.com/home-assistant/core/blob/dev/homeassistant/util/file.py
8. https://www.home-assistant.io/docs/configuration/secrets/
9. https://www.home-assistant.io/blog/2025/01/03/release-20251/
10. https://contributors.home-assistant.io/core/quality-scale/reauthentication-flow/
11. https://www.rfc-editor.org/rfc/rfc9700.txt
12. https://www.rfc-editor.org/rfc/rfc9449.txt
13. https://www.rfc-editor.org/rfc/rfc8252.txt
14. https://www.rfc-editor.org/rfc/rfc8628.txt
15. https://www.rfc-editor.org/rfc/rfc8693.txt
16. https://systemd.io/CREDENTIALS/
17. https://support.apple.com/guide/security/keychain-data-protection-secb0694df1a/web
18. https://developer.apple.com/documentation/security/protecting-keys-with-the-secure-enclave
19. https://learn.microsoft.com/en-us/windows/win32/api/dpapi/nf-dpapi-cryptprotectdata
20. https://specifications.freedesktop.org/secret-service/latest/
21. https://developer.hashicorp.com/vault/docs/internals/architecture
22. https://developer.hashicorp.com/vault/docs/concepts/response-wrapping
23. https://github.com/bitnami-labs/sealed-secrets
24. https://github.com/rescrv/libmacaroons
25. https://github.com/biscuit-auth/biscuit/blob/main/SPECIFICATIONS.md
26. https://github.com/C2SP/C2SP/blob/main/age.md
27. https://getsops.io/docs/reference/
28. https://getsops.io/docs/security/
29. https://github.com/getsops/sops
30. https://docs.aws.amazon.com/kms/latest/developerguide/concepts.html
31. https://github.com/hashicorp/vault/blob/main/LICENSE
32. https://github.com/openbao/openbao/blob/main/LICENSE
33. https://github.com/FiloSottile/age/blob/main/LICENSE
