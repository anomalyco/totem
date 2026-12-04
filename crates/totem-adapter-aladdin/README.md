# totem-adapter-aladdin

Genie Aladdin Connect garage doors. The code documentation (`cargo doc -p totem-adapter-aladdin`)
describes the codec, the three API modes and command confirmation; setting it up is in
[docs/integrations.md](../../docs/integrations.md#genie-aladdin-connect). This file records what
the code cannot: how much of the vendor surface has been checked, and against what.

## Verified

Against the vendor's partner documentation (see Sources):

- The OAuth2 refresh grant is a form-encoded `POST` to `/oauth2/token` with
  `grant_type=refresh_token`, `client_id` and `refresh_token`; the response carries
  `access_token`, `token_type`, `expires_in` and, on rotation, a new `refresh_token` that
  replaces the old one. Access tokens are short-lived (one hour in the documented example).
- Every call carries `Authorization: Bearer <access token>` and an API-key header.
- The Partner API is device-oriented: `GET /devices` returns devices with their doors nested.
  A door command is `POST /devices/{deviceId}/doors/{doorIndex}/command` with
  `{"command": "open"}` or `{"command": "close"}`; the vendor accepts no other command.
- Documented door fields include `id`, `name`, `status`, `link_status` and a battery reading;
  the status vocabulary includes `open`, `opening`, `closed`, `closing`, `timeout_opening`,
  `timeout_closing` and `unknown`; the link vocabulary includes `connected` and `not_config`.
- A door command is answered with a bare `200` and no body: received, not done.
- The vendor sets a default quota on the order of ten thousand requests a day plus a rate
  limit, and recommends webhooks over polling.

## Inferred, not verified

Treat these as unconfirmed until checked against a real account:

- Neither Genie mode has been exercised against a live account. `LegacyRest` is this crate's
  own placeholder surface, not a vendor path.
- The `GenieMobile` body (`{"command_key":"OpenDoor"|"CloseDoor"}`), its integer `door_status`
  table and its numeric `fault` code are not from any cited vendor document.
- The `stopped` state word is not in the published vocabulary.
- `door_number`, `doorNumber` and `battery_level` are accepted as aliases so older recordings
  decode; only the vendor spellings are documented.
- This is a poll adapter. Given the quota and the webhook advice, a webhook-driven stream
  adapter would fit the vendor better, and confirming a command costs extra status reads.

## Sources

- Genie partner integration documentation (OAuth 2.0 flow, token endpoint, refresh grant,
  device discovery, door state values, command endpoint, webhook guidance, usage limits):
  <https://partners.dev.smartgarage.systems/>
- RFC 6749, section 6 (refreshing an access token):
  <https://datatracker.ietf.org/doc/html/rfc6749#section-6>
- RFC 6749, section 5.1 (successful token response fields):
  <https://datatracker.ietf.org/doc/html/rfc6749#section-5.1>
- Inferred, not documented: the vendor's `/oauth2/token` path and token responses are
  consistent with Amazon Cognito, so these are background reading for the refresh grant;
  nothing says Cognito is the identity provider, and this crate does not depend on it:
  <https://docs.aws.amazon.com/cognito/latest/developerguide/token-endpoint.html>,
  <https://docs.aws.amazon.com/cognito/latest/developerguide/federation-endpoints-oauth-grants.html>
