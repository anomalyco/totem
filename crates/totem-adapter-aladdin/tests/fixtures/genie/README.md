# Genie response fixtures

These bodies are hand-built in the shape of the Genie partner documentation (`partner_*`) and
of the mobile API Gateway shape this crate assumes (`mobile_*`). They carry the extra fields a
real device list is expected to carry (serials, signal strength) so the codec is shown to ignore
them. None of them was recorded from a live Genie account yet.

To record real bodies, run the ignored live smoke test with a real account:

```sh
GENIE_BASE_URL=https://... GENIE_TOKEN=... GENIE_API_KEY=... \
  cargo test -p totem-adapter-aladdin --test live_genie_smoke -- --ignored --nocapture
```

It prints the raw `GET /devices` body. Replace device ids, serials and names before saving it
here, and add a replay test in `genie_recorded_fixtures.rs`.
