#!/usr/bin/env bash
# Count Rust source lines, excluding tests directories and rustfmt-style test modules.
# Lower a ceiling when splitting a file. Remove it once the file fits in 1500 lines.
# The baseline is "lines path", with paths relative to the repository root.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
export LC_ALL=C

baseline() {
  cat <<'LIMITS'
1618 apps/wrath-ui/src/devices/model.rs
2741 apps/wrath-ui/src/lib.rs
6894 apps/wrath-ui/src/state.rs
2508 apps/wrath-ui/src/view/routines.rs
1699 crates/wrath-adapter-aladdin/src/codec.rs
2575 crates/wrath-adapter-backup/src/adapter.rs
1646 crates/wrath-adapter-camera/src/adapter.rs
2308 crates/wrath-adapter-camera/src/onvif.rs
1694 crates/wrath-adapter-cast/src/codec.rs
1636 crates/wrath-adapter-config/src/adapter.rs
2417 crates/wrath-adapter-config/src/model.rs
2487 crates/wrath-adapter-config/src/store.rs
2705 crates/wrath-adapter-esphome/src/adapter.rs
1914 crates/wrath-adapter-esphome/src/proto.rs
4750 crates/wrath-adapter-flow/src/lib.rs
1711 crates/wrath-adapter-flow/src/simulate.rs
2117 crates/wrath-adapter-ha-bridge/src/adapter.rs
2058 crates/wrath-adapter-helpers/src/groups.rs
1759 crates/wrath-adapter-helpers/src/proxy.rs
4219 crates/wrath-adapter-homekit-controller/src/projection.rs
3744 crates/wrath-adapter-homekit/src/mapper.rs
2727 crates/wrath-adapter-homekit/src/server.rs
1559 crates/wrath-adapter-hue/src/pairing.rs
2917 crates/wrath-adapter-hue/src/pure_codec.rs
2121 crates/wrath-adapter-matter/src/adapter.rs
2102 crates/wrath-adapter-matter/src/native/adapter.rs
2048 crates/wrath-adapter-matter/src/native/project.rs
2553 crates/wrath-adapter-mqtt/src/codec.rs
1712 crates/wrath-adapter-recorder/src/store.rs
1770 crates/wrath-adapter-sdk/src/app.rs
3960 crates/wrath-adapter-setup/src/flows.rs
2208 crates/wrath-adapter-voice/src/intent.rs
2127 crates/wrath-adapter-zigbee/src/codec.rs
2640 crates/wrath-adapter-zwave/src/adapter.rs
1522 crates/wrath-adapter-zwave/src/controller.rs
1577 crates/wrath-adapter-zwave/src/protocol.rs
2717 crates/wrath-cli/src/everyday.rs
1586 crates/wrath-core/src/adapter.rs
1652 crates/wrath-core/src/bus.rs
1794 crates/wrath-core/src/grant.rs
5841 crates/wrath-core/src/kernel.rs
2166 crates/wrath-daemon/src/admin.rs
2230 crates/wrath-daemon/src/backup.rs
2343 crates/wrath-daemon/src/catalog.rs
8870 crates/wrath-daemon/src/config.rs
1596 crates/wrath-daemon/src/main.rs
5549 crates/wrath-daemon/src/runtime.rs
1573 crates/wrath-matter/src/case.rs
1579 crates/wrath-matter/src/cert.rs
2898 crates/wrath-matter/src/clusters.rs
2912 crates/wrath-matter/src/controller.rs
1801 crates/wrath-matter/src/im.rs
1745 crates/wrath-matter/src/sim.rs
3004 crates/wrath-plugin-host/src/engine.rs
2399 crates/wrath-relay/src/crypto.rs
3318 crates/wrath-relay/src/household.rs
1770 crates/wrath-relay/src/http1.rs
2622 crates/wrath-relay/src/hub_tunnel.rs
2631 crates/wrath-relay/src/relay_server.rs
2110 crates/wrath-relay/src/wire.rs
5597 crates/wrath-routines/src/reader.rs
2146 crates/wrath-server/src/lib.rs
1655 crates/wrath-zigbee/src/zcl/clusters.rs
LIMITS
}

# A standalone baseline can be extracted with scripts/file-size.sh --print-exceptions.
if [[ ${1:-} == --print-exceptions ]]; then
  baseline
  exit 0
fi
exceptions=scripts/file-size-exceptions.txt
if [[ -f $exceptions ]]; then
  limits=$(cat "$exceptions")
else
  limits=$(baseline)
fi

# Batch paths into awk invocations, including new files before they are staged.
# macOS awk rejects literal newlines in -v assignments.
FILE_SIZE_LIMITS="$limits" find crates apps/wrath-ui/src -type d \( -name tests -o -name target \) -prune -o \
  -type f -name '*.rs' -exec awk '
  BEGIN {
    n = split(ENVIRON["FILE_SIZE_LIMITS"], rows, "\n")
    for (i = 1; i <= n; i++) {
      if (rows[i] ~ /^[[:space:]]*(#|$)/) continue
      split(rows[i], fields)
      ceiling[fields[2]] = fields[1] + 0
    }
  }
  function report(   limit) {
    if (count <= 800) return
    limit = path in ceiling ? ceiling[path] : 1500
    if (count > limit) {
      printf "error: %s: %d lines (limit %d)\n", path, count, limit
      failed = 1
    } else {
      printf "warning: %s: %d lines (over 800)\n", path, count
    }
  }
  FNR == 1 {
    report()
    path = FILENAME
    count = cfg = skipping = 0
  }
  skipping {
    if (/^}$/) skipping = 0
    next
  }
  cfg && /^(pub(\(crate\))? )?mod [[:alnum:]_]+ \{$/ {
    count--
    cfg = 0
    skipping = 1
    next
  }
  {
    cfg = /^#\[cfg\(test\)\]$/
    count++
  }
  END { report(); exit failed }
' {} +
