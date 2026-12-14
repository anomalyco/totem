#!/usr/bin/env bash
# Opens a built Wrath.app the way Finder does and proves it draws: the app writes its first
# frame to a PNG once the window has drawn it (WRATH_FIRST_FRAME, see src/first_frame.rs),
# then closes. Prints what the window reported.
#
# Usage: apps/wrath-ui/macos/check.sh [Wrath.app] [first-frame.png]
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
app="${1:-$here/../target/macos/Wrath.app}"
png="${2:-$here/../target/macos/first-frame.png}"
if [[ ! -d "$app" ]]; then
  echo "No app at $app. Build it first with apps/wrath-ui/macos/bundle.sh." >&2
  exit 2
fi
mkdir -p "$(dirname "$png")"
png="$(cd "$(dirname "$png")" && pwd)/$(basename "$png")"
report="${png%.*}.txt"
rm -f "$png" "$report"

# -n: a new instance, even if Wrath is already open; --env reaches the bundled binary.
open -n --env "WRATH_FIRST_FRAME=$png" "$app"
for _ in $(seq 1 120); do
  [[ -s "$report" ]] && break
  sleep 0.5
done
if [[ ! -s "$report" ]]; then
  echo "Wrath did not report a first frame within 60 seconds." >&2
  exit 1
fi
cat "$report"
grep -q "^first frame written: /" "$report" && grep -q "^from a bundle: true" "$report"
