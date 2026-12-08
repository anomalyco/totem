#!/usr/bin/env bash
# Automated end-to-end tests for the root ./install script.
# Never touches the real $HOME or /Applications.
set -euo pipefail

repo=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
installer="$repo/install"
work=$(mktemp -d "${TMPDIR:-/tmp}/totem-test-install.XXXXXX")
server_pid=""

cleanup() {
  if [ -n "${server_pid:-}" ]; then
    kill "$server_pid" 2>/dev/null || true
    wait "$server_pid" 2>/dev/null || true
  fi
  rm -rf "$work"
}
trap cleanup EXIT

pass() { printf 'PASS: %s\n' "$1"; }
fail() { printf 'FAIL: %s\n' "$1" >&2; exit 1; }

sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then shasum -a 256 "$1" | awk '{print $1}'
  else openssl dgst -sha256 "$1" | awk '{print $NF}'
  fi
}

size_of() {
  wc -c < "$1" | tr -d '[:space:]'
}

detect_target() {
  local raw_os raw_arch os arch rosetta
  raw_os=$(uname -s)
  case "$raw_os" in
    Darwin*) os="macos" ;;
    Linux*) os="linux" ;;
    *) fail "unsupported test OS: $raw_os" ;;
  esac
  raw_arch=$(uname -m)
  case "$raw_arch" in
    x86_64|amd64) arch="x64" ;;
    aarch64|arm64) arch="arm64" ;;
    *) fail "unsupported test arch: $raw_arch" ;;
  esac
  if [ "$os" = "macos" ] && [ "$arch" = "x64" ]; then
    rosetta=$(sysctl -n sysctl.proc_translated 2>/dev/null || echo 0)
    if [ "$rosetta" = "1" ]; then arch="arm64"; fi
  fi
  printf '%s-%s' "$os" "$arch"
}

target=$(detect_target)

# Build a realistic release tarball matching scripts/package-release.sh layout.
build_fixture_tarball() {
  local version="$1" out="$2"
  local stage="$work/stage-$version"
  local prefix="totem-${version}-${target}"
  rm -rf "$stage"
  mkdir -p "$stage/$prefix/bin" "$stage/$prefix/share/totem/ui" "$stage/$prefix/deploy/macos"
  for bin in totemd totem totem-mcp; do
    cat > "$stage/$prefix/bin/$bin" <<BIN
#!/usr/bin/env bash
echo "$bin $version"
BIN
    chmod 0755 "$stage/$prefix/bin/$bin"
  done
  cat > "$stage/$prefix/share/totem/ui/index.html" <<HTML
<!doctype html><title>Totem $version</title>
HTML
  printf '#!/usr/bin/env bash\necho start-at-login\n' > "$stage/$prefix/deploy/macos/start-at-login.sh"
  chmod 0755 "$stage/$prefix/deploy/macos/start-at-login.sh"
  printf 'MIT\n' > "$stage/$prefix/LICENSE-MIT"
  COPYFILE_DISABLE=1 tar -czf "$out" -C "$stage" "$prefix"
}

# Build a realistic Totem.zip containing Totem.app.
build_fixture_app_zip() {
  local version="$1" out="$2"
  local stage="$work/app-stage-$version"
  rm -rf "$stage"
  mkdir -p "$stage/Totem.app/Contents/MacOS"
  cat > "$stage/Totem.app/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict><key>CFBundleShortVersionString</key><string>$version</string></dict></plist>
PLIST
  printf '#!/usr/bin/env bash\necho "totem-ui %s"\n' "$version" > "$stage/Totem.app/Contents/MacOS/Totem"
  chmod 0755 "$stage/Totem.app/Contents/MacOS/Totem"
  if command -v ditto >/dev/null 2>&1; then
    ditto -c -k --keepParent "$stage/Totem.app" "$out"
  else
    (cd "$stage" && zip -qr "$out" Totem.app)
  fi
}

# 1. --help
help_out=$(bash "$installer" --help)
grep -q "Totem installer" <<< "$help_out" || fail "--help missing title"
grep -q -- "--channel" <<< "$help_out" || fail "--help missing --channel"
grep -q -- "--archive" <<< "$help_out" || fail "--help missing --archive"
grep -q -- "--app" <<< "$help_out" || fail "--help missing --app"
grep -q -- "--no-modify-path" <<< "$help_out" || fail "--help missing --no-modify-path"
pass "1. --help prints expected usage"

# 2. Local --archive install into isolated HOME + TOTEM_INSTALL_DIR with --no-modify-path
tar_v1="$work/totem-0.1.0-v1-${target}.tar.gz"
build_fixture_tarball "0.1.0-local" "$tar_v1"

home_local="$work/home-local"
mkdir -p "$home_local"
env -i PATH="$PATH" HOME="$home_local" SHELL=/bin/zsh \
  TOTEM_INSTALL_DIR="$home_local/custom-totem" \
  bash -s -- --archive "$tar_v1" --no-modify-path < "$installer" >/dev/null

for bin in totemd totem totem-mcp; do
  [ -x "$home_local/custom-totem/bin/$bin" ] || fail "missing executable $bin from --archive"
done
[ "$("$home_local/custom-totem/bin/totemd")" = "totemd 0.1.0-local" ] || fail "unexpected totemd output"
[ -f "$home_local/custom-totem/share/totem/ui/index.html" ] || fail "missing web UI from --archive"
[ -f "$home_local/custom-totem/deploy/macos/start-at-login.sh" ] || fail "missing deploy files from --archive"
[ ! -e "$home_local/.zshrc" ] || fail "--no-modify-path should not create .zshrc"
pass "2. local --archive install (piped via stdin) with --no-modify-path"

# Set up local mock HTTP server for tests 3-8.
www="$work/www"
mkdir -p \
  "$www/release/totem/hub" \
  "$www/release/totem/desktop" \
  "$www/release/totem/files/good" \
  "$www/release/totem/files/app" \
  "$www/gh/v0.2.0"

tar_good="$www/release/totem/files/good/totem-${target}.tar.gz"
build_fixture_tarball "0.0.0-dev-42" "$tar_good"
good_sha=$(sha256_of "$tar_good")
good_size=$(size_of "$tar_good")

tar_v2="$www/gh/v0.2.0/totem-0.2.0-${target}.tar.gz"
build_fixture_tarball "0.2.0" "$tar_v2"
v2_sha=$(sha256_of "$tar_v2")
printf '%s  %s\n' "$v2_sha" "totem-0.2.0-${target}.tar.gz" > "$www/gh/v0.2.0/SHA256SUMS"

app_zip="$www/release/totem/files/app/Totem.zip"
build_fixture_app_zip "0.0.0-dev-42" "$app_zip"
app_sha=$(sha256_of "$app_zip")
app_size=$(size_of "$app_zip")

write_hub_manifest() {
  local channel="$1" version="$2" sha="$3" size="$4" revoked="$5"
  cat > "$www/release/totem/hub/${channel}.json" <<JSON
{
  "schema": 1,
  "app": "totem",
  "artifact": "hub",
  "channel": "$channel",
  "sequence": 1,
  "release": {
    "version": "$version",
    "rollout_percent": 100,
    "targets": {
      "$target": {
        "url": "/release/totem/files/good/totem-${target}.tar.gz",
        "size": $size,
        "sha256": "$sha"
      }
    },
    "revoked_versions": $revoked
  }
}
JSON
}

cat > "$www/release/totem/desktop/dev.json" <<JSON
{
  "schema": 1,
  "app": "totem",
  "artifact": "desktop",
  "channel": "dev",
  "sequence": 1,
  "release": {
    "version": "0.0.0-dev-42",
    "rollout_percent": 100,
    "targets": {
      "macos-arm64": {
        "url": "/release/totem/files/app/Totem.zip",
        "size": $app_size,
        "sha256": "$app_sha"
      }
    },
    "revoked_versions": []
  }
}
JSON

write_hub_manifest "dev" "0.0.0-dev-42" "$good_sha" "$good_size" "[]"

port_file="$work/port"
python3 - "$www" "$port_file" <<'PY' >/dev/null 2>&1 &
import functools, http.server, socketserver, sys
root, port_file = sys.argv[1], sys.argv[2]
handler = functools.partial(http.server.SimpleHTTPRequestHandler, directory=root)
class Server(socketserver.TCPServer):
    allow_reuse_address = True
with Server(("127.0.0.1", 0), handler) as httpd:
    with open(port_file, "w") as f:
        f.write(str(httpd.server_address[1]))
    httpd.serve_forever()
PY
server_pid=$!

for _ in $(seq 1 50); do
  if [ -s "$port_file" ]; then break; fi
  sleep 0.1
done
[ -s "$port_file" ] || fail "mock HTTP server did not start"
port=$(cat "$port_file")
service_url="http://127.0.0.1:${port}/release"

# 3. Valid mock HTTP release install + idempotent .zshrc update
home_http="$work/home-http"
mkdir -p "$home_http"
env -i PATH="$PATH" HOME="$home_http" SHELL=/bin/zsh \
  TOTEM_RELEASE_SERVICE="$service_url" \
  bash "$installer" >/dev/null

for bin in totemd totem totem-mcp; do
  [ -x "$home_http/.totem/bin/$bin" ] || fail "missing $bin after HTTP install"
done
[ "$("$home_http/.totem/bin/totemd")" = "totemd 0.0.0-dev-42" ] || fail "wrong installed version"
[ -f "$home_http/.totem/share/totem/ui/index.html" ] || fail "missing UI index.html after HTTP install"

expected_line="export PATH=\"$home_http/.totem/bin:\$PATH\""
[ -f "$home_http/.zshrc" ] || fail ".zshrc was not created"
[ "$(grep -Fxc "$expected_line" "$home_http/.zshrc")" -eq 1 ] || fail "PATH line missing from .zshrc"

# Run a second time to verify idempotency.
env -i PATH="$PATH" HOME="$home_http" SHELL=/bin/zsh \
  TOTEM_RELEASE_SERVICE="$service_url" \
  bash "$installer" >/dev/null
[ "$(grep -Fxc "$expected_line" "$home_http/.zshrc")" -eq 1 ] || fail "PATH line was duplicated on second run"
[ "$(grep -Fxc "# totem" "$home_http/.zshrc")" -eq 1 ] || fail "# totem comment was duplicated on second run"
pass "3. mock HTTP dev.json install + idempotent .zshrc update"

# 4. Bad SHA-256 fails closed and preserves existing install
printf 'sentinel\n' > "$home_http/.totem/existing-marker"
bad_sha="0000000000000000000000000000000000000000000000000000000000000000"
write_hub_manifest "dev" "0.0.0-dev-99" "$bad_sha" "$good_size" "[]"

set +e
err_sha=$(env -i PATH="$PATH" HOME="$home_http" SHELL=/bin/zsh \
  TOTEM_RELEASE_SERVICE="$service_url" \
  bash "$installer" --no-modify-path 2>&1)
rc_sha=$?
set -e
[ "$rc_sha" -ne 0 ] || fail "bad SHA-256 unexpectedly succeeded"
grep -qi "checksum mismatch" <<< "$err_sha" || fail "bad SHA-256 error lacked message: $err_sha"
[ -f "$home_http/.totem/existing-marker" ] || fail "existing install was modified after bad SHA-256"
[ "$("$home_http/.totem/bin/totemd")" = "totemd 0.0.0-dev-42" ] || fail "existing binary changed after bad SHA-256"
pass "4. bad SHA-256 fails closed and leaves existing install untouched"

# 5. Bad byte size fails closed and preserves existing install
bad_size=$((good_size + 7))
write_hub_manifest "dev" "0.0.0-dev-99" "$good_sha" "$bad_size" "[]"

set +e
err_size=$(env -i PATH="$PATH" HOME="$home_http" SHELL=/bin/zsh \
  TOTEM_RELEASE_SERVICE="$service_url" \
  bash "$installer" --no-modify-path 2>&1)
rc_size=$?
set -e
[ "$rc_size" -ne 0 ] || fail "bad size unexpectedly succeeded"
grep -qi "size mismatch" <<< "$err_size" || fail "bad size error lacked message: $err_size"
[ -f "$home_http/.totem/existing-marker" ] || fail "existing install was modified after bad size"
pass "5. bad byte size fails closed and leaves existing install untouched"

# 6. Revoked version fails closed and preserves existing install
write_hub_manifest "dev" "0.0.0-dev-99" "$good_sha" "$good_size" '["0.0.0-dev-99"]'

set +e
err_rev=$(env -i PATH="$PATH" HOME="$home_http" SHELL=/bin/zsh \
  TOTEM_RELEASE_SERVICE="$service_url" \
  bash "$installer" --no-modify-path 2>&1)
rc_rev=$?
set -e
[ "$rc_rev" -ne 0 ] || fail "revoked version unexpectedly succeeded"
grep -qi "revoked" <<< "$err_rev" || fail "revoked version error lacked message: $err_rev"
[ -f "$home_http/.totem/existing-marker" ] || fail "existing install was modified after revoked version"
pass "6. revoked version fails closed and leaves existing install untouched"

# Restore valid manifest for remaining tests.
write_hub_manifest "dev" "0.0.0-dev-42" "$good_sha" "$good_size" "[]"

# 7. --version <v> verifies against SHA256SUMS
home_ver="$work/home-ver"
mkdir -p "$home_ver"
env -i PATH="$PATH" HOME="$home_ver" SHELL=/bin/bash \
  TOTEM_GITHUB_RELEASES_BASE="http://127.0.0.1:${port}/gh" \
  bash "$installer" --version 0.2.0 --no-modify-path >/dev/null
[ "$("$home_ver/.totem/bin/totemd")" = "totemd 0.2.0" ] || fail "--version 0.2.0 did not install expected binary"
pass "7. --version verifies tarball against SHA256SUMS"

# 8. --app mock test on macos-arm64 (or confirm clear error on other targets)
if [ "$target" = "macos-arm64" ]; then
  app_dest="$work/Applications"
  env -i PATH="$PATH" HOME="$home_ver" SHELL=/bin/zsh \
    TOTEM_RELEASE_SERVICE="$service_url" \
    TOTEM_INSTALL_DIR="$work/totem-with-app" \
    TOTEM_APP_DIR="$app_dest" \
    bash "$installer" --app --no-modify-path >/dev/null
  [ -x "$app_dest/Totem.app/Contents/MacOS/Totem" ] || fail "--app did not install Totem.app"
  [ "$("$app_dest/Totem.app/Contents/MacOS/Totem")" = "totem-ui 0.0.0-dev-42" ] || fail "wrong Totem.app binary"
  pass "8. --app installs Totem.app into TOTEM_APP_DIR on macos-arm64"
else
  set +e
  err_app=$(env -i PATH="$PATH" HOME="$home_ver" SHELL=/bin/sh \
    TOTEM_RELEASE_SERVICE="$service_url" \
    bash "$installer" --app --no-modify-path 2>&1)
  rc_app=$?
  set -e
  [ "$rc_app" -ne 0 ] || fail "--app should fail on non-macos-arm64 target $target"
  grep -q "macos-arm64" <<< "$err_app" || fail "expected macos-arm64 message, got: $err_app"
  pass "8. --app reports clear platform check on $target"
fi

# 9. Live dry-check against https://anoma.ly/release/totem/hub/dev.json
live_dir="$work/live-dry-run"
live_out=$(env -i PATH="$PATH" HOME="$live_dir" \
  TOTEM_INSTALL_DIR="$live_dir/.totem" \
  bash "$installer" --dry-run --no-modify-path)
grep -q "artifact=hub channel=dev" <<< "$live_out" || fail "live dry-run missing hub/dev metadata: $live_out"
live_url=$(printf '%s\n' "$live_out" | sed -n 's/.* url=\([^ ]*\).*/\1/p')
[[ "$live_url" == https://anoma.ly/release/totem/files/* ]] || fail "unexpected live URL: $live_url"
[ ! -e "$live_dir/.totem" ] || fail "--dry-run must not create TOTEM_INSTALL_DIR"
curl -fsSI "$live_url" >/dev/null || fail "HEAD check failed for resolved live URL: $live_url"
pass "9. live https://anoma.ly/release/totem/hub/dev.json parses and resolves cleanly ($live_url)"

printf 'All installer tests passed.\n'
