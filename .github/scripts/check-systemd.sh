#!/usr/bin/env bash
# Proves deploy/install.sh and deploy/uninstall.sh on a real systemd machine, following
# docs/install-systemd.md:
#   1. install: the service starts, /v1/health answers ok, / serves the web app, and the
#      token from `sudo -u wrath wrathd token` is accepted
#   2. install again: an upgrade keeps the configuration and the access token
#   3. uninstall: the service, binaries and web app are gone; configuration and data stay
#   4. uninstall --purge: configuration, data and the wrath user are gone
#
# Run from the top of the repository after building target/release and the web app in
# apps/wrath-ui/dist.
set -euo pipefail

base=http://127.0.0.1:8787
config=/etc/wrath/wrath.toml

fail() {
    echo "::error::$*"
    exit 1
}

# Waits until the hub answers /v1/health, at most 60 seconds.
wait_for_hub() {
    local deadline=$((SECONDS + 60))
    while ((SECONDS < deadline)); do
        if curl -fsS "$base/v1/health" >/dev/null 2>&1; then
            return 0
        fi
        systemctl is-failed --quiet wrath.service && fail "the wrath service failed"
        sleep 1
    done
    fail "the hub did not answer $base/v1/health within 60 seconds"
}

token_of() {
    sudo -u wrath wrathd token --config "$config" | awk '/^Access token/ { print $3 }'
}

echo "== install"
sudo deploy/install.sh
systemctl is-enabled --quiet wrath.service || fail "the service is not enabled"
systemctl is-active --quiet wrath.service || fail "the service is not running"
wait_for_hub

health=$(curl -fsS "$base/v1/health")
echo "GET /v1/health: $health"
jq -e '.status == "ok"' <<<"$health" >/dev/null || fail "health is not ok"

page=$(curl -fsS "$base/")
grep -q '<title>Wrath</title>' <<<"$page" || fail "GET / does not serve the web app"
grep -q 'app.js' <<<"$page" || fail "GET / does not load app.js"
echo "GET / serves the web app"

token=$(token_of)
[[ -n $token ]] || fail "wrathd token printed no token"
code=$(curl -sS -o /dev/null -w '%{http_code}' "$base/v1/integrations")
[[ $code == 401 ]] || fail "GET /v1/integrations without a token answered $code, expected 401"
curl -fsS -H "Authorization: Bearer $token" "$base/v1/integrations" \
    | jq -e '.integrations | type == "array"' >/dev/null || fail "the access token is not accepted"
echo "the access token from wrathd token is accepted"

sudo stat -c '%U:%G %a %n' /var/lib/wrath /var/lib/wrath/access-token /var/lib/wrath/vault.key "$config"
[[ $(sudo stat -c '%a' /var/lib/wrath/access-token) == 600 ]] || fail "the access token file is not 0600"

echo "== install again (upgrade)"
sudo deploy/install.sh
wait_for_hub
[[ $(token_of) == "$token" ]] || fail "the access token changed on upgrade"
echo "upgrade kept the configuration and the access token"

echo "== uninstall"
sudo deploy/uninstall.sh
! systemctl is-active --quiet wrath.service || fail "the service still runs"
[[ ! -e /etc/systemd/system/wrath.service ]] || fail "the unit file is still installed"
[[ ! -e /usr/local/bin/wrathd && ! -e /usr/local/bin/wrath ]] || fail "the binaries are still installed"
[[ ! -e /usr/local/share/wrath ]] || fail "the web app is still installed"
sudo test -f "$config" || fail "uninstall removed the configuration"
sudo test -f /var/lib/wrath/access-token || fail "uninstall removed the data"
if curl -fsS "$base/v1/health" >/dev/null 2>&1; then
    fail "the hub still answers after uninstall"
fi
echo "uninstall removed the service and kept the configuration and data"

echo "== uninstall --purge"
sudo deploy/uninstall.sh --purge
[[ ! -e /etc/wrath && ! -e /var/lib/wrath ]] || fail "purge left /etc/wrath or /var/lib/wrath"
! id -u wrath >/dev/null 2>&1 || fail "purge left the wrath user"
! getent group wrath >/dev/null || fail "purge left the wrath group"
leftovers=$(sudo find /etc/systemd/system /usr/local/bin /usr/local/share -name 'wrath*' -print)
[[ -z $leftovers ]] || fail "purge left files behind: $leftovers"
[[ -z $(systemctl list-unit-files --no-legend wrath.service || true) ]] || fail "systemd still knows the wrath unit"
echo "purge removed everything"
