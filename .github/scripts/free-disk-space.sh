#!/usr/bin/env bash
# Frees disk on a GitHub-hosted Ubuntu runner by deleting toolchains this repository never uses.
# A debug build of the whole workspace plus its tests needs more than the runner's default free
# space.
set -euo pipefail

df -h /
sudo rm -rf \
    /usr/share/dotnet \
    /usr/local/lib/android \
    /opt/ghc \
    /usr/local/.ghcup \
    /opt/hostedtoolcache/CodeQL \
    /usr/local/share/powershell \
    /usr/share/swift
sudo docker image prune --all --force >/dev/null 2>&1 || true
df -h /
