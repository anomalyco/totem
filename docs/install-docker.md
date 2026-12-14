# Install with Docker

The Wrath container image (`ghcr.io/anomalyco/wrath`) bundles `wrathd`, `wrath`, and the web app.
It listens on port 8787, stores all state in one volume, runs as a non-root user, and needs no
environment variables.

## Quick start

```sh
docker run -d --name wrath --restart unless-stopped \
  -p 127.0.0.1:8787:8787 \
  -v wrath-data:/var/lib/wrath \
  ghcr.io/anomalyco/wrath
docker exec wrath wrathd token
```

Open the sign-in link printed by the second command.

## With Docker Compose

Using the repository's `compose.yaml`:

```sh
docker compose pull
docker compose up -d
docker compose exec wrath wrathd token
```

## Who can reach it

`-p 127.0.0.1:8787:8787` (and the default `compose.yaml`) exposes the hub on this machine only.
To reach the app from a phone or other devices on your home network, publish on all interfaces
instead (`-p 8787:8787`, or `"8787:8787"` in `compose.yaml`). Read
[Security in plain words](security.md) first.

## Device discovery and Apple Home

Local device discovery and the Apple Home bridge advertise over mDNS on your LAN, which does not
cross Docker's default bridge network. On Linux, run the container on the host network: in
`compose.yaml`, remove the `ports` section and uncomment `network_mode: host` (or pass
`--network host` to `docker run`). The hub then listens directly on port 8787 of the host.

## Your configuration

The image ships `deploy/docker/wrath.toml` at `/etc/wrath/wrath.toml`. To customize it, copy it,
edit it, and mount it read-only:

```sh
cp deploy/docker/wrath.toml wrath.toml
```

Uncomment `./wrath.toml:/etc/wrath/wrath.toml:ro` in `compose.yaml` and run
`docker compose up -d`. Validate edits before restarting:

```sh
docker compose exec wrath wrathd check
```

To store a device credential in the vault inside the volume, pass `-T` so stdin pipes cleanly:
`docker compose exec -T wrath wrathd vault seal-secret ...` (see
[Add your first devices](adding-devices.md)).

## Data, health, and logs

- Everything lives in the `wrath-data` volume: devices, rooms, routines, the vault, `vault.key`,
  and `access-token`. See [Backup and restore](backup-and-restore.md).
- Container health checks `/v1/health` (`docker ps` shows the status).
- Logs: `docker compose logs -f wrath` (or `docker logs -f wrath`).

## Upgrade

```sh
docker compose pull
docker compose up -d
```

Your `wrath-data` volume is preserved. See [Upgrading](upgrading.md).

## Building the image locally

If you are working from a local checkout:

```sh
docker compose up -d --build
```
