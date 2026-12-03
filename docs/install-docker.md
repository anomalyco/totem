# Install with Docker

The Totem image holds the hub, the command-line tool and the web app. The hub listens on port
8787, keeps everything in one volume, runs as an ordinary user inside the container and needs no
environment variables.

There is no published image. You build it from the repository.

## Build and start with Compose

```sh
git clone https://github.com/anomalyco/totem.git && cd totem
docker compose up -d --build
docker compose exec totem totemd token
```

Open the sign-in link that the last command prints. The app opens signed in.

The first build compiles the hub and the web app and takes a while.

## Without Compose

```sh
docker build -t totem .
docker run -d --name totem --restart unless-stopped -p 127.0.0.1:8787:8787 -v totem-data:/var/lib/totem totem
docker exec totem totemd token
```

## Who can reach it

`-p 127.0.0.1:8787:8787`, and the same line in `compose.yaml`, publish the hub on this computer
only. To use the app from a phone or another computer on your network, publish it on all
interfaces instead: `-p 8787:8787`, or `"8787:8787"` in `compose.yaml`. Read
[Security in plain words](security.md) first.

## Device discovery and Apple Home

Discovery and Apple Home announce themselves on your home network. A container on Docker's
default network cannot do that. On Linux, put the container on the host's network: in
`compose.yaml`, delete the `ports` lines and uncomment `network_mode: host`. The hub then
listens on port 8787 of the host directly, on every interface.

## Your configuration

The image ships `deploy/docker/totem.toml` as `/etc/totem/totem.toml`. To change it, copy it,
edit it, and mount your copy over the original:

```sh
cp deploy/docker/totem.toml totem.toml
```

Then uncomment the `./totem.toml:/etc/totem/totem.toml:ro` line in `compose.yaml` and run
`docker compose up -d`. Check a change before restarting:

```sh
docker compose exec totem totemd check
```

Integrations that need a password read it from the vault inside the volume. Save one with
`docker compose exec -T totem totemd vault seal-secret ...` as shown in
[Add your first devices](adding-devices.md); the `-T` lets you pipe the value in.

## Data and health

- Everything the hub keeps is in the `totem-data` volume: devices, rooms, routines, the vault,
  the vault key and the access token. Back it up as described in
  [Backup and restore](backup-and-restore.md).
- The container reports healthy while the hub answers `/v1/health`. `docker ps` shows it.
- Logs: `docker compose logs -f totem`.

## Upgrade

```sh
git pull
docker compose up -d --build
```

Your volume is kept. See [Upgrading](upgrading.md).
