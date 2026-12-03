# Changelog

All notable changes to Totem are listed here, newest first. Versions follow
[Semantic Versioning](https://semver.org).

## Unreleased

### Added

- A user guide in `docs/`: installing, first run, the app, adding devices, a reference for every
  integration and hub setting, Apple Home, routines and scenes, backups, upgrading, security,
  remote access, troubleshooting, the API and uninstalling.
- A short starter configuration, `totem.example.toml`, that needs no environment variables.
  Every configuration example in the docs is loaded by the real configuration loader in a test.
- A Docker image with the hub, the command-line tool and the web app, and a Compose file.
- `deploy/install.sh` and `deploy/uninstall.sh` for running the hub as a systemd service.
- License files, a security policy and continuous integration.

## 0.1.0

The first working version.

- The hub (`totemd`) sets itself up on first start: configuration, data folder, access token and
  vault key, with no environment variables.
- The app for the web and macOS: Home, Activity, Routines and Settings, with a demo home.
- 52 built-in integrations. Home Assistant and Lutron Caseta have been run against real
  equipment; the rest against simulated devices.
- Integrations that fail are retried and never stop the hub.
- Encrypted backups, an Apple Home bridge, routines and scenes, and access tokens with roles and
  approvals.
