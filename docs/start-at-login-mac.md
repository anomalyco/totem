# Start the hub at login (macOS)

`deploy/macos/start-at-login.sh` makes your Mac start the hub when you log in, and start it
again if it stops by mistake. It runs the hub as you, with the same configuration and data as
when you run `totemd` yourself, and needs no `sudo`.

## Set it up

Install `totemd` first ([Install from source](install.md)). If a hub is running in a terminal,
stop it, then run the script from the top of the repository:

```sh
pkill -x totemd
deploy/macos/start-at-login.sh
totem status
```

You should see `The hub starts now and at every login`, then `Status        Running`.

The script writes `~/Library/LaunchAgents/com.github.anomalyco.totem.plist`, a launchd agent, and
loads it. The hub's messages go to `~/Library/Logs/totem/totemd.log`. The hub keeps its
configuration in `~/.config/totem` and its data in `~/.local/share/totem`, as before.

The script refuses while another hub is running, so two hubs never compete for the same port.

## Day to day

- Status: `totem status`
- Messages: `tail -f ~/Library/Logs/totem/totemd.log`
- After you edit the configuration, or reinstall `totemd`: run `deploy/macos/start-at-login.sh`
  again. It stops the hub and starts it with the new settings.
- `pkill -x totemd` stops the hub until you next log in: launchd starts it again only when it
  stops by mistake, not when it is asked to stop.

The hub runs while you are logged in, and stops when you log out. To keep it running with nobody
logged in, use a Linux machine ([Install as a service](install-systemd.md)) or
[Docker](install-docker.md).

## Stop starting it at login

```sh
deploy/macos/start-at-login.sh --remove
```

This stops the hub and deletes the agent. Your configuration, devices, routines and the log are
kept, so running the script again picks up where you left off.
