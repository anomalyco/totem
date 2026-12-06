# First run and signing in

## The first start

Run `totemd` with no configuration and the hub sets itself up:

```text
No configuration found, so the hub created one
  Config    ~/.config/totem/totem.toml
  Data      ~/.local/share/totem
  Token     ~/.local/share/totem/access-token
  Vault key ~/.local/share/totem/vault.key
  Keep these files private and include them in your backups.
Totem 0.1.0 is running
  Open      http://127.0.0.1:8787
  Sign in   run `totemd token` for a one-click link
  Starting  Device discovery (each says here when it works, or what is wrong)
```

What it created:

| File | What it is |
| --- | --- |
| `~/.config/totem/totem.toml` | Your configuration. The hub reads it and never changes it. |
| `~/.local/share/totem/` | The data folder: devices, rooms, routines, activity and backups. |
| `access-token` | The key that lets the app in. Anyone who has it controls your home. |
| `vault.key` | Unlocks the vault, where the hub keeps passwords for your devices. |

Both key files can be read only by you. Later starts reuse them, so your sign-in keeps working
after a restart.

The one integration running at first is device discovery, which looks for supported devices
on your network.

## Where the hub looks for its configuration

In this order: the `--config` option, the `TOTEM_CONFIG` environment variable, `totem.toml` in
the current folder, `/etc/totem/totem.toml`, then `~/.config/totem/totem.toml`. Only when none
exists does it write a new one. `totemd check` names the file it used.

A file you name with `--config` or `TOTEM_CONFIG` is used, or the command stops with what is
wrong and how to fix it: `totemd` and `totem` never fall back to another file or to the hub in
your home folder. If the file is a folder, cannot be read, is not UTF-8 text or names an
environment variable that is not set, the message names the file and the fix.

To write a starter configuration without starting the hub:

```sh
totemd init --output totem.toml
```

## Sign in

```sh
totemd token
```

```text
Access token   3Hc9...
Sign-in link   http://127.0.0.1:8787/#token=3Hc9...
Anyone with this token can control your home. Keep it private.
```

Open the sign-in link in a browser on the same computer. The app stores the token in that
browser, removes it from the address bar, and shows your home.

In the macOS app, or in a browser where you did not use the link, the Connect screen asks for
the hub's address and the access token. Paste the token from `totemd token`.

![The Connect screen](images/connect-dark.png)

## Check that everything is right

```sh
totemd check
```

```text
Configuration OK: ~/.config/totem/totem.toml
  Hub        http://127.0.0.1:8787
  Data       ~/.local/share/totem
  State      ~/.local/share/totem/state.db
  Vault      ~/.local/share/totem/vault.bin
  Token      ~/.local/share/totem/access-token
  Web app    ~/.cargo/bin/../share/totem/ui (installed with the hub)
  Status     a hub is running with this data folder
Integrations that will start (1):
  Device discovery
```

`Web app ... not installed` means the hub did not find the app's files; see
[Install from source](install.md#add-the-web-app).

From a terminal on the same computer, `totem status` shows the hub at a glance. It needs no
flags there. See [The command line](cli.md).

## Next

[Add your first devices](adding-devices.md).
