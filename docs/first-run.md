# First run and signing in

## The first start

Run `wrathd` with no configuration and the hub sets itself up:

```text
No configuration found, so the hub created one
  Config    ~/.config/wrath/wrath.toml
  Data      ~/.local/share/wrath
  Token     ~/.local/share/wrath/access-token
  Vault key ~/.local/share/wrath/vault.key
  Keep these files private and include them in your backups.
Wrath 0.1.0 is running
  Open      http://127.0.0.1:8787
  Sign in   run `wrathd token` for a one-click link
  Starting  Device discovery (each says here when it works, or what is wrong)
```

What it created:

| File | What it is |
| --- | --- |
| `~/.config/wrath/wrath.toml` | Your configuration. The hub reads it and never changes it. |
| `~/.local/share/wrath/` | The data folder: devices, rooms, routines, activity and backups. |
| `access-token` | The key that lets the app in. Anyone who has it controls your home. |
| `vault.key` | Unlocks the vault, where the hub keeps passwords for your devices. |

Both key files can be read only by you. Later starts reuse them, so your sign-in keeps working
after a restart.

The one integration running at first is device discovery, which looks for supported devices
on your network.

## Where the hub looks for its configuration

In this order: the `--config` option, the `WRATH_CONFIG` environment variable, `wrath.toml` in
the current folder, `/etc/wrath/wrath.toml`, then `~/.config/wrath/wrath.toml`. Only when none
exists does it write a new one. `wrathd check` names the file it used.

A file you name with `--config` or `WRATH_CONFIG` is used, or the command stops with what is
wrong and how to fix it: `wrathd` and `wrath` never fall back to another file or to the hub in
your home folder. If the file is a folder, cannot be read, is not UTF-8 text or names an
environment variable that is not set, the message names the file and the fix.

To write a starter configuration without starting the hub:

```sh
wrathd init --output wrath.toml
```

## Sign in

```sh
wrathd token
```

```text
Access token   3Hc9...
Sign-in link   http://127.0.0.1:8787/#token=3Hc9...
Anyone with this token can control your home. Keep it private.
```

Open the sign-in link in a browser on the same computer. The app stores the token in that
browser, removes it from the address bar, and shows your home.

In the macOS app, or in a browser where you did not use the link, the Connect screen asks for
the hub's address and the access token. Paste the token from `wrathd token`.

![The Connect screen](images/connect-dark.png)

## Check that everything is right

```sh
wrathd check
```

```text
Configuration OK: ~/.config/wrath/wrath.toml
  Hub        http://127.0.0.1:8787
  Data       ~/.local/share/wrath
  State      ~/.local/share/wrath/state.db
  Vault      ~/.local/share/wrath/vault.bin
  Token      ~/.local/share/wrath/access-token
  Web app    ~/.wrath/bin/../share/wrath/ui (installed with the hub)
  Status     a hub is running with this data folder
Integrations that will start (1):
  Device discovery
```

`Web app ... not installed` means the hub did not find the app's files; see
[Install](install.md#add-the-web-app).

From a terminal on the same computer, `wrath status` shows the hub at a glance. It needs no
flags there. See [The command line](cli.md).

## Next

[Add your first devices](adding-devices.md).
