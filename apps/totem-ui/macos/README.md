# Totem for macOS

`bundle.sh` builds `Totem.app`, the desktop app, from this crate.

```sh
apps/totem-ui/macos/bundle.sh            # writes apps/totem-ui/target/macos/Totem.app
apps/totem-ui/macos/bundle.sh ~/Desktop  # or any folder you name
open apps/totem-ui/target/macos/Totem.app
```

What it does:

1. Builds `totem-ui` in release mode.
2. Lays out `Totem.app/Contents` with the binary as `MacOS/Totem`.
3. Turns `assets/totem-icon-512.png` into `Resources/Totem.icns` (16 to 512 px, with @2x).
4. Writes `Info.plist` from `Info.plist.in`, with the version taken from `Cargo.toml`.
5. Signs the bundle ad hoc (`codesign --sign -`), so it opens on the Mac that built it.

Needs macOS with the Xcode command line tools (`sips`, `iconutil`, `codesign`, `plutil`) and a
Rust toolchain.

The ad hoc signature is for local use. To give the app to someone else, sign it with a
Developer ID and notarize it; otherwise Gatekeeper on their Mac will refuse to open it.

The app remembers the hub you connect to in your user config folder, so the bundle itself holds
no address or access token.

## Checking that it draws

```sh
apps/totem-ui/macos/check.sh   # opens target/macos/Totem.app, writes target/macos/first-frame.png
```

`check.sh` opens the bundle the way Finder does, with `TOTEM_FIRST_FRAME=<file.png>` in its
environment. Once the window has drawn its first frame, the app writes that frame to the PNG,
and beside it a `.txt` with what the window reported (frames presented, size, scale) and the
path it ran from, then closes. It works where screen capture is not allowed. The same variable
works with a plain `open -n --env TOTEM_FIRST_FRAME=/tmp/first.png Totem.app`.

The Dock, Finder and the app switcher show `assets/totem-icon-macos-512.png`, the macOS shape
of the Totem icon; the menu bar and About take the name and version from `Info.plist`.
