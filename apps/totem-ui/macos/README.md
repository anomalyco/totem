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
