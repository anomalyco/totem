//! Headless snapshot runner rendering verification PNGs at 1280x800 @2x with zero display server.
//!
//! Usage:
//! `cargo run --manifest-path apps/totem-ui/Cargo.toml --bin totem-ui-snap -- <out-dir>`

#![forbid(unsafe_code)]

#[cfg(not(target_arch = "wasm32"))]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    use std::env;
    use std::fs;
    use std::path::PathBuf;
    use std::process::Command;

    let mut args = env::args().skip(1);
    let out_dir = match args.next() {
        Some(flag) if flag == "--out" || flag == "--snap" => {
            PathBuf::from(args.next().unwrap_or_else(|| "target/snaps".to_owned()))
        }
        Some(dir) => PathBuf::from(dir),
        None => PathBuf::from("target/snaps"),
    };
    fs::create_dir_all(&out_dir)?;

    let exe = env::current_exe()?;
    let bin_dir = exe
        .parent()
        .ok_or("could not determine binary directory")?;
    let ui_bin = bin_dir.join(if cfg!(windows) {
        "totem-ui.exe"
    } else {
        "totem-ui"
    });
    if !ui_bin.exists() {
        return Err(format!(
            "totem-ui binary not found at {}; build it first with `cargo build --bin totem-ui`",
            ui_bin.display()
        )
        .into());
    }

    let shots = [
        ("connect-dark", "dark", "connect-dark.png"),
        ("connect-light", "light", "connect-light.png"),
        ("connect-unauthorized-dark", "dark", "connect-unauthorized-dark.png"),
        ("offline-dark", "dark", "offline-dark.png"),
        ("empty-home-dark", "dark", "empty-home-dark.png"),
        ("home-dark", "dark", "home-dark.png"),
        ("home-light", "light", "home-light.png"),
        ("requests-dark", "dark", "requests-dark.png"),
        ("timeline-dark", "dark", "timeline-dark.png"),
        ("routines-dark", "dark", "routines-dark.png"),
        ("settings-integrations-dark", "dark", "settings-integrations-dark.png"),
        ("settings-integrations-empty-dark", "dark", "settings-integrations-empty-dark.png"),
        ("settings-about-dark", "dark", "settings-about-dark.png"),
        ("settings-developer-dark", "dark", "settings-developer-dark.png"),
    ];

    // Device controls render into `devices/`, each at its own window size.
    let device_dir = out_dir.join("devices");
    fs::create_dir_all(&device_dir)?;
    let device_shots = totem_ui::devices::scenes::SCENES.iter().map(|(name, dark, (w, h), _)| {
        (
            *name,
            if *dark { "dark" } else { "light" },
            device_dir.join(format!("{name}.png")),
            format!("{w}x{h}"),
        )
    });
    let all_shots = shots
        .into_iter()
        .map(|(scene, theme, file_name)| (scene, theme, out_dir.join(file_name), "1280x800".to_owned()))
        .chain(device_shots);

    for (scene, theme, out_path, size) in all_shots {
        let status = Command::new(&ui_bin)
            .arg("--snap")
            .arg(&out_path)
            .arg("--scene")
            .arg(scene)
            .arg("--size")
            .arg(&size)
            .arg("--scale")
            .arg("2")
            .arg("--theme")
            .arg(theme)
            .arg("--settle")
            .status()?;
        if !status.success() {
            return Err(format!("totem-ui --snap failed for scene {scene}: {status}").into());
        }
        println!("wrote {}", out_path.display());
    }
    Ok(())
}

#[cfg(target_arch = "wasm32")]
fn main() {}
