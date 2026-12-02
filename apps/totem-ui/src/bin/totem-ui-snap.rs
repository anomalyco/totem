//! Headless snapshot runner rendering all 4 verification PNGs at 1280x800 with zero display server.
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
        ("home-dark", "dark", "home-dark.png", "things-dark.png"),
        ("home-light", "light", "home-light.png", "things-light.png"),
        (
            "timeline-dark",
            "dark",
            "timeline-dark.png",
            "events-trace-dark.png",
        ),
        (
            "requests-dark",
            "dark",
            "requests-dark.png",
            "approvals-dark.png",
        ),
    ];

    for (scene, theme, primary_file, compat_file) in shots {
        let primary_path = out_dir.join(primary_file);
        let status = Command::new(&ui_bin)
            .arg("--snap")
            .arg(&primary_path)
            .arg("--scene")
            .arg(scene)
            .arg("--size")
            .arg("1280x800")
            .arg("--scale")
            .arg("2")
            .arg("--theme")
            .arg(theme)
            .arg("--settle")
            .status()?;
        if !status.success() {
            return Err(format!("totem-ui --snap failed for scene {scene}: {status}").into());
        }
        let compat_path = out_dir.join(compat_file);
        fs::copy(&primary_path, &compat_path)?;
        println!(
            "wrote {} (and {})",
            primary_path.display(),
            compat_path.display()
        );
    }
    Ok(())
}

#[cfg(target_arch = "wasm32")]
fn main() {}
