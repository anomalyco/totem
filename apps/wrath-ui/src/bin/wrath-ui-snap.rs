//! Headless snapshot runner: renders every scene in `wrath_ui::snapshot_plan` to a PNG at 2x,
//! with no display server.
//!
//! Usage:
//! `cargo run --manifest-path apps/wrath-ui/Cargo.toml --bin wrath-ui-snap -- <out-dir>`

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
        "wrath-ui.exe"
    } else {
        "wrath-ui"
    });
    if !ui_bin.exists() {
        return Err(format!(
            "wrath-ui binary not found at {}; build it first with `cargo build --bin wrath-ui`",
            ui_bin.display()
        )
        .into());
    }

    // Every scene, each at its own theme and window size (`wrath_ui::snapshot_plan`).
    let all_shots = wrath_ui::snapshot_plan().into_iter().map(|(scene, dark, (w, h))| {
        (
            scene,
            if dark { "dark" } else { "light" },
            out_dir.join(format!("{scene}.png")),
            format!("{w}x{h}"),
        )
    });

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
            return Err(format!("wrath-ui --snap failed for scene {scene}: {status}").into());
        }
        println!("wrote {}", out_path.display());
    }
    Ok(())
}

#[cfg(target_arch = "wasm32")]
fn main() {}
