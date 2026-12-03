//! Proof that an installed app draws: `TOTEM_FIRST_FRAME=<file.png>`.
//!
//! With the variable set, once the real window reports its first frame on screen the app
//! writes that frame (its state at launch, drawn the same way, offscreen) to the PNG, and
//! beside it a `.txt` with what the window itself reported (frames presented, scale, size)
//! and where the app ran from. Then it closes, so a script that launched it from its bundle
//! ends on its own:
//!
//! ```sh
//! open -n --env TOTEM_FIRST_FRAME=/tmp/totem-first.png apps/totem-ui/target/macos/Totem.app
//! ```
//!
//! For people checking an install on a Mac where screen capture is not allowed (a headless
//! build machine, or a session without the Screen Recording permission).

use std::path::{Path, PathBuf};

use rune::render::{Gpu, OFFSCREEN_FORMAT, Offscreen, Renderer, write_png};
use rune::{ColorScheme, Env, Runtime, WindowHandle};

use crate::state::State;

/// The environment variable naming the PNG to write.
pub const ENV: &str = "TOTEM_FIRST_FRAME";

/// Called once the window has drawn its first frame. Does nothing unless [`ENV`] is set.
pub fn after_first_frame(window: &WindowHandle, state: impl FnOnce() -> State) {
    let Some(path) = std::env::var_os(ENV).filter(|p| !p.is_empty()).map(PathBuf::from) else {
        return;
    };
    let state = state();
    let placement = window.placement();
    let scale = window.scale().unwrap_or(2.0) as f32;
    let (width, height) = placement
        .as_ref()
        .map(|p| (p.content_size.0 as f32 / scale, p.content_size.1 as f32 / scale))
        .filter(|(w, h)| *w >= 100.0 && *h >= 100.0)
        .unwrap_or((1280.0, 800.0));
    let dark = state.color_scheme != ColorScheme::Light;
    let written = render(&path, state, (width, height), scale, dark);
    let stats = window.surface_stats();
    let exe = std::env::current_exe().map(|p| p.display().to_string()).unwrap_or_default();
    let report = format!(
        "app: Totem {version}\nexecutable: {exe}\nfrom a bundle: {bundled}\nwindow: {width}x{height} points at scale {scale}\nframes presented by the window: {presents}\nfirst frame written: {written}\n",
        version = env!("CARGO_PKG_VERSION"),
        bundled = exe.contains(".app/Contents/MacOS/"),
        presents = stats.totals.presents,
        written = match &written {
            Ok(()) => path.display().to_string(),
            Err(e) => format!("no ({e})"),
        },
    );
    let _ = std::fs::write(path.with_extension("txt"), report);
    window.close();
}

fn render(path: &Path, state: State, size: (f32, f32), scale: f32, dark: bool) -> Result<(), String> {
    let gpu = Gpu::headless();
    let mut rt = Runtime::new(state, crate::view::view, size, Env::new(dark, scale));
    rt.frame(0.0);
    let (pw, ph) = ((size.0 * scale).round() as u32, (size.1 * scale).round() as u32);
    let mut renderer = Renderer::new(&gpu.device, OFFSCREEN_FORMAT);
    let target = Offscreen::new(&gpu.device, pw, ph);
    renderer.render_runtime_to_offscreen(&gpu.device, &gpu.queue, &target, &mut rt);
    let rgba = target.read(&gpu.device);
    write_png(path, pw, ph, &rgba).map_err(|e| e.to_string())
}
