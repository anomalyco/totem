//! Native desktop entrypoint for `totem-ui`.
//!
//! Supports Rune headless tooling flags directly, e.g.:
//! `totem-ui --snap out.png --scene things-dark --size 1280x800 --scale 2 --theme dark --settle`

#![forbid(unsafe_code)]

fn main() {
    #[cfg(target_os = "macos")]
    rune::prewarm_gpu();
    totem_ui::start();
}
