//! Native desktop entrypoint for `totem-ui`.
//!
//! Supports Rune headless tooling flags directly, e.g.:
//! `totem-ui --snap out.png --scene things-dark --size 1280x800 --scale 2 --theme dark --settle`

#![forbid(unsafe_code)]

const VERSION: &str = match option_env!("TOTEM_VERSION") {
    Some(v) if !v.is_empty() => v,
    _ => env!("CARGO_PKG_VERSION"),
};

fn is_version_request<I, S>(mut args: I) -> bool
where
    I: Iterator<Item = S>,
    S: AsRef<str>,
{
    matches!(args.next().as_ref().map(AsRef::as_ref), Some("--version" | "-V")) && args.next().is_none()
}

fn main() {
    if is_version_request(std::env::args().skip(1)) {
        println!("totem-ui {VERSION}");
        return;
    }
    #[cfg(target_os = "macos")]
    rune::prewarm_gpu();
    totem_ui::start();
}

#[cfg(test)]
mod tests {
    use super::is_version_request;

    #[test]
    fn recognizes_standalone_version_flags() {
        assert!(is_version_request(["--version"].into_iter()));
        assert!(is_version_request(["-V"].into_iter()));
        assert!(!is_version_request(std::iter::empty::<&str>()));
        assert!(!is_version_request(["--version", "--snap"].into_iter()));
        assert!(!is_version_request(["--snap", "out.png"].into_iter()));
    }
}
