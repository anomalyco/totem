//! Leaving quietly when the program reading our output has gone away.
//!
//! `totemd check | head -3` closes the pipe after three lines. Rust ignores the pipe
//! signal, so the next write fails, and `println!` turns that failure into a panic
//! ("failed printing to stdout: Broken pipe"). Like other command-line tools, the program
//! should just stop instead. [`install`] adds a panic hook that exits with status 141
//! (the usual status of a program stopped by a closed pipe) and prints nothing, and leaves
//! every other panic to the default hook.

/// Status a program stopped by a closed pipe usually exits with (128 + the pipe signal).
pub const CLOSED_PIPE_EXIT: i32 = 141;

/// Installs the hook. Call it first thing in `main`.
pub fn install() {
    let default = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let payload = info.payload();
        let text = payload
            .downcast_ref::<String>()
            .map(String::as_str)
            .or_else(|| payload.downcast_ref::<&str>().copied())
            .unwrap_or_default();
        if is_closed_pipe_panic(text) {
            std::process::exit(CLOSED_PIPE_EXIT);
        }
        default(info);
    }));
}

/// A writer that ends the program quietly, like [`install`], when the reader went away,
/// instead of returning the error for someone to print.
pub struct ExitOnClosedPipe<W>(pub W);

impl<W: std::io::Write> std::io::Write for ExitOnClosedPipe<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        quiet_on_closed_pipe(self.0.write(buf))
    }

    fn flush(&mut self) -> std::io::Result<()> {
        quiet_on_closed_pipe(self.0.flush())
    }
}

fn quiet_on_closed_pipe<T>(result: std::io::Result<T>) -> std::io::Result<T> {
    match result {
        Err(err) if err.kind() == std::io::ErrorKind::BrokenPipe => std::process::exit(CLOSED_PIPE_EXIT),
        other => other,
    }
}

/// `true` for a panic raised by writing output after the reader went away: the standard
/// printing macros ("failed printing to stdout: Broken pipe") and libraries that expect a
/// write to succeed ("Error writing Error to stdout: Broken pipe").
pub fn is_closed_pipe_panic(message: &str) -> bool {
    let lower = message.to_ascii_lowercase();
    let writing = lower.contains("print") || lower.contains("writ");
    writing && (lower.contains("broken pipe") || lower.contains("os error 32"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_closed_pipe_printing_panic_is_recognised() {
        assert!(is_closed_pipe_panic("failed printing to stdout: Broken pipe (os error 32)"));
        assert!(is_closed_pipe_panic("failed printing to stderr: Broken pipe (os error 32)"));
        assert!(!is_closed_pipe_panic("failed printing to stdout: Disk full"));
        assert!(is_closed_pipe_panic("Error writing Error to stdout: Broken pipe (os error 32)"));
        assert!(!is_closed_pipe_panic("index out of bounds: Broken pipe"));
        assert!(!is_closed_pipe_panic(""));
    }
}
