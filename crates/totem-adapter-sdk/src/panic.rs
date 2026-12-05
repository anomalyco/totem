//! A panic in an integration is a fault, not a reason to look healthy.
//!
//! Tokio ends a task that panics and keeps the panic in its join handle, so a panic in an
//! adapter's own task, a runner or a request handler would otherwise leave the adapter marked
//! running with nothing behind it. [`catch_panic`] turns the panic into a value, and
//! [`panic_failure`] into the error the adapter stops with: its first line is
//! [`PANIC_REASON`], what a person reads, and the panic's own words follow on the next line for
//! the hub's log ([`panic_detail`] reads them back).

use std::any::Any;
use std::future::Future;
use std::panic::AssertUnwindSafe;

use futures_util::FutureExt;
use totem_core::CoreError;

/// What a person reads when an integration stopped because its own code panicked.
pub const PANIC_REASON: &str = "It stopped because of a fault in its own code. The hub starts it again on its own; if this keeps happening, report it with the hub's log";

/// Separates [`PANIC_REASON`] from the panic's own words in a failure.
const DETAIL_SEPARATOR: &str = "\nWhat went wrong: ";

/// Runs `future`, turning a panic inside it into `Err` with the panic's message.
///
/// # Errors
///
/// The panic's message when `future` panicked.
pub async fn catch_panic<F: Future>(future: F) -> Result<F::Output, String> {
    AssertUnwindSafe(future)
        .catch_unwind()
        .await
        .map_err(|payload| panic_message(payload.as_ref()))
}

/// The message a panic carried, or a stand-in when it carried none.
#[must_use]
pub fn panic_message(payload: &(dyn Any + Send)) -> String {
    if let Some(text) = payload.downcast_ref::<&str>() {
        (*text).to_string()
    } else if let Some(text) = payload.downcast_ref::<String>() {
        text.clone()
    } else {
        "no message".to_string()
    }
}

/// The error an adapter stops with after a panic with `message`.
#[must_use]
pub fn panic_failure(message: &str) -> CoreError {
    CoreError::Adapter(format!("{PANIC_REASON}{DETAIL_SEPARATOR}{message}"))
}

/// The panic's own words, when `failure` is (or wraps) a [`panic_failure`].
#[must_use]
pub fn panic_detail(failure: &str) -> Option<&str> {
    let start = failure.find(PANIC_REASON)? + PANIC_REASON.len();
    Some(failure[start..].strip_prefix(DETAIL_SEPARATOR).unwrap_or_default())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_panic_becomes_a_failure_with_a_plain_reason_and_its_own_words() {
        assert_eq!(catch_panic(async { 7 }).await, Ok(7));
        let caught = catch_panic(async { panic!("a fault on purpose") }).await;
        assert_eq!(caught, Err("a fault on purpose".to_string()));
        let formatted = catch_panic(async { panic!("fault {}", 2) }).await;
        assert_eq!(formatted, Err("fault 2".to_string()));

        let failure = panic_failure("a fault on purpose").to_string();
        assert!(failure.contains(PANIC_REASON), "{failure}");
        assert_eq!(panic_detail(&failure), Some("a fault on purpose"));
        assert_eq!(panic_detail("adapter error: connection refused"), None);
    }
}
