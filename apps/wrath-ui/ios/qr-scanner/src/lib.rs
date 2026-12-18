//! Safe wrapper around the iOS `AVFoundation` QR code scanner sheet.

#![deny(unsafe_code)]

/// Presents a full-screen QR code scanner on iOS and calls `on_result` once:
/// - `Ok(Some(value))` when a QR code is scanned,
/// - `Ok(None)` when the user cancels or another scan is already open,
/// - `Err(message)` when camera permission is denied or no camera is available.
#[cfg(target_os = "ios")]
pub fn scan_qr(on_result: impl FnOnce(Result<Option<String>, String>) + Send + 'static) {
    ios::scan_qr(Box::new(on_result));
}

#[cfg(not(target_os = "ios"))]
pub fn scan_qr(on_result: impl FnOnce(Result<Option<String>, String>) + Send + 'static) {
    on_result(Err("QR code scanning is only available on iOS.".to_owned()));
}

#[cfg(target_os = "ios")]
#[allow(unsafe_code)]
mod ios {
    use std::ffi::{CStr, c_char, c_void};

    type Callback = Box<dyn FnOnce(Result<Option<String>, String>) + Send + 'static>;
    type CCallback = extern "C" fn(*mut c_void, *const c_char, *const c_char);

    unsafe extern "C" {
        fn wrath_ios_scan_qr(ctx: *mut c_void, cb: CCallback);
    }

    extern "C" fn trampoline(
        ctx: *mut c_void,
        value: *const c_char,
        error: *const c_char,
    ) {
        if ctx.is_null() {
            return;
        }
        // SAFETY: `ctx` was created by `Box::into_raw` below and `scanner.m` calls
        // this trampoline strictly once for every `wrath_ios_scan_qr` invocation.
        let cb: Box<Callback> = unsafe { Box::from_raw(ctx.cast()) };
        let result = if !error.is_null() {
            // SAFETY: `error` is a NUL-terminated UTF-8 string alive for this call.
            let msg = unsafe { CStr::from_ptr(error) }.to_string_lossy().into_owned();
            Err(msg)
        } else if !value.is_null() {
            // SAFETY: `value` is a NUL-terminated UTF-8 string alive for this call.
            let text = unsafe { CStr::from_ptr(value) }.to_string_lossy().into_owned();
            Ok(Some(text))
        } else {
            Ok(None)
        };
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || cb(result)));
    }

    pub(super) fn scan_qr(cb: Callback) {
        let ctx = Box::into_raw(Box::new(cb)).cast::<c_void>();
        // SAFETY: `ctx` stays valid until `trampoline` frees it exactly once.
        unsafe { wrath_ios_scan_qr(ctx, trampoline) };
    }
}
