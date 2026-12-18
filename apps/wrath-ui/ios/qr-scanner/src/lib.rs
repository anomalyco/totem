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

/// Registers the call-once handler invoked when the user selects a tab on the native iOS tab bar.
/// Subsequent calls are ignored.
#[cfg(target_os = "ios")]
pub fn set_tab_handler(on_select: impl Fn(u8) + Send + Sync + 'static) {
    ios::set_tab_handler(Box::new(on_select));
}

#[cfg(not(target_os = "ios"))]
pub fn set_tab_handler(_on_select: impl Fn(u8) + Send + Sync + 'static) {}

/// Synchronizes visibility, active tab index (0..=3), Home badge count, and dark/light style
/// with the native iOS Liquid Glass `UITabBar`. Redundant identical calls are skipped.
#[cfg(target_os = "ios")]
pub fn sync_tab_bar(visible: bool, selected: u8, badge: usize, dark: bool) {
    ios::sync_tab_bar(visible, selected, badge, dark);
}

#[cfg(not(target_os = "ios"))]
pub fn sync_tab_bar(_visible: bool, _selected: u8, _badge: usize, _dark: bool) {}

#[cfg(target_os = "ios")]
#[allow(unsafe_code)]
mod ios {
    use std::ffi::{CStr, c_char, c_void};
    use std::sync::OnceLock;
    use std::sync::atomic::{AtomicU64, Ordering};

    type Callback = Box<dyn FnOnce(Result<Option<String>, String>) + Send + 'static>;
    type CCallback = extern "C" fn(*mut c_void, *const c_char, *const c_char);
    type CTabCallback = extern "C" fn(i32);

    static TAB_HANDLER: OnceLock<Box<dyn Fn(u8) + Send + Sync + 'static>> = OnceLock::new();
    static LAST_TAB_STATE: AtomicU64 = AtomicU64::new(u64::MAX);

    unsafe extern "C" {
        fn wrath_ios_scan_qr(ctx: *mut c_void, cb: CCallback);
        fn wrath_ios_tabbar_set_callback(cb: Option<CTabCallback>);
        fn wrath_ios_tabbar_sync(visible: bool, selected: i32, badge: i32, dark: bool);
    }

    extern "C" fn tab_trampoline(index: i32) {
        if let Some(idx) = u8::try_from(index).ok().filter(|i| *i <= 3)
            && let Some(handler) = TAB_HANDLER.get()
        {
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| handler(idx)));
            // Force the next view sync to reconcile UIKit's selected tab in case Rust redirected it.
            LAST_TAB_STATE.store(u64::MAX, Ordering::Release);
        }
    }

    pub(super) fn set_tab_handler(handler: Box<dyn Fn(u8) + Send + Sync + 'static>) {
        if TAB_HANDLER.set(handler).is_ok() {
            // SAFETY: `tab_trampoline` is a static `extern "C"` fn pointer.
            unsafe { wrath_ios_tabbar_set_callback(Some(tab_trampoline)) };
        }
    }

    pub(super) fn sync_tab_bar(visible: bool, selected: u8, badge: usize, dark: bool) {
        let clamped_badge = badge.min(999) as u64;
        let packed = (u64::from(visible))
            | (u64::from(dark) << 1)
            | (u64::from(selected) << 2)
            | (clamped_badge << 10);
        if LAST_TAB_STATE.swap(packed, Ordering::AcqRel) == packed {
            return;
        }
        // SAFETY: scalar FFI call that dispatches UIKit updates onto the main queue.
        unsafe {
            wrath_ios_tabbar_sync(visible, i32::from(selected), clamped_badge as i32, dark);
        }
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
