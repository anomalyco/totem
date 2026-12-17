//! Browser chrome and page events for the installed web app.

use crate::state::{Msg, State};
use wasm_bindgen::JsCast as _;

pub(super) fn set_theme(light: bool) {
    let Some(document) = web_sys::window().and_then(|window| window.document()) else {
        return;
    };
    if let Some(root) = document.document_element() {
        let _ = root.set_attribute("data-theme", if light { "light" } else { "dark" });
    }
    if let Ok(Some(meta)) = document.query_selector("meta[name=theme-color]") {
        let _ = meta.set_attribute("content", if light { "#ffffff" } else { "#161616" });
    }
}

/// On mobile the keyboard can resize only the visual viewport, leaving the window unchanged.
pub(super) fn watch_visual_viewport(handle: rune::AppHandle<State>) {
    let Some(window) = web_sys::window() else {
        return;
    };
    let Ok(viewport) = js_sys::Reflect::get(&window, &"visualViewport".into()) else {
        return;
    };
    let Some(target) = viewport.dyn_ref::<web_sys::EventTarget>() else {
        return;
    };
    let source = viewport.clone();
    let resize = move || {
        let number = |key: &str| js_sys::Reflect::get(&source, &key.into()).ok()?.as_f64();
        // Pinching changes the visible height too. Keep zoom independent of the form layout.
        if let Some(height) = number("height") {
            let visible = (height * number("scale").unwrap_or(1.0)) as f32;
            handle.update(move |s, _| s.connect.visible_height = Some(visible));
        }
    };
    resize();
    let on_resize = wasm_bindgen::closure::Closure::<dyn FnMut()>::new(resize);
    if target
        .add_event_listener_with_callback("resize", on_resize.as_ref().unchecked_ref())
        .is_ok()
    {
        // The listener lives as long as the page.
        on_resize.forget();
    }
}

/// A `#token=` link pasted into a tab that already runs the app changes only the fragment, so
/// the page does not reload; the app picks the token up from the `hashchange` event.
pub(super) fn watch_sign_in_links(handle: rune::AppHandle<State>) {
    let Some(window) = web_sys::window() else {
        return;
    };
    let on_change = wasm_bindgen::closure::Closure::<dyn FnMut()>::new(move || {
        let Some(config) = crate::store::take_sign_in_link() else {
            return;
        };
        handle.update(move |s, tx| crate::state::dispatch(s, Msg::SignInLink(config), tx));
    });
    window.set_onhashchange(Some(on_change.as_ref().unchecked_ref()));
    // The listener lives as long as the page.
    on_change.forget();
}
