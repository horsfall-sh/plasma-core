// SPDX-License-Identifier: AGPL-3.0-only

//! The CSR entry point. One job: mount the app.
fn main() {
    console_error_panic_hook_stub();
    leptos::mount::mount_to_body(plasma_core_console_ui::app::App);
}

/// A panic in the verifier must be visible, not a blank page. No `console_error_panic_hook`
/// dependency for it: a hook that forwards the message to `console.error` is four lines.
fn console_error_panic_hook_stub() {
    std::panic::set_hook(Box::new(|info| {
        web_sys::console::error_1(&format!("console panic: {info}").into());
    }));
}
