// SPDX-License-Identifier: AGPL-3.0-only

//! Fetch, with no third-party HTTP crate: `web_sys` and nothing else.
//!
//! Every call here is a GET against the local proxy. There is no POST helper on purpose — no
//! write op is reachable from this page, and the absence is easier to audit than a guard.
use serde::de::DeserializeOwned;
use wasm_bindgen::JsCast;
use wasm_bindgen_futures::JsFuture;
use web_sys::{Request, RequestInit, Response};

use crate::types::ApiError;

/// GET `url` and decode it as `T`.
///
/// A non-2xx reply is decoded as the proxy's error envelope and reported with its code, so the
/// reader sees `acl_denied` rather than "request failed".
pub async fn get_json<T: DeserializeOwned>(url: &str) -> Result<T, String> {
    let opts = RequestInit::new();
    opts.set_method("GET");
    let req = Request::new_with_str_and_init(url, &opts).map_err(|_| "bad request url".to_string())?;

    let win = web_sys::window().ok_or("no window")?;
    let resp_val = JsFuture::from(win.fetch_with_request(&req))
        .await
        .map_err(|_| format!("{url}: the console proxy did not answer"))?;
    let resp: Response = resp_val.dyn_into().map_err(|_| "not a response".to_string())?;

    let text_val = JsFuture::from(resp.text().map_err(|_| "no body".to_string())?)
        .await
        .map_err(|_| "could not read the body".to_string())?;
    let text = text_val.as_string().unwrap_or_default();

    if resp.status() == 401 {
        // Behind the sign-in desk this says one thing: the device's sign-in has ended. The
        // reader itself never answers 401.
        let _ = win.location().set_href("/desk/sign-in");
    }
    if !resp.ok() {
        return Err(match serde_json::from_str::<ApiError>(&text) {
            Ok(e) => {
                let retry = if e.retryable {
                    ""
                } else {
                    " (not retryable — do not retry a denial, it appends to the ledger)"
                };
                format!("{}: {}{}", e.code, e.detail, retry)
            }
            Err(_) => format!("HTTP {}", resp.status()),
        });
    }

    serde_json::from_str::<T>(&text).map_err(|e| format!("{url}: unreadable reply ({e})"))
}
