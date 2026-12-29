//! The app directory (`--app-directory`): a service such as
//! <https://atstore.fyi> that lists apps and speaks `fyi.atstore.directory.*`.
//! A managed account's controller finds an app to allow in it by name
//! (`managed_apps`) instead of by its `client_id`.
//!
//! Only the search and the pick go there, from this server and without
//! saying whose they are. What it answers is a suggestion: the app's own
//! metadata, fetched here, is what the controller is shown and allows.

use super::*;
use futures::StreamExt;
use std::time::Duration;

const SEARCH: &str = "fyi.atstore.directory.searchListings";
const AUTH: &str = "fyi.atstore.directory.getListingAuth";
const MAX_BYTES: usize = 1 << 20;
const TIMEOUT: Duration = Duration::from_secs(10);
const RESULTS: &str = "10";

/// What the directory is called: its host.
pub(super) fn name(app: &App) -> Option<String> {
    let u = reqwest::Url::parse(app.config.app_directory.as_deref()?).ok()?;
    u.host_str().map(String::from)
}

fn failed(why: impl std::fmt::Display) -> XrpcError {
    tracing::warn!(error = %why, "app directory");
    XrpcError {
        status: StatusCode::BAD_GATEWAY,
        error: "UpstreamFailure".into(),
        message: "The app directory didn't answer. Try again in a moment.".into(),
    }
}

async fn query(app: &App, method: &str, params: &[(&str, &str)]) -> XResult<J> {
    let base = app.config.app_directory.as_deref().ok_or_else(|| XrpcError {
        status: StatusCode::NOT_IMPLEMENTED,
        error: "MethodNotImplemented".into(),
        message: "This PDS has no app directory (--app-directory)".into(),
    })?;
    let mut url = reqwest::Url::parse(&format!("{}/xrpc/{method}", base.trim_end_matches('/'))).map_err(failed)?;
    url.query_pairs_mut().extend_pairs(params);
    let resp = vlatproto::http::guarded(app.config.dev_mode)
        .get(url.as_str())
        .map_err(failed)?
        .header("accept", "application/json")
        .timeout(TIMEOUT)
        .send()
        .await
        .map_err(failed)?;
    let status = resp.status();
    let mut buf = Vec::new();
    let mut s = resp.bytes_stream();
    while let Some(chunk) = s.next().await {
        let chunk = chunk.map_err(failed)?;
        if buf.len() + chunk.len() > MAX_BYTES {
            return Err(failed("response too large"));
        }
        buf.extend_from_slice(&chunk);
    }
    let body: J = serde_json::from_slice(&buf).map_err(|e| failed(format!("HTTP {status}: {e}")))?;
    if body["error"] == "ListingNotFound" {
        return Err(XrpcError::bad("ListingNotFound", "The app directory doesn't list this app any more"));
    }
    match status.is_success() {
        true => Ok(body),
        false => Err(failed(format!("HTTP {status}: {}", body["error"]))),
    }
}

/// Listings matching `q`: `[{ uri, name, tagline? }]`.
pub(super) async fn search(app: &App, q: &str) -> XResult<Vec<J>> {
    let body = query(app, SEARCH, &[("q", q), ("limit", RESULTS)]).await?;
    let listings = body["listings"].as_array().ok_or_else(|| failed("no listings in the answer"))?;
    let app_of = |l: &J| {
        let mut a = json!({"uri": l["uri"].as_str()?, "name": l["name"].as_str()?});
        if let Some(t) = l["tagline"].as_str().filter(|t| !t.is_empty()) {
            a["tagline"] = json!(t);
        }
        Some(a)
    };
    Ok(listings.iter().filter_map(app_of).collect())
}

/// The `client_id` the listed app signs in with, as far as the directory
/// knows.
pub(super) async fn client_id(app: &App, listing: &str) -> XResult<String> {
    let body = query(app, AUTH, &[("uri", listing)]).await?;
    if let Some(id) = body["clientMetadataUrl"].as_str().filter(|u| !u.is_empty()) {
        return Ok(id.to_string());
    }
    Err(XrpcError::bad(
        "NoClientId",
        match body["authMethod"].as_str() {
            Some("app_password") => "This app signs in with an app password, which a managed account doesn't have.",
            _ => {
                "The app directory doesn't know how this app signs in. Try it on the account's device: \
                 if it can be allowed, you can ask for it there."
            }
        },
    ))
}
