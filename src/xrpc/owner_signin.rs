//! Owners on other servers (`--controlled-accounts`): a character's owner
//! hosted elsewhere signs in at its own server, with this one as an
//! ordinary atproto OAuth client, and comes back as that DID.
//!
//! - The sign-in page asks [`where_`] about the identifier typed (and the
//!   form post checks again): one hosted elsewhere gets "Continue at
//!   <server>" in place of the password, and the post starts [`start`].
//! - [`start`] resolves the DID's PDS and its authorization server, pushes a
//!   request (PKCE, DPoP, `login_hint`, scope `atproto account:email`, or
//!   `transition:email` where granular scopes are refused) and sends the
//!   browser there.
//! - [`callback`] exchanges the code, checks `sub` is the DID it started
//!   with, reads `email`/`emailConfirmed` with `getSession`, revokes the
//!   token and keeps nothing of the other server's. The device remembers
//!   the DID as signed in (a remote [`DeviceAccount`]), and the OAuth flow
//!   goes on to pick one of its characters here.
//! - The owner's confirmed email is kept, for its characters' mail, as
//!   `p/_controls:{did}\0contact` (only for a DID that controls accounts
//!   here).
//!
//! Storage: `p/oauth:owner:{state}\0oauth/owner` ([`OwnerState`]), one flow,
//! bound to the browser's device cookie, deleted by the callback that uses it.

use super::cas::{Cond, Op};
use super::*;
use crate::oauth::store::{self, DeviceAccount};
use crate::oauth::util as ou;
use axum::http::HeaderValue;
use p256::ecdsa::{Signature, SigningKey};
use serde::Serialize;

const STATE_ROW: &str = "oauth/owner";
const STATE_TTL: i64 = 600;
const CONTACT: &str = "contact";
const FETCH_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(8);
const SCOPE: &str = "atproto account:email";
const SCOPE_FALLBACK: &str = "atproto transition:email";
/// What the client metadata declares: both of the above.
const DECLARED_SCOPE: &str = "atproto account:email transition:email";

pub fn routes() -> Router<Arc<App>> {
    Router::new()
        .route("/oauth/owner/client-metadata.json", get(client_metadata))
        .route("/oauth/owner/where", get(where_))
        .route("/oauth/owner/callback", get(callback))
        .route("/oauth/owner/start", get(start_for_account))
        .route("/xrpc/vlpds.account.createOwnerSession", post(create_owner_session))
}

/// Signing in here as a DID hosted elsewhere: for a character's owner
/// (`--controlled-accounts`) or a group's member (`--groups`).
pub(super) fn enabled(app: &App) -> bool {
    app.config.controlled_accounts || app.config.groups
}

fn callback_url(app: &App) -> String {
    format!("{}/oauth/owner/callback", app.public_url.trim_end_matches('/'))
}

/// A discoverable https client; a dev server (plain http) is a loopback one.
fn client_id(app: &App) -> String {
    if app.public_url.starts_with("https://") {
        format!("{}/oauth/owner/client-metadata.json", app.public_url.trim_end_matches('/'))
    } else {
        format!(
            "http://localhost?redirect_uri={}&scope={}",
            ou::encode_uri_component(&callback_url(app)),
            ou::encode_uri_component(DECLARED_SCOPE)
        )
    }
}

async fn client_metadata(State(app): AppState) -> Response {
    if !enabled(&app) {
        return StatusCode::NOT_FOUND.into_response();
    }
    let name = reqwest::Url::parse(&app.public_url).ok().and_then(|u| u.host_str().map(String::from));
    Json(json!({
        "client_id": client_id(&app),
        "client_name": name,
        "client_uri": app.public_url,
        "redirect_uris": [callback_url(&app)],
        "scope": DECLARED_SCOPE,
        "grant_types": ["authorization_code"],
        "response_types": ["code"],
        "token_endpoint_auth_method": "none",
        "application_type": "web",
        "dpop_bound_access_tokens": true,
    }))
    .into_response()
}

/// A DID hosted on another server, as far as its document says.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct Remote {
    pub did: String,
    pub handle: String,
    pub pds: String,
}

/// `ident` (a handle or DID, not an email) when it names an identity whose
/// PDS is another server. Accounts here, characters included, are None, as
/// is anything that doesn't resolve.
pub(super) async fn remote_of(app: &App, ident: &str) -> Option<Remote> {
    if !enabled(app) {
        return None;
    }
    let ident = ident.trim().trim_start_matches('@').to_lowercase();
    if ident.is_empty() || ident.contains('@') || (!ident.starts_with("did:") && !ident.contains('.')) {
        return None;
    }
    let (acct, info) = super::identity::identity_info(app, &ident, false).await.ok()?;
    if acct.is_some() {
        return None;
    }
    let pds = info["didDoc"]["service"]
        .as_array()?
        .iter()
        .find(|s| s["id"].as_str().is_some_and(|i| i.ends_with("#atproto_pds")))?["serviceEndpoint"]
        .as_str()?
        .trim_end_matches('/')
        .to_string();
    if pds == app.public_url.trim_end_matches('/') {
        return None;
    }
    let handle = info["handle"].as_str().filter(|h| *h != "handle.invalid").unwrap_or(&ident).to_string();
    Some(Remote { did: info["did"].as_str()?.to_string(), handle, pds })
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct AuthServer {
    issuer: String,
    par: String,
    authorize: String,
    token: String,
    #[serde(default)]
    revoke: Option<String>,
}

async fn fetch_json(app: &App, url: &str) -> Result<J, String> {
    let r = vlatproto::http::guarded(app.config.dev_mode)
        .get(url)?
        .header("accept", "application/json")
        .timeout(FETCH_TIMEOUT)
        .send()
        .await
        .map_err(|e| e.to_string())?;
    if !r.status().is_success() {
        return Err(format!("{url}: HTTP {}", r.status().as_u16()));
    }
    let b = r.bytes().await.map_err(|e| e.to_string())?;
    if b.len() > 64 << 10 {
        return Err(format!("{url}: response too large"));
    }
    serde_json::from_slice(&b).map_err(|e| format!("{url}: {e}"))
}

/// The PDS's authorization server, as its protected-resource metadata names it.
async fn auth_server(app: &App, pds: &str) -> Result<AuthServer, String> {
    let pr = fetch_json(app, &format!("{pds}/.well-known/oauth-protected-resource")).await?;
    let issuer = pr["authorization_servers"][0].as_str().ok_or("no authorization server")?.trim_end_matches('/');
    let m = fetch_json(app, &format!("{issuer}/.well-known/oauth-authorization-server")).await?;
    if m["issuer"].as_str().map(|i| i.trim_end_matches('/')) != Some(issuer) {
        return Err("the authorization server's issuer doesn't match".into());
    }
    let s = |k: &str| m[k].as_str().map(String::from).ok_or(format!("no {k}"));
    Ok(AuthServer {
        issuer: m["issuer"].as_str().unwrap_or(issuer).to_string(),
        par: s("pushed_authorization_request_endpoint")?,
        authorize: s("authorization_endpoint")?,
        token: s("token_endpoint")?,
        revoke: m["revocation_endpoint"].as_str().map(String::from),
    })
}

fn host_of(url: &str) -> String {
    reqwest::Url::parse(url).ok().and_then(|u| u.host_str().map(String::from)).unwrap_or_else(|| url.to_string())
}

#[derive(Deserialize)]
struct WhereQ {
    identifier: String,
}

/// The sign-in page's question about what's typed: `{"host": …}` (its
/// authorization server's host) for an identity hosted elsewhere, else `{}`.
/// It says the same for every account here, characters included.
async fn where_(State(app): AppState, Query(q): Query<WhereQ>) -> Response {
    use crate::ratelimit as rl;
    if rl::check_ip(&[&rl::GLOBAL_IP, &rl::OAUTH_SIGN_IN_IP], 1).is_err() {
        return (StatusCode::TOO_MANY_REQUESTS, Json(json!({}))).into_response();
    }
    let mut out = json!({});
    if let Some(r) = remote_of(&app, &q.identifier).await {
        out["host"] = json!(match auth_server(&app, &r.pds).await {
            Ok(a) => host_of(&a.issuer),
            Err(_) => host_of(&r.pds),
        });
    }
    let mut resp = Json(out).into_response();
    resp.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

// --- DPoP, as a client ---

fn new_key() -> (SigningKey, String) {
    loop {
        let mut seed = [0u8; 32];
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut seed);
        if let Ok(sk) = SigningKey::from_bytes(&seed.into()) {
            return (sk, ou::b64u(seed));
        }
    }
}

fn key_of(seed: &str) -> Option<SigningKey> {
    let b: [u8; 32] = ou::b64u_decode(seed)?.try_into().ok()?;
    SigningKey::from_bytes(&b.into()).ok()
}

fn proof(sk: &SigningKey, htm: &str, htu: &str, nonce: Option<&str>, ath: Option<&str>) -> String {
    use p256::ecdsa::signature::RandomizedSigner;
    use p256::elliptic_curve::{common::getrandom::SysRng, rand_core::UnwrapErr};
    let header = json!({"typ": "dpop+jwt", "alg": "ES256", "jwk": crate::oauth::jose::key_to_jwk(sk.verifying_key())});
    let mut payload = json!({"jti": ou::random_id("", 16), "htm": htm, "htu": htu, "iat": ou::now_secs()});
    if let Some(n) = nonce {
        payload["nonce"] = json!(n);
    }
    if let Some(t) = ath {
        payload["ath"] = json!(ou::sha256_b64u(t));
    }
    let input = format!(
        "{}.{}",
        ou::b64u(serde_json::to_vec(&header).unwrap()),
        ou::b64u(serde_json::to_vec(&payload).unwrap())
    );
    let sig: Signature = sk.sign_with_rng(&mut UnwrapErr(SysRng), input.as_bytes());
    format!("{input}.{}", ou::b64u(sig.to_bytes()))
}

/// A DPoP request, once more with the server's nonce when it asks for one.
/// (status, body, nonce to use next)
async fn dpop_send(
    app: &App,
    sk: &SigningKey,
    nonce: &mut Option<String>,
    method: reqwest::Method,
    url: &str,
    form: Option<&[(&str, &str)]>,
    token: Option<&str>,
) -> Result<(u16, J), String> {
    for _ in 0..2 {
        let mut rb = vlatproto::http::guarded(app.config.dev_mode).request(method.clone(), url)?.timeout(FETCH_TIMEOUT);
        rb = rb.header("DPoP", proof(sk, method.as_str(), url, nonce.as_deref(), token));
        if let Some(t) = token {
            rb = rb.header("Authorization", format!("DPoP {t}"));
        }
        if let Some(f) = form {
            rb = rb.form(f);
        }
        let r = rb.send().await.map_err(|e| e.to_string())?;
        let status = r.status().as_u16();
        let fresh = r.headers().get("dpop-nonce").and_then(|v| v.to_str().ok()).map(String::from);
        let www = r.headers().get("www-authenticate").and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
        let b = r.bytes().await.map_err(|e| e.to_string())?;
        let body: J = serde_json::from_slice(&b).unwrap_or(J::Null);
        let wants_nonce = body["error"] == "use_dpop_nonce" || www.contains("use_dpop_nonce");
        if fresh.is_some() {
            *nonce = fresh;
        }
        if wants_nonce && nonce.is_some() {
            continue;
        }
        return Ok((status, body));
    }
    Err(format!("{url}: the server kept asking for a new DPoP nonce"))
}

// --- the flow ---

/// One sign-in at another server, from [`start`] to [`callback`].
#[derive(Clone, Debug, Serialize, Deserialize)]
struct OwnerState {
    device_id: String,
    /// The OAuth request here it continues; None for the account page.
    #[serde(default)]
    request_id: Option<String>,
    remote: Remote,
    server: AuthServer,
    dpop_key: String,
    #[serde(default)]
    nonce: Option<String>,
    verifier: String,
    created_at: i64,
}

fn state_routing(state: &str) -> String {
    format!("oauth:owner:{state}")
}

fn valid_state(s: &str) -> bool {
    (16..=64).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn page(app: &App, status: StatusCode, msg: &str) -> Response {
    super::oauth::error_page(app, status, "Sign-in failed", msg)
}

/// Pushes a request to `remote`'s authorization server and sends the
/// browser there. `request_id`: the OAuth request here it continues.
pub(super) async fn start(
    app: &App,
    device: &store::Device,
    new_cookie: bool,
    request_id: Option<String>,
    remote: Remote,
) -> Response {
    let server = match auth_server(app, &remote.pds).await {
        Ok(s) => s,
        Err(e) => {
            tracing::info!(did = %remote.did, "owner sign-in: {e}");
            return page(
                app,
                StatusCode::BAD_GATEWAY,
                &format!("We couldn't reach {}. Please try again.", host_of(&remote.pds)),
            );
        }
    };
    let (sk, seed) = new_key();
    let verifier = ou::random_id("", 32);
    let challenge = ou::sha256_b64u(&verifier);
    let state = ou::random_id("", 24);
    let (cid, cb) = (client_id(app), callback_url(app));
    let mut nonce = None;
    let mut pushed = None;
    for scope in [SCOPE, SCOPE_FALLBACK] {
        let form = [
            ("client_id", cid.as_str()),
            ("response_type", "code"),
            ("redirect_uri", cb.as_str()),
            ("scope", scope),
            ("state", state.as_str()),
            ("code_challenge", challenge.as_str()),
            ("code_challenge_method", "S256"),
            ("login_hint", remote.did.as_str()),
        ];
        match dpop_send(app, &sk, &mut nonce, reqwest::Method::POST, &server.par, Some(&form), None).await {
            Ok((201 | 200, b)) => {
                pushed = b["request_uri"].as_str().map(String::from);
                break;
            }
            // granular scopes are newer than some servers
            Ok((_, b)) if b["error"] == "invalid_scope" && scope == SCOPE => continue,
            Ok((st, b)) => {
                tracing::info!(did = %remote.did, %st, "owner sign-in PAR refused: {b}");
                break;
            }
            Err(e) => {
                tracing::info!(did = %remote.did, "owner sign-in PAR: {e}");
                break;
            }
        }
    }
    let Some(request_uri) = pushed else {
        return page(
            app,
            StatusCode::BAD_GATEWAY,
            &format!("{} refused the sign-in. Please try again.", host_of(&server.issuer)),
        );
    };
    let row = OwnerState {
        device_id: device.id.clone(),
        request_id,
        remote,
        server: server.clone(),
        dpop_key: seed,
        nonce,
        verifier,
        created_at: ou::now_secs(),
    };
    let val = Bytes::from(super::server::to_json_bytes(&row));
    match app
        .private_cas(&state_routing(&state), vec![Cond::eq(STATE_ROW, None)], vec![Op::put(STATE_ROW, Some(val))])
        .await
    {
        Ok(o) if o.applied => {}
        Ok(_) => return page(app, StatusCode::INTERNAL_SERVER_ERROR, "Please try again."),
        Err(e) => return page(app, e.status, &e.message),
    }
    let url = format!(
        "{}?client_id={}&request_uri={}",
        server.authorize,
        ou::encode_uri_component(&cid),
        ou::encode_uri_component(&request_uri)
    );
    let mut r = super::oauth::redirect_to(&url);
    if new_cookie {
        r.headers_mut().insert(header::SET_COOKIE, super::oauth::device_cookie(app, device));
    }
    r
}

#[derive(Deserialize, Default)]
struct CallbackQ {
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    code: Option<String>,
    #[serde(default)]
    error: Option<String>,
    #[serde(default)]
    iss: Option<String>,
}

const EXPIRED: &str = "This sign-in expired or was already used. Please start again.";

/// Back from the owner's server: only the browser that started it, once.
async fn callback(State(app): AppState, headers: HeaderMap, Query(q): Query<CallbackQ>) -> Response {
    use crate::ratelimit as rl;
    if !enabled(&app) {
        return StatusCode::NOT_FOUND.into_response();
    }
    if rl::check_ip(&[&rl::GLOBAL_IP, &rl::OAUTH_SIGN_IN_IP], 1).is_err() {
        return page(&app, StatusCode::TOO_MANY_REQUESTS, "Too many sign-in attempts. Please try again later.");
    }
    let state = q.state.clone().unwrap_or_default();
    if !valid_state(&state) {
        return page(&app, StatusCode::BAD_REQUEST, EXPIRED);
    }
    let routing = state_routing(&state);
    let raw = match app.get_private(&routing, STATE_ROW).await {
        Ok(Some(r)) => r,
        Ok(None) => return page(&app, StatusCode::BAD_REQUEST, EXPIRED),
        Err(e) => return page(&app, e.status, &e.message),
    };
    let Ok(st) = serde_json::from_slice::<OwnerState>(&raw) else {
        return page(&app, StatusCode::BAD_REQUEST, EXPIRED);
    };
    if st.created_at + STATE_TTL < ou::now_secs() {
        return page(&app, StatusCode::BAD_REQUEST, EXPIRED);
    }
    if super::oauth::device_cookie_id(&headers).as_deref() != Some(st.device_id.as_str()) {
        return page(
            &app,
            StatusCode::BAD_REQUEST,
            "This sign-in was started in another browser. Please start again here.",
        );
    }
    match app.private_cas(&routing, vec![Cond::eq(STATE_ROW, Some(raw))], vec![Op::put(STATE_ROW, None)]).await {
        Ok(o) if o.applied => {}
        Ok(_) => return page(&app, StatusCode::BAD_REQUEST, EXPIRED),
        Err(e) => return page(&app, e.status, &e.message),
    }
    let host = host_of(&st.server.issuer);
    if q.error.is_some() {
        return back(&app, &headers, &st, None).await;
    }
    if q.iss.as_deref().map(|i| i.trim_end_matches('/')) != Some(st.server.issuer.trim_end_matches('/')) {
        return page(
            &app,
            StatusCode::BAD_REQUEST,
            &format!("The answer didn't come from {host}. Please start again."),
        );
    }
    let Some(code) = q.code.as_deref() else { return page(&app, StatusCode::BAD_REQUEST, EXPIRED) };
    match redeem(&app, &st, code).await {
        Ok(email) => {
            remember_contact(&app, &st.remote.did, email).await;
            back(&app, &headers, &st, Some(&st.remote)).await
        }
        Err(e) => {
            tracing::info!(did = %st.remote.did, "owner sign-in: {e}");
            page(&app, StatusCode::BAD_GATEWAY, &format!("Signing in at {host} didn't work. Please try again."))
        }
    }
}

/// The code for a token (whose `sub` must be the DID it started with), the
/// account's confirmed email, then the token revoked. Nothing is kept.
async fn redeem(app: &App, st: &OwnerState, code: &str) -> Result<Option<String>, String> {
    let sk = key_of(&st.dpop_key).ok_or("bad state")?;
    let mut nonce = st.nonce.clone();
    let (cid, cb) = (client_id(app), callback_url(app));
    let form = [
        ("grant_type", "authorization_code"),
        ("code", code),
        ("redirect_uri", cb.as_str()),
        ("client_id", cid.as_str()),
        ("code_verifier", st.verifier.as_str()),
    ];
    let (status, tok) =
        dpop_send(app, &sk, &mut nonce, reqwest::Method::POST, &st.server.token, Some(&form), None).await?;
    if status != 200 {
        return Err(format!("token endpoint answered {status}: {tok}"));
    }
    if tok["sub"].as_str() != Some(st.remote.did.as_str()) {
        return Err(format!("signed in as {}, not {}", tok["sub"], st.remote.did));
    }
    let access = tok["access_token"].as_str().ok_or("no access token")?.to_string();
    // the resource server keeps its own nonces
    let mut rs_nonce = None;
    let url = format!("{}/xrpc/com.atproto.server.getSession", st.remote.pds);
    let email = match dpop_send(app, &sk, &mut rs_nonce, reqwest::Method::GET, &url, None, Some(&access)).await {
        Ok((200, s)) if s["did"].as_str() == Some(st.remote.did.as_str()) && s["emailConfirmed"] == json!(true) => {
            s["email"].as_str().filter(|e| super::server::valid_email(e)).map(String::from)
        }
        Ok((st_, s)) => {
            tracing::info!(did = %st.remote.did, "owner sign-in: getSession {st_}: no confirmed email ({})", s["error"]);
            None
        }
        Err(e) => {
            tracing::info!(did = %st.remote.did, "owner sign-in: getSession: {e}");
            None
        }
    };
    if let Some(rv) = &st.server.revoke {
        let form = [("token", access.as_str()), ("client_id", cid.as_str())];
        if let Err(e) = dpop_send(app, &sk, &mut nonce, reqwest::Method::POST, rv, Some(&form), None).await {
            tracing::info!(did = %st.remote.did, "owner sign-in: revoking the token: {e}");
        }
    }
    Ok(email)
}

/// Only for a DID that controls accounts here: nobody else's address is kept.
async fn remember_contact(app: &App, did: &str, email: Option<String>) {
    let Some(email) = email else { return };
    if super::controlled::controlled_by(app, did).await.map(|v| v.is_empty()).unwrap_or(true) {
        return;
    }
    let row = json!({"email": email, "at": ou::now_secs()});
    let r = super::controlled::index_routing(did);
    let muts = vec![super::server::pmut(&r, CONTACT, Some(super::server::to_json_bytes(&row)))];
    if let Err(e) = app.put_private(&r, muts).await {
        tracing::warn!(%did, "keeping an owner's email: {}", e.message);
    }
}

/// The confirmed email a remote owner's server gave at its last sign-in here.
pub(super) async fn contact_email(app: &App, did: &str) -> Option<String> {
    let r = super::controlled::index_routing(did);
    let row = super::server::get_json::<J>(app, &r, CONTACT).await.ok()??;
    row["email"].as_str().map(String::from)
}

/// Remembers the owner on this device and goes back to what started it.
/// `remote` None: the owner turned the sign-in down there.
async fn back(app: &App, headers: &HeaderMap, st: &OwnerState, remote: Option<&Remote>) -> Response {
    let Some(id) = &st.request_id else {
        return back_to_account_page(app, headers, remote).await;
    };
    let mut flow = match super::oauth::load_flow_for(app, headers, id).await {
        Ok(f) => f,
        Err(r) => return r,
    };
    let Some(remote) = remote else {
        return super::oauth::login_page_for(app, &flow, &st.remote.handle, Some("Sign-in was cancelled."));
    };
    let now = ou::now_secs();
    flow.device.accounts.retain(|a| a.did != remote.did);
    flow.device.accounts.push(DeviceAccount {
        did: remote.did.clone(),
        authenticated_at: now,
        auth_epoch: String::new(),
        auth_cred: None,
        app_handoff_until: 0,
        remote_handle: Some(remote.handle.clone()),
    });
    flow.device.last_seen_at = now;
    if let Err(e) = store::put_device(app, &flow.device).await {
        return page(app, e.status, &e.description);
    }
    super::oauth::signed_in_step_for(app, flow, &remote.did).await
}

// --- the account page ---

const HANDOFF_SECS: i64 = 120;
/// How long the account page's owner session lasts: then it signs in again.
const OWNER_SESSION_SECS: i64 = 2 * 3600;
const OWNER_TOKEN_PREFIX: &str = "vlown.";

#[derive(Deserialize)]
struct StartQ {
    identifier: String,
}

/// The account page's "Continue at <server>": the same sign-in, back to the
/// account page instead of an OAuth request.
async fn start_for_account(State(app): AppState, headers: HeaderMap, Query(q): Query<StartQ>) -> Response {
    use crate::ratelimit as rl;
    if rl::check_ip(&[&rl::GLOBAL_IP, &rl::OAUTH_SIGN_IN_IP], 1).is_err() {
        return page(&app, StatusCode::TOO_MANY_REQUESTS, "Too many sign-in attempts. Please try again later.");
    }
    let Some(remote) = remote_of(&app, &q.identifier).await else {
        return super::oauth::redirect_to("/account");
    };
    let (device, new_cookie) = match super::oauth::device_for(&app, &headers).await {
        Ok(d) => d,
        Err(e) => return page(&app, e.status, &e.description),
    };
    start(&app, &device, new_cookie, None, remote).await
}

async fn back_to_account_page(app: &App, headers: &HeaderMap, remote: Option<&Remote>) -> Response {
    let Some(remote) = remote else { return super::oauth::redirect_to("/account") };
    let (mut device, _) = match super::oauth::device_for(app, headers).await {
        Ok(d) => d,
        Err(e) => return page(app, e.status, &e.description),
    };
    let now = ou::now_secs();
    device.accounts.retain(|a| a.did != remote.did);
    device.accounts.push(DeviceAccount {
        did: remote.did.clone(),
        authenticated_at: now,
        auth_epoch: String::new(),
        auth_cred: None,
        app_handoff_until: now + HANDOFF_SECS,
        remote_handle: Some(remote.handle.clone()),
    });
    device.last_seen_at = now;
    if let Err(e) = store::put_device(app, &device).await {
        return page(app, e.status, &e.description);
    }
    super::oauth::redirect_to("/account?signin=owner")
}

fn owner_key(app: &App) -> [u8; 32] {
    ou::derive_secret(&app.config.jwt_secret, "owner-session")
}

fn mint_owner_token(app: &App, did: &str, handle: &str, exp: i64) -> String {
    let payload = ou::b64u(super::server::to_json_bytes(&json!({"did": did, "handle": handle, "exp": exp})));
    let mac = ou::hmac_sha256(&owner_key(app), &[payload.as_bytes()]);
    format!("{OWNER_TOKEN_PREFIX}{payload}.{}", ou::b64u(mac))
}

/// The DID of a current owner session token (vlpds.account.createOwnerSession).
pub(super) fn verify_owner_token(app: &App, tok: &str) -> Option<String> {
    let rest = tok.strip_prefix(OWNER_TOKEN_PREFIX)?;
    let (payload, mac) = rest.split_once('.')?;
    let want = ou::b64u(ou::hmac_sha256(&owner_key(app), &[payload.as_bytes()]));
    if !crate::prims::ct_eq(want.as_bytes(), mac.as_bytes()) {
        return None;
    }
    let j: J = serde_json::from_slice(&ou::b64u_decode(payload)?).ok()?;
    if j["exp"].as_i64()? < ou::now_secs() || !app.config.controlled_accounts {
        return None;
    }
    j["did"].as_str().map(String::from)
}

/// The account page picks up an owner's sign-in at its own server, once:
/// a token that lists its characters here and opens full sessions of them
/// (vlpds.account.listControlledAccounts, createControlledSession), nothing
/// else. It has no account here of its own.
async fn create_owner_session(State(app): AppState, headers: HeaderMap) -> XResult<Json<J>> {
    crate::ratelimit::check_ip(&[&crate::ratelimit::OAUTH_SIGN_IN_IP], 1)?;
    let none = || XrpcError::auth("No sign-in to pick up on this browser");
    if !app.config.controlled_accounts || !super::server::own_page(&headers) {
        return Err(none());
    }
    let id = super::oauth::device_cookie_id(&headers).ok_or_else(none)?;
    let oauth_err =
        |e: crate::oauth::OAuthError| XrpcError { status: e.status, error: e.error, message: e.description };
    let (mut d, raw) = store::get_device_raw(&app, &id).await.map_err(oauth_err)?.ok_or_else(none)?;
    let now = ou::now_secs();
    let Some(i) = d.accounts.iter().position(|a| a.remote_handle.is_some() && a.app_handoff_until >= now) else {
        return Err(none());
    };
    let a = d.accounts[i].clone();
    d.accounts[i].app_handoff_until = 0;
    if !store::put_device_if(&app, &d, raw).await.map_err(oauth_err)? {
        return Err(none());
    }
    let handle = a.remote_handle.clone().unwrap_or_default();
    if super::controlled::controlled_by(&app, &a.did).await?.is_empty() {
        let host = reqwest::Url::parse(&app.public_url).ok().and_then(|u| u.host_str().map(String::from));
        return Err(XrpcError::bad("NoAccounts", format!("@{handle} has no accounts on {}", host.unwrap_or_default())));
    }
    let exp = now + OWNER_SESSION_SECS;
    Ok(Json(json!({
        "did": a.did,
        "handle": handle,
        "accessJwt": mint_owner_token(&app, &a.did, &handle, exp),
        "refreshJwt": "",
        "remoteOwner": true,
    })))
}
