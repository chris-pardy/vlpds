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
//!   here, or that the operator lets create managed ones: [`welcome`]).
//!
//! - **Groups (`--groups`).** The same sign-in, for a join link's page
//!   ([`Purpose::Join`]) or leaving a group here ([`Purpose::Leave`]), by
//!   someone whose account is elsewhere. The callback acts as that DID with
//!   the token, then revokes it (`groups_links::signed_in_elsewhere`): it
//!   redeems the link and then writes their `org.atgrp.confirmation` at their
//!   server, or leaves and deletes it. It asks, as a client of its own for
//!   that group ([`Client::Group`]), for `atproto` and the one space scope
//!   the write needs ([`confirmation_scope`]); where that's refused, as a
//!   client declaring `atproto` alone ([`Client::Basic`]), for `atproto`. The
//!   browser goes back to the group's page with a visitor session
//!   (`groups_links`), not a sign-in here.
//!
//! Storage: `p/oauth:owner:{state}\0oauth/owner` ([`OwnerState`]), one flow,
//! bound to the browser's device cookie, deleted by the callback that uses it.
//! A join link's code in it is sealed with a key the state names, as a link's
//! code is kept nowhere in the clear.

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
/// What the owner client's metadata declares: both of the above.
const DECLARED_SCOPE: &str = "atproto account:email transition:email";

/// The space scope that writes (`join`) or deletes one's own
/// `org.atgrp.confirmation/self` in `group`'s members space, and nothing
/// else: one authority, one key, one collection, the actions the write takes.
pub(super) fn confirmation_scope(group: &str, join: bool) -> String {
    use crate::oauth::scopes::{Permission, SpacePermission};
    let action = match join {
        true => vec!["create".to_string(), "update".to_string()],
        false => vec!["delete".to_string()],
    };
    Permission::Space(SpacePermission {
        space_type: crate::groups::model::MEMBERS_SPACE.into(),
        authority: group.into(),
        skey: "self".into(),
        collection: Some(vec![crate::groups::model::CONFIRMATION.into()]),
        action,
        manage: None,
    })
    .to_scope_string()
}

/// Which of this server's client identities a sign-in uses. A discoverable
/// client may ask only for scopes its metadata declares, word for word, so a
/// group's sign-ins have a document of their own naming that group's space;
/// and a server that turns that down (its scopes are newer than the server)
/// is asked again by one declaring nothing but `atproto`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Client {
    /// A character's owner: `/oauth/owner/client-metadata.json`.
    Owner,
    /// `atproto` only: `/oauth/owner/basic/client-metadata.json`.
    Basic,
    /// Joining or leaving `group`: `/oauth/owner/groups/{group}/client-metadata.json`.
    Group(String),
}

impl Client {
    fn path(&self) -> String {
        match self {
            Client::Owner => "/oauth/owner/client-metadata.json".into(),
            Client::Basic => "/oauth/owner/basic/client-metadata.json".into(),
            Client::Group(g) => format!("/oauth/owner/groups/{g}/client-metadata.json"),
        }
    }

    /// The scopes its metadata declares.
    fn declared(&self) -> String {
        match self {
            Client::Owner => DECLARED_SCOPE.into(),
            Client::Basic => "atproto".into(),
            Client::Group(g) => format!("atproto {} {}", confirmation_scope(g, true), confirmation_scope(g, false)),
        }
    }

    /// A discoverable https client; a dev server (plain http) is a loopback one.
    fn id(&self, app: &App) -> String {
        if app.public_url.starts_with("https://") {
            format!("{}{}", app.public_url.trim_end_matches('/'), self.path())
        } else {
            format!(
                "http://localhost?redirect_uri={}&scope={}",
                ou::encode_uri_component(&callback_url(app)),
                ou::encode_uri_component(&self.declared())
            )
        }
    }
}

pub fn routes() -> Router<Arc<App>> {
    Router::new()
        .route("/oauth/owner/client-metadata.json", get(client_metadata))
        .route("/oauth/owner/basic/client-metadata.json", get(basic_client_metadata))
        .route("/oauth/owner/groups/{group}/client-metadata.json", get(group_client_metadata))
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

fn client_id(app: &App) -> String {
    Client::Owner.id(app)
}

async fn client_metadata(State(app): AppState) -> Response {
    match enabled(&app) {
        true => metadata_of(&app, &Client::Owner),
        false => StatusCode::NOT_FOUND.into_response(),
    }
}

async fn basic_client_metadata(State(app): AppState) -> Response {
    match app.config.groups {
        true => metadata_of(&app, &Client::Basic),
        false => StatusCode::NOT_FOUND.into_response(),
    }
}

/// Only for a group here.
async fn group_client_metadata(
    State(app): AppState,
    axum::extract::Path(group): axum::extract::Path<String>,
) -> Response {
    if !app.config.groups || crate::groups::join::require(&app, &group).await.is_err() {
        return StatusCode::NOT_FOUND.into_response();
    }
    metadata_of(&app, &Client::Group(group))
}

fn metadata_of(app: &App, c: &Client) -> Response {
    let name = reqwest::Url::parse(&app.public_url).ok().and_then(|u| u.host_str().map(String::from));
    Json(json!({
        "client_id": c.id(app),
        "client_name": name,
        "client_uri": app.public_url,
        "redirect_uris": [callback_url(app)],
        "scope": c.declared(),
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

/// A DPoP request's body.
#[derive(Clone, Copy)]
enum Body<'a> {
    None,
    Form(&'a [(&'a str, &'a str)]),
    Json(&'a J),
}

/// A DPoP request, once more with the server's nonce when it asks for one.
/// (status, body, nonce to use next)
async fn dpop_send(
    app: &App,
    sk: &SigningKey,
    nonce: &mut Option<String>,
    method: reqwest::Method,
    url: &str,
    body: Body<'_>,
    token: Option<&str>,
) -> Result<(u16, J), String> {
    for _ in 0..2 {
        let mut rb = vlatproto::http::guarded(app.config.dev_mode).request(method.clone(), url)?.timeout(FETCH_TIMEOUT);
        rb = rb.header("DPoP", proof(sk, method.as_str(), url, nonce.as_deref(), token));
        if let Some(t) = token {
            rb = rb.header("Authorization", format!("DPoP {t}"));
        }
        match body {
            Body::None => {}
            Body::Form(f) => rb = rb.form(f),
            Body::Json(j) => rb = rb.json(j),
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

/// Whether a refused PAR is worth asking again for less. An owner's
/// sign-in: `invalid_scope` (granular scopes are newer than some servers). A
/// group's: any refusal of the request, as a server that doesn't know space
/// scopes may refuse them (`invalid_scope`) or the client metadata declaring
/// them (`invalid_client_metadata`).
fn refused_for_scope(group: bool, status: u16, body: &J) -> bool {
    match group {
        false => body["error"] == "invalid_scope",
        true => (400..500).contains(&status),
    }
}

/// What a sign-in is for when it isn't an OAuth request or the account
/// page's: a group's join link or leaving a group (`--groups`), by someone
/// whose account is elsewhere.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub(super) enum Purpose {
    /// Joining `group` with a link (`code`; sealed in the stored state).
    Join { group: String, code: String },
    /// Leaving `group`.
    Leave { group: String },
}

impl Purpose {
    pub(super) fn group(&self) -> &str {
        match self {
            Purpose::Join { group, .. } | Purpose::Leave { group } => group,
        }
    }

    /// What to ask for, in order, as which client: the next when one is
    /// refused ([`refused_for_scope`]).
    fn attempts(p: Option<&Purpose>) -> Vec<(Client, String)> {
        let Some(p) = p else { return vec![(Client::Owner, SCOPE.into()), (Client::Owner, SCOPE_FALLBACK.into())] };
        let space = confirmation_scope(p.group(), matches!(p, Purpose::Join { .. }));
        vec![(Client::Group(p.group().into()), format!("atproto {space}")), (Client::Basic, "atproto".into())]
    }

    /// The code sealed (or opened: the same xor) with a pad only this server
    /// derives from `state`.
    fn sealed(self, app: &App, state: &str, open: bool) -> Option<Purpose> {
        self.sealed_with(&ou::derive_secret(&app.config.jwt_secret, "owner-join-code"), state, open)
    }

    fn sealed_with(self, key: &[u8; 32], state: &str, open: bool) -> Option<Purpose> {
        let Purpose::Join { group, code } = self else { return Some(self) };
        let pad = ou::hmac_sha256(key, &[state.as_bytes(), b"\0", group.as_bytes()]);
        let bytes = match open {
            true => hex::decode(&code).ok()?,
            false => code.into_bytes(),
        };
        if bytes.len() > pad.len() {
            return None;
        }
        let x: Vec<u8> = bytes.iter().zip(pad.iter()).map(|(a, b)| a ^ b).collect();
        let code = match open {
            true => String::from_utf8(x).ok()?,
            false => hex::encode(x),
        };
        Some(Purpose::Join { group, code })
    }
}

/// One sign-in at another server, from [`start`] to [`callback`].
#[derive(Clone, Debug, Serialize, Deserialize)]
struct OwnerState {
    device_id: String,
    /// The OAuth request here it continues; None for the account page.
    #[serde(default)]
    request_id: Option<String>,
    /// A group's join link or leaving a group; None otherwise.
    #[serde(default)]
    purpose: Option<Purpose>,
    /// The client id it was pushed as; None: the owner client's.
    #[serde(default)]
    client_id: Option<String>,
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
/// `purpose`: a group's join link or leaving a group (with no request).
pub(super) async fn start(
    app: &App,
    device: &store::Device,
    new_cookie: bool,
    request_id: Option<String>,
    remote: Remote,
    purpose: Option<Purpose>,
) -> Response {
    let server = match auth_server(app, &remote.pds).await {
        Ok(s) => s,
        Err(e) => {
            tracing::info!(did = %remote.did, "owner sign-in: {e}");
            if let Some(p) = &purpose {
                return super::groups_links::back_to_page(p, "error=ServerUnreachable");
            }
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
    let cb = callback_url(app);
    let mut nonce = None;
    let mut pushed = None;
    let attempts = Purpose::attempts(purpose.as_ref());
    for (i, (client, scope)) in attempts.iter().enumerate() {
        let cid = client.id(app);
        let form = [
            ("client_id", cid.as_str()),
            ("response_type", "code"),
            ("redirect_uri", cb.as_str()),
            ("scope", scope.as_str()),
            ("state", state.as_str()),
            ("code_challenge", challenge.as_str()),
            ("code_challenge_method", "S256"),
            ("login_hint", remote.did.as_str()),
        ];
        match dpop_send(app, &sk, &mut nonce, reqwest::Method::POST, &server.par, Body::Form(&form), None).await {
            Ok((201 | 200, b)) => {
                pushed = b["request_uri"].as_str().map(|u| (u.to_string(), cid));
                break;
            }
            Ok((st, b)) if i + 1 < attempts.len() && refused_for_scope(purpose.is_some(), st, &b) => {
                tracing::info!(did = %remote.did, %st, %scope, "owner sign-in PAR refused, asking for less: {b}");
                continue;
            }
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
    // the link's code isn't kept in the clear
    let sealed = match &purpose {
        Some(p) => match p.clone().sealed(app, &state, false) {
            Some(s) => Some(s),
            None => return super::groups_links::back_to_page(p, "error=JoinLinkNotFound"),
        },
        None => None,
    };
    let Some((request_uri, cid)) = pushed else {
        if let Some(p) = &purpose {
            return super::groups_links::back_to_page(p, "error=SignInRefused");
        }
        return page(
            app,
            StatusCode::BAD_GATEWAY,
            &format!("{} refused the sign-in. Please try again.", host_of(&server.issuer)),
        );
    };
    let row = OwnerState {
        device_id: device.id.clone(),
        request_id,
        purpose: sealed,
        client_id: Some(cid.clone()),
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
    error_description: Option<String>,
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
    let Ok(mut st) = serde_json::from_slice::<OwnerState>(&raw) else {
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
    if let Some(p) = st.purpose.take() {
        let Some(p) = p.sealed(&app, &state, true) else { return page(&app, StatusCode::BAD_REQUEST, EXPIRED) };
        if !app.config.groups {
            return StatusCode::NOT_FOUND.into_response();
        }
        st.purpose = Some(p);
    }
    let host = host_of(&st.server.issuer);
    if let Some(e) = &q.error {
        if let Some(p) = &st.purpose {
            // turned down there, or their server's own error: back to the
            // group's page, as it was
            tracing::info!(did = %st.remote.did, "owner sign-in for a group: {e} {:?}", q.error_description);
            let why = if e == "access_denied" { "error=Cancelled" } else { "error=SignInFailed" };
            return super::groups_links::back_to_page(p, why);
        }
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
    let mut tok = match exchange(&app, &st, code).await {
        Ok(t) => t,
        Err(e) => {
            tracing::info!(did = %st.remote.did, "owner sign-in: {e}");
            if let Some(p) = &st.purpose {
                return super::groups_links::back_to_page(p, "error=SignInFailed");
            }
            return page(
                &app,
                StatusCode::BAD_GATEWAY,
                &format!("Signing in at {host} didn't work. Please try again."),
            );
        }
    };
    // a group's join link or leaving: acting with the token comes first (the
    // write at their server awaited), its revocation after, whatever came of it
    if let Some(p) = &st.purpose {
        let device = st.device_id.clone();
        let r = super::groups_links::signed_in_elsewhere(&app, &st.remote, &device, p, &mut tok).await;
        tok.revoke(&app).await;
        return r;
    }
    let email = tok.email(&app).await;
    tok.revoke(&app).await;
    remember_contact(&app, &st.remote.did, email).await;
    back(&app, &headers, &st, Some(&st.remote)).await
}

/// An access token at the person's own server, for the rest of one
/// callback: revoked before it ends.
pub(super) struct RemoteToken {
    did: String,
    pds: String,
    client_id: String,
    revoke: Option<String>,
    sk: SigningKey,
    /// The authorization server's DPoP nonce, and the resource server's.
    nonce: Option<String>,
    rs_nonce: Option<String>,
    access: String,
}

impl RemoteToken {
    /// Whose it is.
    pub(super) fn did(&self) -> &str {
        &self.did
    }

    /// A call at the person's PDS with the token: (status, body).
    pub(super) async fn xrpc(&mut self, app: &App, nsid: &str, body: Option<&J>) -> Result<(u16, J), String> {
        let url = format!("{}/xrpc/{nsid}", self.pds);
        let (method, body) = match body {
            Some(j) => (reqwest::Method::POST, Body::Json(j)),
            None => (reqwest::Method::GET, Body::None),
        };
        dpop_send(app, &self.sk, &mut self.rs_nonce, method, &url, body, Some(&self.access)).await
    }

    /// The account's confirmed email, from `getSession`.
    async fn email(&mut self, app: &App) -> Option<String> {
        let did = self.did.clone();
        match self.xrpc(app, "com.atproto.server.getSession", None).await {
            Ok((200, s)) if s["did"].as_str() == Some(did.as_str()) && s["emailConfirmed"] == json!(true) => {
                s["email"].as_str().filter(|e| super::server::valid_email(e)).map(String::from)
            }
            Ok((st_, s)) => {
                tracing::info!(%did, "owner sign-in: getSession {st_}: no confirmed email ({})", s["error"]);
                None
            }
            Err(e) => {
                tracing::info!(%did, "owner sign-in: getSession: {e}");
                None
            }
        }
    }

    /// Revokes it at the authorization server, if it has a revocation endpoint.
    async fn revoke(&mut self, app: &App) {
        let Some(rv) = self.revoke.clone() else { return };
        let form = [("token", self.access.as_str()), ("client_id", self.client_id.as_str())];
        match dpop_send(app, &self.sk, &mut self.nonce, reqwest::Method::POST, &rv, Body::Form(&form), None).await {
            Ok((200..=299, _)) => {}
            Ok((st, b)) => tracing::info!(did = %self.did, %st, "owner sign-in: revoking the token: {b}"),
            Err(e) => tracing::info!(did = %self.did, "owner sign-in: revoking the token: {e}"),
        }
    }
}

/// The code for a token, whose `sub` must be the DID it started with.
async fn exchange(app: &App, st: &OwnerState, code: &str) -> Result<RemoteToken, String> {
    let sk = key_of(&st.dpop_key).ok_or("bad state")?;
    let mut nonce = st.nonce.clone();
    let cid = st.client_id.clone().unwrap_or_else(|| client_id(app));
    let cb = callback_url(app);
    let form = [
        ("grant_type", "authorization_code"),
        ("code", code),
        ("redirect_uri", cb.as_str()),
        ("client_id", cid.as_str()),
        ("code_verifier", st.verifier.as_str()),
    ];
    let (status, tok) =
        dpop_send(app, &sk, &mut nonce, reqwest::Method::POST, &st.server.token, Body::Form(&form), None).await?;
    if status != 200 {
        return Err(format!("token endpoint answered {status}: {tok}"));
    }
    let access = tok["access_token"].as_str().ok_or("no access token")?.to_string();
    let mut t = RemoteToken {
        did: st.remote.did.clone(),
        pds: st.remote.pds.clone(),
        client_id: cid,
        revoke: st.server.revoke.clone(),
        sk,
        nonce,
        rs_nonce: None,
        access,
    };
    if tok["sub"].as_str() != Some(st.remote.did.as_str()) {
        // someone else's: never used, and not left live
        t.revoke(app).await;
        return Err(format!("signed in as {}, not {}", tok["sub"], st.remote.did));
    }
    Ok(t)
}

/// Whether an owner elsewhere has something to do here: accounts it
/// controls, or the operator's leave to create managed ones (`managed`),
/// the first included.
async fn welcome(app: &App, did: &str) -> XResult<bool> {
    Ok(!super::controlled::controlled_by(app, did).await?.is_empty()
        || super::managed::may_create_elsewhere(app, did).await?)
}

/// Only for a DID that is [`welcome`]: nobody else's address is kept.
async fn remember_contact(app: &App, did: &str, email: Option<String>) {
    let Some(email) = email else { return };
    if !welcome(app, did).await.unwrap_or(false) {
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
    /// `join` (with `group` and `code`) or `leave` (with `group`): a
    /// group's page (`--groups`); absent: the account page.
    #[serde(default)]
    purpose: Option<String>,
    #[serde(default)]
    group: Option<String>,
    #[serde(default)]
    code: Option<String>,
}

/// The account page's "Continue at <server>": the same sign-in, back to the
/// account page instead of an OAuth request. With a `purpose`, a group's
/// join or leave page's: back there.
async fn start_for_account(State(app): AppState, headers: HeaderMap, Query(q): Query<StartQ>) -> Response {
    use crate::ratelimit as rl;
    if rl::check_ip(&[&rl::GLOBAL_IP, &rl::OAUTH_SIGN_IN_IP], 1).is_err() {
        return page(&app, StatusCode::TOO_MANY_REQUESTS, "Too many sign-in attempts. Please try again later.");
    }
    let purpose = match (q.purpose.as_deref(), q.group, q.code) {
        (None, _, _) => None,
        _ if !app.config.groups => return StatusCode::NOT_FOUND.into_response(),
        (Some("join"), Some(group), Some(code)) => {
            let Some(code) = crate::groups::links::normalize_code(&code) else {
                return super::groups_links::back_to_page(&Purpose::Join { group, code }, "error=JoinLinkNotFound");
            };
            let p = Purpose::Join { group, code };
            // a link that won't let anyone in sends nobody off to sign in
            if let Err(e) = super::groups_links::live_link(&app, &p).await {
                return super::groups_links::back_to_page(&p, &format!("error={}", ou::encode_uri_component(&e)));
            }
            Some(p)
        }
        (Some("leave"), Some(group), _) => {
            let p = Purpose::Leave { group };
            if let Err(e) = crate::groups::join::require(&app, p.group()).await {
                return super::groups_links::back_to_page(&p, &format!("error={}", ou::encode_uri_component(&e.error)));
            }
            Some(p)
        }
        _ => return page(&app, StatusCode::BAD_REQUEST, "This link is incomplete."),
    };
    let Some(remote) = remote_of(&app, &q.identifier).await else {
        return match &purpose {
            Some(p) => super::groups_links::back_to_page(p, "error=NotElsewhere"),
            None => super::oauth::redirect_to("/account"),
        };
    };
    let (device, new_cookie) = match super::oauth::device_for(&app, &headers).await {
        Ok(d) => d,
        Err(e) => return page(&app, e.status, &e.description),
    };
    start(&app, &device, new_cookie, None, remote, purpose).await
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
    if !welcome(&app, &a.did).await? {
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::groups::model::CONFIRMATION;
    use crate::oauth::scopes::{Permission, SpaceAccess, SpaceTarget};

    #[test]
    fn group_scopes_are_canonical_and_narrow() {
        let g = "did:plc:group";
        let t = SpaceTarget { space_type: "org.atgrp.members", authority: g, skey: "self" };
        let w = |a| SpaceAccess::Write(a, CONFIRMATION);
        for (join, allowed) in [(true, &["create", "update"][..]), (false, &["delete"][..])] {
            let s = confirmation_scope(g, join);
            let Some(Permission::Space(p)) = Permission::parse(&s) else { panic!("{s}") };
            assert_eq!(Permission::Space(p.clone()).to_scope_string(), s);
            // the group's client declares it word for word
            assert!(Client::Group(g.into()).declared().split(' ').any(|d| d == s));
            for a in ["create", "update", "delete"] {
                assert_eq!(p.matches(&t, w(a)), allowed.contains(&a), "{s} {a}");
                assert!(!p.matches(&t, SpaceAccess::Write(a, "org.atgrp.membership")));
            }
            assert!(!p.matches(&t, SpaceAccess::Read));
            assert!(!p.matches(&SpaceTarget { skey: "other", ..t }, w(allowed[0])));
            assert!(!p.matches(&SpaceTarget { authority: "did:plc:other", ..t }, w(allowed[0])));
            assert!(!p.matches(&SpaceTarget { space_type: "org.atgrp.meta", ..t }, w(allowed[0])));
        }
    }

    #[test]
    fn each_sign_in_asks_for_less_as_a_client_declaring_it() {
        let join = Purpose::Join { group: "did:plc:group".into(), code: "x".into() };
        let leave = Purpose::Leave { group: "did:plc:group".into() };
        for p in [None, Some(&join), Some(&leave)] {
            for (c, scope) in Purpose::attempts(p) {
                let declared = c.declared();
                for s in scope.split(' ') {
                    assert!(declared.split(' ').any(|d| d == s), "{c:?} doesn't declare {s}");
                }
            }
        }
        // the owner's sign-in is as it was
        assert_eq!(
            Purpose::attempts(None),
            [(Client::Owner, SCOPE.to_string()), (Client::Owner, SCOPE_FALLBACK.to_string())]
        );
        let a = Purpose::attempts(Some(&join));
        assert_eq!(a[0].0, Client::Group("did:plc:group".into()));
        assert_eq!(a[0].1, format!("atproto {}", confirmation_scope("did:plc:group", true)));
        assert_eq!(a[1], (Client::Basic, "atproto".to_string()));
        assert_eq!(
            Purpose::attempts(Some(&leave))[0].1,
            format!("atproto {}", confirmation_scope("did:plc:group", false))
        );
        // an owner's sign-in asks again only for a refused scope; a group's for any refusal
        let b = |e: &str| json!({ "error": e });
        assert!(refused_for_scope(false, 400, &b("invalid_scope")));
        assert!(!refused_for_scope(false, 400, &b("invalid_client_metadata")));
        assert!(refused_for_scope(true, 400, &b("invalid_client_metadata")));
        assert!(refused_for_scope(true, 400, &b("invalid_scope")));
        assert!(!refused_for_scope(true, 503, &b("server_error")));
    }

    #[test]
    fn a_join_code_is_sealed_in_the_state() {
        let key = [7u8; 32];
        let p = Purpose::Join { group: "did:plc:group".into(), code: "abcdefghijklmnop".into() };
        let sealed = p.clone().sealed_with(&key, "state1", false).unwrap();
        assert!(!serde_json::to_string(&sealed).unwrap().contains("abcdefghijklmnop"));
        assert_eq!(sealed.clone().sealed_with(&key, "state1", true), Some(p.clone()));
        assert_ne!(sealed.clone().sealed_with(&key, "state2", true), Some(p.clone()));
        assert_ne!(sealed.sealed_with(&[8u8; 32], "state1", true), Some(p));
    }
}
