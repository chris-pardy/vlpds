//! A managed account's own sign-in (`managed`): a passkey on each device it
//! uses, and nothing else, as it has no password.
//!
//! A controller makes a setup link (`vlpds.account.createManagedSetupLink`)
//! and opens it on the account's device (the account page shows it as a QR
//! code). The page there saves one passkey for the account, which spends the
//! link. The controller lists and removes the passkeys.
//!
//! One link at a time per account, in `p/{did}\0managed-setup` ([`Link`]):
//! the hash of its secret, for [`LINK_TTL`]. The link is spent in the same
//! compare-and-set that adds the passkey, so it can't add two, and opening
//! it (as link previews do) changes nothing.

use super::cas::{Cond, Op};
use super::controlled::{controllers, ControllerAuth};
use super::managed::{controlled_account, enabled, is_managed, need_managed, view};
use super::oauth::{error_page, form_fields, html, issuer, same_origin_post, server_error_page, set_signup_csp};
use super::passkeys::{self, Cred, Passkeys};
use super::server::{now_secs, to_json_bytes};
use super::*;
use crate::oauth::ui;
use crate::oauth::util as ou;
use crate::webauthn::{self, Fail};
use axum::body::Bytes as AxBytes;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::HashMap;

const ROW: &str = "managed-setup";
/// Long enough to fetch the device, short enough that a link left in a
/// message is no use later.
const LINK_TTL: u64 = 60 * 60;
const CAS_ROUNDS: usize = 8;
pub(super) const PATH: &str = "/oauth/managed-setup";

pub fn routes() -> Router<Arc<App>> {
    Router::new()
        .route("/xrpc/vlpds.account.createManagedSetupLink", post(create_link))
        .route("/xrpc/vlpds.account.revokeManagedSetupLink", post(revoke_link))
        .route("/xrpc/vlpds.account.removeManagedPasskey", post(remove_passkey))
        .route(PATH, get(setup_get).post(setup_post))
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Link {
    /// SHA-256 of the secret, hex.
    hash: String,
    /// The controller that made it: worth nothing once it isn't one.
    by: String,
    /// What the passkey will be called.
    name: String,
    expires_at: u64,
}

fn hash(secret: &str) -> String {
    hex::encode(Sha256::digest(format!("vlpds-managed-setup:{secret}").as_bytes()))
}

async fn load(app: &App, did: &str) -> XResult<Option<(Link, Bytes)>> {
    let Some(raw) = app.get_private(did, ROW).await? else { return Ok(None) };
    let l: Link = serde_json::from_slice(&raw).map_err(XrpcError::from_err)?;
    Ok((l.expires_at > now_secs()).then_some((l, raw)))
}

/// What the controller sees of it: never the link itself.
pub(super) async fn sign_in_view(app: &App, did: &str) -> XResult<(J, J)> {
    let link =
        load(app, did).await?.map(|(l, _)| json!({"name": l.name, "expiresAt": passkeys::rfc3339(l.expires_at)}));
    let keys: Vec<J> = passkeys::load(app, did)
        .await?
        .creds
        .iter()
        .map(|c| {
            json!({
                "id": c.id,
                "name": c.name,
                "createdAt": passkeys::rfc3339(c.created_at),
                "lastUsedAt": c.last_used_at.map(passkeys::rfc3339),
                "suspectAt": c.suspect_at.map(passkeys::rfc3339),
            })
        })
        .collect();
    Ok((json!(keys), json!(link)))
}

/// Takes away the account's passkeys, any link to add one, and what it asked
/// for: they were for
/// a managed account, and would sign in to an ordinary one without limits
/// (or the other way round, were there before anyone managed it).
pub(super) async fn clear(app: &App, did: &str) -> XResult<()> {
    app.private_cas(
        did,
        vec![],
        vec![Op::put(ROW, None), Op::put(passkeys::ROW, None), Op::put(super::managed_apps::ROW, None)],
    )
    .await?;
    passkeys::note_count(app, did, 0).await;
    Ok(())
}

// --- vlpds.account.* ---

#[derive(Deserialize)]
struct LinkIn {
    account: String,
    /// The device, for the list of passkeys.
    #[serde(default)]
    name: Option<String>,
}

/// Makes the link, in place of one made before.
async fn create_link(
    State(app): AppState,
    ControllerAuth(caller): ControllerAuth,
    Json(inp): Json<LinkIn>,
) -> XResult<Json<J>> {
    enabled(&app)?;
    let (by, a) = controlled_account(&app, &caller, &inp.account).await?;
    need_managed(&a)?;
    let name = match inp.name.as_deref().map(str::trim).filter(|n| !n.is_empty()) {
        Some(n) => passkeys::clean_name(n)?,
        None => "Passkey".into(),
    };
    if passkeys::user_handle(&a.did).is_none() {
        return Err(XrpcError::bad("InvalidRequest", "this account's DID is too long for a passkey sign-in"));
    }
    if passkeys::load(&app, &a.did).await?.creds.len() >= passkeys::MAX_PASSKEYS {
        return Err(XrpcError::bad(
            "InvalidRequest",
            "This account has the most passkeys it can have. Remove one first.",
        ));
    }
    crate::ratelimit::check(&[&crate::ratelimit::PASSKEY_REGISTER_ACCOUNT], &a.did, 1)?;
    let secret = ou::b64u(rand::random::<[u8; 32]>());
    let l = Link { hash: hash(&secret), by, name, expires_at: now_secs() + LINK_TTL };
    app.private_cas(&a.did, vec![], vec![Op::put(ROW, Some(Bytes::from(to_json_bytes(&l))))]).await?;
    let url = format!("{}{PATH}?id={}&t={secret}", issuer(&app), ou::encode_uri_component(&a.did));
    Ok(Json(json!({"url": url, "name": l.name, "expiresAt": passkeys::rfc3339(l.expires_at)})))
}

#[derive(Deserialize)]
struct AccountIn {
    account: String,
}

async fn revoke_link(
    State(app): AppState,
    ControllerAuth(caller): ControllerAuth,
    Json(inp): Json<AccountIn>,
) -> XResult<Json<J>> {
    enabled(&app)?;
    let (_, a) = controlled_account(&app, &caller, &inp.account).await?;
    app.private_cas(&a.did, vec![], vec![Op::put(ROW, None)]).await?;
    Ok(Json(view(&app, &a).await?))
}

#[derive(Deserialize)]
struct RemoveIn {
    account: String,
    id: String,
}

/// Also ends what the passkey signed in to.
async fn remove_passkey(
    State(app): AppState,
    ControllerAuth(caller): ControllerAuth,
    Json(inp): Json<RemoveIn>,
) -> XResult<Json<J>> {
    enabled(&app)?;
    let (_, a) = controlled_account(&app, &caller, &inp.account).await?;
    need_managed(&a)?;
    let gone = passkeys::remove(&app, &a.did, &inp.id).await?;
    super::server::revoke_signed_in_with(&app, &a.did, &gone.auth_ref()).await?;
    let what = format!("The passkey \u{201c}{}\u{201d} was removed from this managed account.", gone.name);
    passkeys::security_mail(&app, &a.did, &what).await;
    Ok(Json(view(&app, &a).await?))
}

// --- the page ---

const GONE: &str = "This setup link has expired or was already used. Ask for a new one.";
const REFUSED: &str = "That passkey wasn't accepted. Try again.";
const NEEDS_LOCK: &str = "That passkey can't sign in by itself: it needs a device with a screen lock (a PIN, a \
                          fingerprint or a face). Set one up, or use another device, then try again.";

/// The link's account, if the link still works.
async fn open(app: &App, did: &str, secret: &str) -> XResult<Option<(Account, Link, Bytes)>> {
    if !app.config.managed_accounts || !did.starts_with("did:") {
        return Ok(None);
    }
    let Some(a) = super::server::account_if_exists(app, did).await? else { return Ok(None) };
    let Some((l, raw)) = load(app, did).await? else { return Ok(None) };
    let good = crate::auth::ct_eq(hash(secret).as_bytes(), l.hash.as_bytes())
        && is_managed(&a)
        && controllers(&a).contains(&l.by)
        && !super::server::is_takendown_account(&a);
    Ok(good.then_some((a, l, raw)))
}

/// The registration finishes only for this link.
fn binding(did: &str, l: &Link) -> String {
    format!("managed-setup\0{did}\0{}", l.hash)
}

fn page(app: &App, a: &Account, l: &Link, secret: &str, error: Option<&str>) -> Response {
    let rp = match passkeys::rp(app) {
        Ok(rp) => rp,
        Err(e) => return server_error_page(app, "Setup failed", &e.message),
    };
    let ch = webauthn::mint_challenge(&passkeys::challenge_key(app), "register", &binding(&a.did, l), now_secs());
    let body = ui::managed_setup(
        &app.config.brand,
        PATH,
        &a.did,
        secret,
        &ui::PasskeySignup {
            handle: &a.handle,
            rp_id: &rp.id,
            challenge: &ou::b64u(ch),
            user_id: &ou::b64u(a.did.as_bytes()),
            algs: &J::from(webauthn::ALGS.to_vec()).to_string(),
            error,
        },
    );
    let status = if error.is_some() { StatusCode::BAD_REQUEST } else { StatusCode::OK };
    let mut r = html(app, status, body, &[], None);
    set_signup_csp(app, &mut r, &[]);
    r
}

fn gone(app: &App) -> Response {
    error_page(app, StatusCode::BAD_REQUEST, "This link no longer works", GONE)
}

async fn setup_get(State(app): AppState, Query(q): Query<HashMap<String, String>>) -> Response {
    let g = |k: &str| q.get(k).map(String::as_str).unwrap_or_default();
    match open(&app, g("id"), g("t")).await {
        Ok(Some((a, l, _))) => page(&app, &a, &l, g("t"), None),
        Ok(None) => gone(&app),
        Err(e) => server_error_page(&app, "Setup failed", &e.message),
    }
}

/// The page's passkey. No CSRF token: the link's secret is the proof, which
/// another site can't know.
async fn setup_post(State(app): AppState, headers: HeaderMap, body: AxBytes) -> Response {
    if !same_origin_post(&app, &headers) {
        return error_page(&app, StatusCode::FORBIDDEN, "Setup failed", "Please open the setup link again.");
    }
    let f = form_fields(&body);
    let g = |k: &str| f.get(k).map(|v| v.trim()).unwrap_or_default();
    let (a, l, raw) = match open(&app, g("id"), g("t")).await {
        Ok(Some(x)) => x,
        Ok(None) => return gone(&app),
        Err(e) => return server_error_page(&app, "Setup failed", &e.message),
    };
    let rk = match g("rk") {
        "true" => Some(true),
        "false" => Some(false),
        _ => None,
    };
    let verified = passkeys::verify_for_signup(
        &app,
        &binding(&a.did, &l),
        g("cred_id"),
        g("client_data"),
        g("attestation"),
        g("transports"),
        rk,
    );
    let (cred, ch) = match verified {
        Ok(x) => x,
        Err(fail) => {
            passkeys::count_failure(fail);
            return page(&app, &a, &l, g("t"), Some(REFUSED));
        }
    };
    // it's the only way in, so it has to do by itself
    if rk == Some(false) || !cred.uv {
        return page(&app, &a, &l, g("t"), Some(NEEDS_LOCK));
    }
    match super::internal::claim_replay_anywhere(&app, &a.did, &ch.replay_key(), ch.exp as i64).await {
        Ok(true) => {}
        Ok(false) => {
            passkeys::count_failure(Fail::Replay);
            return page(&app, &a, &l, g("t"), Some(REFUSED));
        }
        Err(e) => return server_error_page(&app, "Setup failed", &e.message),
    }
    let cred = Cred { name: l.name.clone(), ..cred };
    match add(&app, &a.did, raw, &cred).await {
        Ok(true) => {}
        Ok(false) => return gone(&app),
        Err(e) if e.status.is_server_error() => return server_error_page(&app, "Setup failed", &e.message),
        Err(e) => return page(&app, &a, &l, g("t"), Some(&e.message)),
    }
    crate::metrics::PASSKEYS.with_label_values(&["registered"]).inc();
    let what = format!(
        "A passkey \u{201c}{}\u{201d} was added to this managed account with a setup link. If that wasn't you or its \
         user, remove it on the account's page.",
        cred.name
    );
    passkeys::security_mail(&app, &a.did, &what).await;
    html(&app, StatusCode::OK, ui::managed_setup_done(&app.config.brand, &a.handle), &[], None)
}

/// Adds the passkey and spends the link (`link`: its row as read), together.
/// Ok(false): the link was spent, replaced or revoked meanwhile.
async fn add(app: &App, did: &str, link: Bytes, cred: &Cred) -> XResult<bool> {
    let _g = crate::totp::lock(did).await;
    for _ in 0..CAS_ROUNDS {
        if app.get_private(did, ROW).await?.as_ref() != Some(&link) {
            return Ok(false);
        }
        let (mut p, praw): (Passkeys, _) = passkeys::load_raw(app, did).await?;
        if p.creds.iter().any(|c| c.id == cred.id) {
            return Err(XrpcError::bad("InvalidRequest", "This passkey is already registered"));
        }
        if p.creds.len() >= passkeys::MAX_PASSKEYS {
            return Err(XrpcError::bad("InvalidRequest", "This account has the most passkeys it can have."));
        }
        p.creds.push(cred.clone());
        let conds = vec![Cond::eq(ROW, Some(link.clone())), Cond::eq(passkeys::ROW, praw)];
        let ops = vec![Op::put(ROW, None), Op::put(passkeys::ROW, Some(Bytes::from(to_json_bytes(&p))))];
        if app.private_cas(did, conds, ops).await?.applied {
            passkeys::note_count(app, did, p.creds.len()).await;
            return Ok(true);
        }
    }
    Err(super::server::cas_conflict())
}
