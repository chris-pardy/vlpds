//! Controlled accounts (`--controlled-accounts`, docs/controlled-accounts.md):
//! accounts with one or more controller DIDs in place of a password and an
//! email, such as a game's characters. A controller may be hosted here or
//! on another PDS.
//!
//!   Account.extra.controllers        [did, ...] in the order attached: the
//!                                    source of truth
//!   p/_controls:{ctrl}\0c/{did}      index: accounts here `ctrl` controls
//!                                    (checked against the account on read)
//!   p/_controls:{ctrl}\0limit        the operator's override of
//!                                    --controlled-accounts-per-controller
//!
//! A controlled account is otherwise a full account: it has app passwords
//! of its own (made through a session of it), which is how a game signs it
//! in with any atproto client. Its controller acts as it with
//! vlpds.account.createControlledSession, a session of the controlled
//! account recording the controller (`RefreshState.controller`), refused at
//! refresh once the controller is detached:
//! - with the controller's own full session: a full session (the account
//!   app's Characters page);
//! - with a service JWT from a controller on another PDS: an app-password
//!   session, held to the scopes it asks for.

use super::authn::{Auth, Credentials};
use super::moderation::{audit, ClientIp, SubjectRef, Who};
use super::server::{get_json, pmut, to_json_bytes};
use super::*;
use axum::extract::FromRequestParts;
use axum::http::request::Parts;

/// Account.extra key.
pub(super) const CONTROLLERS: &str = "controllers";
const INDEX: &str = "c/";
const LIMIT: &str = "limit";
/// Controllers one account may have.
const MAX_CONTROLLERS: usize = 8;

pub fn routes() -> Router<Arc<App>> {
    Router::new()
        .route("/xrpc/vlpds.account.createControlledAccount", post(create_controlled_account))
        .route("/xrpc/vlpds.account.listControlledAccounts", get(list_controlled_accounts))
        .route("/xrpc/vlpds.account.createControlledSession", post(create_controlled_session))
        .route("/xrpc/vlpds.admin.setAccountControllers", post(set_account_controllers))
        .route("/xrpc/vlpds.admin.setControlledAccountLimit", post(set_controlled_account_limit))
        .route("/xrpc/vlpds.admin.getControlledAccounts", get(get_controlled_accounts))
}

pub(super) fn index_routing(controller: &str) -> String {
    format!("_controls:{controller}")
}

/// The account's controllers, in the order attached.
pub(super) fn controllers(a: &Account) -> Vec<String> {
    a.extra
        .get(CONTROLLERS)
        .and_then(|v| v.as_array())
        .map(|v| v.iter().filter_map(|d| d.as_str().map(String::from)).collect())
        .unwrap_or_default()
}

pub(super) fn is_controlled(a: &Account) -> bool {
    !controllers(a).is_empty()
}

fn off() -> XrpcError {
    XrpcError {
        status: StatusCode::NOT_IMPLEMENTED,
        error: "MethodNotImplemented".into(),
        message: "Controlled accounts are off on this PDS (--controlled-accounts)".into(),
    }
}

fn enabled(app: &App) -> XResult<()> {
    if app.config.controlled_accounts {
        Ok(())
    } else {
        Err(off())
    }
}

/// Where mail for `a` goes: a controlled account's first controller (in
/// the order attached) with an email: one hosted here, its own; one
/// elsewhere, the confirmed email its server gave at its last sign-in here
/// (xrpc::owner_signin). Else the account's own email.
pub(super) async fn contact_email(app: &App, a: &Account) -> Option<String> {
    if app.config.controlled_accounts {
        for c in controllers(a) {
            match super::internal::account_anywhere(app, &c).await {
                Ok(ctrl) => {
                    if super::server::is_takendown_account(&ctrl) {
                        continue;
                    }
                    if let Some(e) = ctrl.email {
                        return Some(e);
                    }
                }
                Err(e) if e.error == "AccountNotFound" => {
                    if let Some(e) = super::owner_signin::contact_email(app, &c).await {
                        return Some(e);
                    }
                }
                Err(_) => {}
            }
        }
    }
    a.email.clone()
}

// --- the index ---

async fn index_add(app: &App, controller: &str, did: &str) -> XResult<()> {
    let r = index_routing(controller);
    let v = json!({"at": vlatproto::events::now_rfc3339()});
    app.put_private(&r, vec![pmut(&r, &format!("{INDEX}{did}"), Some(to_json_bytes(&v)))]).await
}

async fn index_remove(app: &App, controller: &str, did: &str) -> XResult<()> {
    let r = index_routing(controller);
    app.put_private(&r, vec![pmut(&r, &format!("{INDEX}{did}"), None)]).await
}

/// The accounts here `controller` controls (each checked against its
/// account: an index row left by a failed detach is skipped).
pub(super) async fn controlled_by(app: &App, controller: &str) -> XResult<Vec<Account>> {
    let rows = super::internal::scan_private_anywhere(app, &index_routing(controller), INDEX).await?;
    let mut out = Vec::new();
    for (name, _) in rows {
        let Some(did) = name.strip_prefix(INDEX) else { continue };
        match super::internal::account_anywhere(app, did).await {
            Ok(a) if controllers(&a).iter().any(|c| c == controller) => out.push(a),
            Ok(_) => {}
            Err(e) if e.error == "AccountNotFound" => {}
            Err(e) => return Err(e),
        }
    }
    Ok(out)
}

pub(super) async fn limit_override(app: &App, controller: &str) -> XResult<Option<u32>> {
    get_json::<u32>(app, &index_routing(controller), LIMIT).await
}

/// (in force, the override): 0 = unlimited.
async fn limit(app: &App, controller: &str) -> XResult<(u32, Option<u32>)> {
    let o = limit_override(app, controller).await?;
    Ok((o.unwrap_or(app.config.controlled_accounts_per_controller), o))
}

// --- who is calling ---

/// A controller: an account here (its own credentials), or (`Remote`) a
/// DID elsewhere proven by a service JWT for the method.
pub(super) enum Caller {
    Local(Credentials),
    Remote(String),
    /// An owner elsewhere that signed in at its own server for the account
    /// page (xrpc::owner_signin): its characters, with full sessions of them.
    RemoteOwner(String),
}

/// A Bearer token with `lxm` is a service JWT for the method; anything else
/// is the usual authentication.
pub(super) struct ControllerAuth(pub(super) Caller);

impl FromRequestParts<Arc<App>> for ControllerAuth {
    type Rejection = XrpcError;
    async fn from_request_parts(parts: &mut Parts, app: &Arc<App>) -> Result<Self, Self::Rejection> {
        let bearer = parts
            .headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .map(str::trim);
        if let Some(did) = bearer.and_then(|t| super::owner_signin::verify_owner_token(app, t)) {
            return Ok(ControllerAuth(Caller::RemoteOwner(did)));
        }
        if let Some(tok) = bearer.filter(|t| super::authn::has_lxm(t)) {
            let nsid = parts.uri.path().strip_prefix("/xrpc/").unwrap_or("").to_string();
            let sa = super::authn::verify_service_jwt(app, tok, Some(&nsid)).await?;
            if sa.iss.contains('#') {
                return Err(XrpcError::auth("a service of a DID can't act as its controller"));
            }
            // an account here uses its own session: a service JWT it minted
            // with getServiceAuth could come from any of its app passwords
            if super::server::account_if_exists(app, &sa.iss).await?.is_some() {
                return Err(XrpcError::auth("accounts hosted here call this with their own session"));
            }
            return Ok(ControllerAuth(Caller::Remote(sa.iss)));
        }
        Auth::from_request_parts(parts, app).await.map(|Auth(c)| ControllerAuth(Caller::Local(c)))
    }
}

/// A local controller's account: active, and not itself controlled.
async fn local_controller(app: &App, did: &str) -> XResult<Account> {
    let a = app.account(did).await?;
    if super::server::is_takendown_account(&a) || a.status.is_some() {
        return Err(XrpcError::bad("AccountInactive", "this account is not active"));
    }
    if is_controlled(&a) {
        return Err(XrpcError::bad("InvalidRequest", "a controlled account can't control accounts"));
    }
    if crate::groups::is_group(&a) {
        return Err(XrpcError::bad("InvalidRequest", "a group can't control accounts"));
    }
    Ok(a)
}

/// A refresh of `did`'s session that `controller` started: the flag is on
/// and the controller is still attached.
pub(super) async fn still_controls(app: &App, did: &str, controller: &str) -> XResult<bool> {
    if !app.config.controlled_accounts {
        return Ok(false);
    }
    let a = super::internal::account_anywhere(app, did).await?;
    Ok(controllers(&a).iter().any(|c| c == controller))
}

// --- vlpds.account.* ---

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreateIn {
    handle: String,
    /// The account's first app.bsky.actor.profile.
    display_name: Option<String>,
    description: Option<String>,
    /// A managed account (xrpc::managed).
    #[serde(default)]
    managed: bool,
}

fn genesis_profile(inp: &CreateIn) -> XResult<Vec<(String, Cid, Bytes)>> {
    let dn = inp.display_name.as_deref().map(str::trim).filter(|s| !s.is_empty());
    let desc = inp.description.as_deref().map(str::trim).filter(|s| !s.is_empty());
    if dn.is_none() && desc.is_none() {
        return Ok(Vec::new());
    }
    // the lexicon's byte bounds (640 and 2560)
    if dn.is_some_and(|s| s.len() > 640) || desc.is_some_and(|s| s.len() > 2560) {
        return Err(XrpcError::bad("InvalidRequest", "displayName or description is too long"));
    }
    let mut rec = json!({"$type": "app.bsky.actor.profile", "createdAt": vlatproto::events::now_rfc3339()});
    if let Some(d) = dn {
        rec["displayName"] = json!(d);
    }
    if let Some(d) = desc {
        rec["description"] = json!(d);
    }
    let bytes = Value::from_json(&rec).map_err(XrpcError::from_err)?.to_cbor();
    Ok(vec![("app.bsky.actor.profile/self".into(), Cid::dag_cbor(&bytes), Bytes::from(bytes))])
}

/// A new account controlled by the caller, with no password and no email,
/// up to the caller's limit (`--controlled-accounts-per-controller`, or the
/// operator's override). No invite code is needed: an account already here
/// (or a remote controller's service JWT) vouches for it.
async fn create_controlled_account(
    State(app): AppState,
    ControllerAuth(caller): ControllerAuth,
    Json(inp): Json<CreateIn>,
) -> XResult<Json<J>> {
    enabled(&app)?;
    let controller = match &caller {
        Caller::Local(creds) => {
            let did = super::server::full_access(creds)?;
            local_controller(&app, &did).await?;
            did
        }
        Caller::Remote(did) | Caller::RemoteOwner(did) => did.clone(),
    };
    if inp.managed {
        super::managed::need_approved(&app, &controller).await?;
    }
    let genesis = genesis_profile(&inp)?;
    // one creation per controller at a time on this node, so the count holds
    let e = super::server::ext(&app);
    let _g = e.lock(&index_routing(&controller)).await;
    let (max, o) = limit(&app, &controller).await?;
    // a controller elsewhere creates accounts here only once the operator
    // has given it a limit
    if matches!(caller, Caller::Remote(_) | Caller::RemoteOwner(_)) && o.is_none() {
        return Err(XrpcError::bad(
            "ControlledAccountLimit",
            "controllers on other servers need a limit from this server's operator to create accounts here",
        ));
    }
    let have = controlled_by(&app, &controller).await?.len();
    if max > 0 && have >= max as usize {
        return Err(XrpcError::bad(
            "ControlledAccountLimit",
            format!("this controller already controls {have} accounts, its limit"),
        ));
    }
    let inp = super::server::CreateAccountIn {
        handle: inp.handle,
        controllers: Some(vec![controller.clone()]),
        managed: inp.managed.then(|| super::managed::new_policy(&app)),
        genesis,
        ..Default::default()
    };
    let acct = super::server::create_account_by_operator(&app, inp).await?;
    if let Err(e) = index_add(&app, &controller, &acct.did).await {
        // the account is its controller's all the same; only the listing
        // misses it until setAccountControllers rewrites the index
        tracing::error!(did = %acct.did, %controller, "indexing a controlled account: {}", e.message);
    }
    Ok(Json(json!({"did": acct.did, "handle": acct.handle, "controllers": [controller]})))
}

fn account_view(a: &Account) -> J {
    json!({
        "did": a.did,
        "handle": a.handle,
        "controllers": controllers(a),
        "managed": super::managed::is_managed(a),
        "createdAt": a.created_at,
        "active": a.status.is_none(),
    })
}

/// The accounts here the caller controls, and its limit.
async fn list_controlled_accounts(State(app): AppState, ControllerAuth(caller): ControllerAuth) -> XResult<Json<J>> {
    enabled(&app)?;
    let controller = match &caller {
        Caller::Local(creds) => super::server::standard_no_oauth(creds)?,
        Caller::Remote(did) | Caller::RemoteOwner(did) => did.clone(),
    };
    let mut accounts = controlled_by(&app, &controller).await?;
    accounts.sort_by(|a, b| a.handle.cmp(&b.handle));
    let (max, _) = limit(&app, &controller).await?;
    Ok(Json(json!({
        "accounts": accounts.iter().map(account_view).collect::<Vec<_>>(),
        "limit": max,
        "mayManage": super::managed::approved(&app, &controller).await?,
    })))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SessionIn {
    /// The controlled account (handle or DID).
    account: String,
    /// A remote controller's session's OAuth scopes (as an app password's).
    scopes: Option<String>,
}

/// A session of a controlled account for its controller: a full session
/// for a controller here signed in with its own full session; an
/// app-password session (held to `scopes`) for one elsewhere.
async fn create_controlled_session(
    State(app): AppState,
    ClientIp(ip): ClientIp,
    ControllerAuth(caller): ControllerAuth,
    Json(inp): Json<SessionIn>,
) -> XResult<Json<J>> {
    enabled(&app)?;
    let (controller, ap) = match &caller {
        Caller::Local(creds) => {
            let did = super::server::full_access(creds)?;
            local_controller(&app, &did).await?;
            (did, None)
        }
        // it signed in at its own server just now: as an owner here does
        Caller::RemoteOwner(did) => (did.clone(), None),
        Caller::Remote(did) => {
            let scopes = super::server::app_password_scopes(inp.scopes.as_deref())?;
            let ap = super::server::AppPassRef { name: "controller".into(), privileged: false, scopes, member: None };
            (did.clone(), Some(ap))
        }
    };
    let not_yours = || XrpcError::bad("InvalidRequest", "not an account this caller controls");
    let did = app.resolve_repo(&inp.account).await.map_err(|_| not_yours())?;
    let acct = super::server::account_if_exists(&app, &did).await?.ok_or_else(not_yours)?;
    if !controllers(&acct).contains(&controller) {
        return Err(not_yours());
    }
    if super::server::is_takendown_account(&acct) {
        return Err(XrpcError::bad("AccountTakedown", "Account has been taken down"));
    }
    let (access, refresh) =
        super::server::create_session_tokens_for(&app, &acct.did, ap, false, None, None, ip, Some(controller)).await?;
    let mut out = super::server::session_info(&app, &acct, true).await;
    out["accessJwt"] = json!(access);
    out["refreshJwt"] = json!(refresh);
    Ok(Json(out))
}

// --- vlpds.admin.* ---

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SetControllersIn {
    did: String,
    /// The whole list, in order ([] makes it an ordinary account).
    controllers: Vec<String>,
    /// Also remove the account's password (and end its sessions), as for a
    /// migrated account that only its controllers should drive.
    #[serde(default)]
    remove_password: bool,
    reason: Option<String>,
    actor: Option<String>,
}

/// Attaches and detaches controllers (the operator's tool for converting
/// existing accounts; not held to the per-controller limit). A detached
/// controller's sessions on the account end.
async fn set_account_controllers(
    State(app): AppState,
    Auth(creds): Auth,
    ClientIp(ip): ClientIp,
    Json(inp): Json<SetControllersIn>,
) -> XResult<Json<J>> {
    super::admin::require_admin(&creds)?;
    enabled(&app)?;
    let acct = app.account(&inp.did).await?;
    if !inp.controllers.is_empty() {
        crate::groups::refuse_credentials(&acct)?;
    }
    let bad = |m: String| XrpcError::bad("InvalidRequest", m);
    let mut list: Vec<String> = Vec::new();
    for c in inp.controllers.iter().map(|c| c.trim()) {
        if !vlatproto::syntax::valid_did(c) {
            return Err(bad(format!("not a DID: {c}")));
        }
        if c == acct.did {
            return Err(bad("an account can't control itself".into()));
        }
        if let Some(a) = super::server::account_if_exists(&app, c).await? {
            if is_controlled(&a) {
                return Err(bad(format!("{c} is a controlled account, which can't control accounts")));
            }
            if crate::groups::is_group(&a) {
                return Err(bad(format!("{c} is a group, which can't control accounts")));
            }
        }
        if !list.iter().any(|x| x == c) {
            list.push(c.to_string());
        }
    }
    if list.len() > MAX_CONTROLLERS {
        return Err(bad(format!("at most {MAX_CONTROLLERS} controllers")));
    }
    if !list.is_empty() && !controlled_by(&app, &acct.did).await?.is_empty() {
        return Err(bad("this account controls accounts, so it can't be controlled".into()));
    }
    if list.is_empty() && super::managed::is_managed(&acct) {
        return Err(bad("a managed account needs a controller: end that first (updateManagedAccount)".into()));
    }
    let before = controllers(&acct);
    let added: Vec<String> = list.iter().filter(|c| !before.contains(c)).cloned().collect();
    let removed: Vec<String> = before.iter().filter(|c| !list.contains(c)).cloned().collect();
    // the index first, so a listing never misses an attached controller
    for c in &added {
        index_add(&app, c, &acct.did).await?;
    }
    let new = list.clone();
    super::server::update_account(&app, &acct.did, false, false, move |a| {
        match new.is_empty() {
            true => {
                a.extra.remove(CONTROLLERS);
            }
            false => {
                a.extra.insert(CONTROLLERS.into(), json!(new));
            }
        }
        Ok(())
    })
    .await?;
    for c in &removed {
        super::server::revoke_controller_sessions(&app, &acct.did, c).await?;
        index_remove(&app, c, &acct.did).await?;
    }
    if inp.remove_password {
        super::server::change_password_hashed(&app, &acct.did, String::new()).await?;
    }
    let reason = super::admin_audit::bounded_note(inp.reason.as_deref());
    let who = Who::of(&creds, inp.actor.as_deref(), ip);
    let detail =
        json!({"controllers": list, "added": added, "removed": removed, "removePassword": inp.remove_password});
    audit(
        &app,
        &who,
        "account.controllers",
        Some(&SubjectRef::account(&acct.did)),
        reason.as_deref(),
        None,
        Some(detail),
    )
    .await?;
    Ok(Json(json!({"did": acct.did, "controllers": list})))
}

/// The console's view of a DID as a controller and as a controlled account.
pub(super) async fn view(app: &App, did: &str) -> XResult<J> {
    let (max, o) = limit(app, did).await?;
    let mut accounts = controlled_by(app, did).await?;
    accounts.sort_by(|a, b| a.handle.cmp(&b.handle));
    let own = super::server::account_if_exists(app, did).await?;
    Ok(json!({
        "did": did,
        "controllers": own.as_ref().map(controllers).unwrap_or_default(),
        "controls": accounts.iter().map(account_view).collect::<Vec<_>>(),
        "limit": max,
        "override": o,
        "default": app.config.controlled_accounts_per_controller,
    }))
}

#[derive(Deserialize)]
struct DidQ {
    did: String,
}

async fn get_controlled_accounts(State(app): AppState, Auth(creds): Auth, Query(q): Query<DidQ>) -> XResult<Json<J>> {
    super::admin::require_admin(&creds)?;
    enabled(&app)?;
    Ok(Json(view(&app, &q.did).await?))
}

#[derive(Deserialize)]
struct SetLimitIn {
    /// The controller (hosted here or not).
    did: String,
    /// None: back to the default; 0: unlimited.
    limit: Option<u32>,
    reason: Option<String>,
    actor: Option<String>,
}

/// Per-controller override of `--controlled-accounts-per-controller`.
async fn set_controlled_account_limit(
    State(app): AppState,
    Auth(creds): Auth,
    ClientIp(ip): ClientIp,
    Json(inp): Json<SetLimitIn>,
) -> XResult<Json<J>> {
    super::admin::require_admin(&creds)?;
    enabled(&app)?;
    if !vlatproto::syntax::valid_did(&inp.did) {
        return Err(XrpcError::bad("InvalidRequest", format!("not a DID: {}", inp.did)));
    }
    let r = index_routing(&inp.did);
    let v = inp.limit.map(|l| to_json_bytes(&l));
    app.put_private(&r, vec![pmut(&r, LIMIT, v)]).await?;
    let reason = super::admin_audit::bounded_note(inp.reason.as_deref());
    let who = Who::of(&creds, inp.actor.as_deref(), ip);
    let detail = json!({"limit": inp.limit});
    audit(&app, &who, "controlled.limit", Some(&SubjectRef::account(&inp.did)), reason.as_deref(), None, Some(detail))
        .await?;
    Ok(Json(view(&app, &inp.did).await?))
}
