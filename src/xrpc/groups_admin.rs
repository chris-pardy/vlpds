//! A group's lifecycle and identity (`--groups`): switching it off and back
//! on, deleting it, its handle and its recovery keys, as the reference
//! group host has them (`org.atgrp.internal.*`, its `group_lifecycle.rs`,
//! `group_handle.rs`, `recovery.rs`), and what moving a group out of this
//! server takes from a group session.
//!
//! A group has no credentials of its own, so these are asked for by a
//! member whose roles hold `org.atgrp.authManageAdmin` (the reference's
//! `group.configure`; the founder's `admin` role does), read from the
//! group's records at the call:
//!
//! - as themselves, by service auth from their own PDS (`aud` this
//!   service's DID or `<did>#atgrp`, `lxm` the method, each `jti` once, as
//!   the person methods of `groups_join`), or from a session here through
//!   `atproto-proxy: <service did>#atgrp`, naming the group in `group`;
//! - or from a group session (DPoP) whose scope holds `rpc:<method>` for
//!   this service's `#atgrp`, acting for its member.
//!
//! The operator uses the admin methods every account has
//! (`updateSubjectStatus`, `deleteAccount`, `updateAccountHandle`,
//! `vlpds.admin.ensureRecoveryKey`).
//!
//! Moving a group out (the standard account migration, driven by a group
//! session): [`may_move`] lets a member holding `authManageAdmin` and the
//! whole repo get a `createAccount` service token for the new host and the
//! PLC operation signed without an email code (a group has no email).
//!
//! Storage: `grpkey/{did:key}` (private, on the group): who added each
//! recovery key, and when, to show.

use axum::extract::{FromRequest, FromRequestParts, Request};

use super::authn::{Auth, Credentials};
use super::*;
use crate::groups::perms::{self, Bundled, Held};
use crate::groups::view::GroupView;

pub const DEACTIVATE_GROUP: &str = "org.atgrp.internal.deactivateGroup";
pub const ACTIVATE_GROUP: &str = "org.atgrp.internal.activateGroup";
pub const DELETE_GROUP: &str = "org.atgrp.internal.deleteGroup";
pub const CHECK_GROUP_HANDLE: &str = "org.atgrp.internal.checkGroupHandle";
pub const UPDATE_GROUP_HANDLE: &str = "org.atgrp.internal.updateGroupHandle";
pub const LIST_RECOVERY_KEYS: &str = "org.atgrp.internal.listRecoveryKeys";
pub const ADD_RECOVERY_KEY: &str = "org.atgrp.internal.addRecoveryKey";
pub const REMOVE_RECOVERY_KEY: &str = "org.atgrp.internal.removeRecoveryKey";

/// Served at the owner of the group they name (`forward.rs`).
pub const METHODS: [&str; 8] = [
    DEACTIVATE_GROUP,
    ACTIVATE_GROUP,
    DELETE_GROUP,
    CHECK_GROUP_HANDLE,
    UPDATE_GROUP_HANDLE,
    LIST_RECOVERY_KEYS,
    ADD_RECOVERY_KEY,
    REMOVE_RECOVERY_KEY,
];

/// PLC takes five rotation keys at most; the rest are this server's and
/// its operator's.
pub const ROTATION_KEYS_AT_MOST: usize = 5;

/// The permission set whose holders configure the group.
const ADMIN_SET: &str = "include:org.atgrp.authManageAdmin";

/// Private rows of the group: who added each recovery key.
const KEY_NOTE: &str = "grpkey/";

pub fn routes() -> Router<Arc<App>> {
    Router::new()
        .route(&format!("/xrpc/{DEACTIVATE_GROUP}"), post(deactivate_group))
        .route(&format!("/xrpc/{ACTIVATE_GROUP}"), post(activate_group))
        .route(&format!("/xrpc/{DELETE_GROUP}"), post(delete_group))
        .route(&format!("/xrpc/{CHECK_GROUP_HANDLE}"), get(check_group_handle))
        .route(&format!("/xrpc/{UPDATE_GROUP_HANDLE}"), post(update_group_handle))
        .route(&format!("/xrpc/{LIST_RECOVERY_KEYS}"), get(list_recovery_keys))
        .route(&format!("/xrpc/{ADD_RECOVERY_KEY}"), post(add_recovery_key))
        .route(&format!("/xrpc/{REMOVE_RECOVERY_KEY}"), post(remove_recovery_key))
}

fn bad(error: &str, message: impl Into<String>) -> XrpcError {
    XrpcError::bad(error, message)
}

fn forbidden(message: &str) -> XrpcError {
    XrpcError { status: StatusCode::FORBIDDEN, error: "Forbidden".into(), message: message.into() }
}

// --- who asks ---

/// Whether `held` holds every permission of `authManageAdmin` in `group`:
/// the reference host's `group.configure`.
pub fn configures(group: &str, held: &Held) -> bool {
    let want = perms::atoms_of(ADMIN_SET, group, &Bundled);
    !want.is_empty() && want.iter().all(|a| perms::covers(&held.atoms, a))
}

/// `me`'s roles in `group` now configure it, else 403 `Forbidden`.
async fn must_configure(app: &App, group: &str, me: &str) -> XResult<()> {
    let held = GroupView::load(app, group).await?.held(me).await?;
    match held.is_some_and(|h| configures(group, &h)) {
        true => Ok(()),
        false => Err(crate::groups::roles_refused()),
    }
}

/// A group session's scope (not its roles: [`must_configure`] is the
/// method's) allows `lxm` for `aud`.
fn session_scope(creds: &Credentials, lxm: &str, aud: &str) -> XResult<()> {
    match creds {
        Credentials::OAuth { scopes, .. } if scopes.allows_rpc(lxm, aud) => Ok(()),
        _ => Err(super::authn::scope_refused("oauth", &format!("rpc:{lxm}?aud={}", aud.replace('#', "%23")))),
    }
}

/// Who asks for `lxm`: the member, and the group of their session if they
/// came with one; or the answer of another host `atproto-proxy` named.
struct Asker {
    me: String,
    session: Option<String>,
    req: Request,
}

async fn asker(app: &Arc<App>, lxm: &str, req: Request) -> XResult<Result<Asker, Response>> {
    let proxy = match req.headers().get("atproto-proxy") {
        None => None,
        Some(v) => Some(v.to_str().map_err(|_| bad("InvalidRequest", "invalid proxy header format"))?.to_string()),
    };
    if let Some(p) = &proxy {
        if p.split('#').next() != Some(app.jwt.service_did.as_str()) {
            return Ok(Err(super::proxy::fallback(State(app.clone()), req).await));
        }
    }
    let dpop = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.len() > 5 && v[..5].eq_ignore_ascii_case("dpop "));
    if proxy.is_none() && !dpop {
        let me = super::groups_join::service_caller(app, req.headers(), lxm).await?;
        return Ok(Ok(Asker { me, session: None, req }));
    }
    let aud = proxy.unwrap_or_else(|| format!("{}#atgrp", app.jwt.service_did));
    let (mut parts, body) = req.into_parts();
    let Auth(creds) = Auth::from_request_parts(&mut parts, app).await?;
    let req = Request::from_parts(parts, body);
    if let Some(actor) = creds.group() {
        session_scope(&creds, lxm, &aud)?;
        let group = creds.user_did()?.to_string();
        return Ok(Ok(Asker { me: actor.member.clone(), session: Some(group), req }));
    }
    creds.need_rpc(lxm, &aud)?;
    Ok(Ok(Asker { me: creds.user_did()?.to_string(), session: None, req }))
}

/// The group a call names (`group`), which a group session's must be.
fn named(session: Option<&String>, group: Option<String>) -> XResult<String> {
    match (group, session) {
        (Some(g), Some(s)) if &g != s => Err(forbidden("This session acts for another group")),
        (Some(g), _) => Ok(g),
        (None, Some(s)) => Ok(s.clone()),
        (None, None) => Err(bad("InvalidRequest", "Input must have the property \"group\"")),
    }
}

/// A group hosted here in any state but deleted, else `GroupNotFound`.
async fn hosted(app: &App, group: &str) -> XResult<Account> {
    let not_found = || bad("GroupNotFound", format!("No such group here: {group}"));
    if !vlatproto::syntax::valid_did(group) {
        return Err(not_found());
    }
    match super::server::account_if_exists(app, group).await? {
        Some(a) if crate::groups::is_group(&a) && a.status.as_deref() != Some("deleted") => Ok(a),
        _ => Err(not_found()),
    }
}

fn taken_down(a: &Account) -> bool {
    super::server::is_takendown_account(a) || a.status.as_deref() == Some("suspended")
}

fn takendown(group: &str) -> XrpcError {
    bad("RepoTakendown", format!("Group has been taken down: {group}"))
}

/// The asker, the group (checked: hosted here, the asker configures it)
/// and the input of a procedure; or another host's answer.
async fn procedure<T: serde::de::DeserializeOwned + GroupInput>(
    app: &Arc<App>,
    lxm: &str,
    req: Request,
) -> XResult<Result<(String, Account, T), Response>> {
    let Asker { me, session, req } = match asker(app, lxm, req).await? {
        Ok(a) => a,
        Err(r) => return Ok(Err(r)),
    };
    let Json(input) = Json::<T>::from_request(req, &()).await?;
    let group = named(session.as_ref(), input.group())?;
    let acct = hosted(app, &group).await?;
    must_configure(app, &group, &me).await?;
    Ok(Ok((me, acct, input)))
}

/// As [`procedure`], for a query.
async fn query<T: serde::de::DeserializeOwned + GroupInput>(
    app: &Arc<App>,
    lxm: &str,
    req: Request,
) -> XResult<Result<(String, Account, T), Response>> {
    let Asker { me, session, req } = match asker(app, lxm, req).await? {
        Ok(a) => a,
        Err(r) => return Ok(Err(r)),
    };
    let axum::extract::Query(input) =
        axum::extract::Query::<T>::try_from_uri(req.uri()).map_err(|e| bad("InvalidRequest", e.body_text()))?;
    let group = named(session.as_ref(), input.group())?;
    let acct = hosted(app, &group).await?;
    must_configure(app, &group, &me).await?;
    Ok(Ok((me, acct, input)))
}

trait GroupInput {
    fn group(&self) -> Option<String>;
}

#[derive(Deserialize)]
struct GroupIn {
    group: Option<String>,
}

impl GroupInput for GroupIn {
    fn group(&self) -> Option<String> {
        self.group.clone()
    }
}

macro_rules! answer {
    ($e:expr) => {
        match $e {
            Ok(v) => v,
            Err(r) => return Ok(r),
        }
    };
}

// --- off, on, deleted ---

/// Switches the group off: its spaces and repo answer `RepoDeactivated`,
/// its sessions stop working, nobody joins. `AlreadyDeactivated` if it is.
async fn deactivate_group(State(app): AppState, req: Request) -> XResult<Response> {
    let (_, acct, _) = answer!(procedure::<GroupIn>(&app, DEACTIVATE_GROUP, req).await?);
    if taken_down(&acct) {
        return Err(takendown(&acct.did));
    }
    if acct.status.is_some() {
        return Err(bad("AlreadyDeactivated", "the group is switched off already"));
    }
    super::server::set_deactivated(&app, &acct.did, true, None).await?;
    Ok(Json(json!({})).into_response())
}

/// Switches a deactivated group back on, once its DID document still names
/// this server (a group moved out stays off here). `NotDeactivated` if on.
async fn activate_group(State(app): AppState, req: Request) -> XResult<Response> {
    let (_, acct, _) = answer!(procedure::<GroupIn>(&app, ACTIVATE_GROUP, req).await?);
    if taken_down(&acct) {
        return Err(takendown(&acct.did));
    }
    if acct.status.as_deref() != Some("deactivated") {
        return Err(bad("NotDeactivated", "the group is not switched off"));
    }
    super::server::assert_valid_did_doc(&app, &acct).await?;
    super::server::set_deactivated(&app, &acct.did, false, None).await?;
    Ok(Json(json!({})).into_response())
}

/// Deletes the group: its DID tombstoned when nobody but this server could
/// use it again, then the account, its repo, spaces, sessions and private
/// rows, as the operator's deleteAccount does. What members wrote in its
/// spaces stays theirs. `{tombstoned}`: whether its DID was ended.
async fn delete_group(State(app): AppState, req: Request) -> XResult<Response> {
    let (_, acct, _) = answer!(procedure::<GroupIn>(&app, DELETE_GROUP, req).await?);
    if taken_down(&acct) {
        return Err(takendown(&acct.did));
    }
    let did = acct.did.clone();
    // the DID first: once the account is gone nobody could ask again
    let tombstoned = tombstone_if_ours(&app, &did).await?;
    let from = super::server::delete_from(&app, &did).await?;
    super::server::finish_delete(&app, &did, from, "group", None).await?;
    Ok(Json(json!({"tombstoned": tombstoned})).into_response())
}

/// Ends `did` in the directory when its DID document names this server and
/// lists only this server's and its operator's rotation keys: with a
/// steward's recovery key on it, it is theirs to bring back elsewhere.
async fn tombstone_if_ours(app: &App, did: &str) -> XResult<bool> {
    let Some(plc) = &app.plc else { return Ok(false) };
    if !vlatproto::plc::valid_plc_did(did) {
        return Ok(false);
    }
    let last = plc.client.last_op(did).await?;
    if last["type"] == "plc_tombstone" {
        return Ok(true);
    }
    let data = plc.client.document_data(did).await?;
    let here = data["services"]["atproto_pds"]["endpoint"].as_str() == Some(app.public_url.as_str());
    let keys = crate::plc::rotation_keys(&last);
    if !here || keys.iter().any(|k| !plc.is_operator_key(k)) || !keys.iter().any(|k| plc.is_server_key(k)) {
        return Ok(false);
    }
    plc.tombstone(did).await?;
    Ok(true)
}

/// Before any deletion of a group (`server::finish_delete`): its members'
/// index entries (the sign-in chooser's) and its delegated credentials.
/// Best effort: an index row left behind is dropped when it is next read.
pub(super) async fn before_delete(app: &App, did: &str) {
    if !app.config.groups {
        return;
    }
    let Ok(Some(acct)) = super::server::account_if_exists(app, did).await else { return };
    if !crate::groups::is_group(&acct) {
        return;
    }
    if let Err(e) = super::server::delete_delegated_credentials(app, did).await {
        tracing::warn!(%did, "deleting a group: its sessions: {}", e.message);
    }
    let members = match GroupView::load(app, did).await {
        Ok(v) => v.memberships().await,
        Err(e) => Err(e),
    };
    match members {
        Ok(m) => {
            for member in m.keys() {
                let _ = super::group_acting::index_remove(app, member, did).await;
            }
        }
        Err(e) => tracing::warn!(%did, "deleting a group: its members' index: {}", e.message),
    }
}

// --- handles ---

#[derive(Deserialize)]
struct HandleIn {
    group: Option<String>,
    handle: String,
}

impl GroupInput for HandleIn {
    fn group(&self) -> Option<String> {
        self.group.clone()
    }
}

fn wanted(handle: &str) -> String {
    handle.trim().trim_start_matches('@').trim_end_matches('.').to_ascii_lowercase()
}

/// Whether the group could take `handle` now, changing nothing: `{handle,
/// ready}` (and `message` when not), refused when it never could.
async fn check_group_handle(State(app): AppState, req: Request) -> XResult<Response> {
    let (_, acct, input) = answer!(query::<HandleIn>(&app, CHECK_GROUP_HANDLE, req).await?);
    let handle = wanted(&input.handle);
    if handle == acct.handle {
        return Ok(Json(json!({"handle": handle, "ready": true})).into_response());
    }
    if app.resolve_handle(&handle).await?.is_some_and(|holder| holder != acct.did) {
        return Err(bad("HandleNotAvailable", "another account here has that handle"));
    }
    match super::identity::check_new_handle(&app, &handle, &acct.did).await {
        Ok(()) => Ok(Json(json!({"handle": handle, "ready": true})).into_response()),
        // a domain that doesn't name the group yet: its owner points it here
        Err(e) if e.message.starts_with("External handle") => {
            let message =
                format!("{handle} does not name this group yet: its _atproto record should say did={}", acct.did);
            Ok(Json(json!({"handle": handle, "ready": false, "message": message})).into_response())
        }
        Err(e) => Err(e),
    }
}

/// Gives the group `handle`, as updateHandle gives an account its own: a
/// name under this server's domains, or a domain that names the group.
async fn update_group_handle(State(app): AppState, req: Request) -> XResult<Response> {
    let (_, acct, input) = answer!(procedure::<HandleIn>(&app, UPDATE_GROUP_HANDLE, req).await?);
    crate::groups::join::require(&app, &acct.did).await?;
    {
        use crate::ratelimit::*;
        check(&[&UPDATE_HANDLE_5MIN, &UPDATE_HANDLE_DAY], &acct.did, 1)?;
    }
    let handle = wanted(&input.handle);
    if handle != acct.handle {
        super::identity::check_new_handle(&app, &handle, &acct.did).await?;
    }
    super::identity::set_handle(&app, &acct.did, &handle, true).await?;
    Ok(Json(json!({"handle": handle})).into_response())
}

// --- recovery keys ---

/// The group's rotation keys as the directory holds them now.
struct Keys {
    all: Vec<String>,
    host_holds: bool,
    /// How many recovery keys the group may have, with the operator's.
    max: usize,
}

fn plc_of(app: &App, group: &str) -> XResult<Arc<crate::plc::Plc>> {
    match &app.plc {
        Some(plc) if vlatproto::plc::valid_plc_did(group) => Ok(plc.clone()),
        _ => Err(bad("InvalidRequest", "The group's DID is not a did:plc this server registers")),
    }
}

async fn keys_of(app: &App, group: &str) -> XResult<(Arc<crate::plc::Plc>, Keys)> {
    let plc = plc_of(app, group)?;
    let last = plc.client.last_op(group).await?;
    if last["type"] == "plc_tombstone" {
        return Err(bad("NotController", "the group's DID is ended"));
    }
    let all = crate::plc::rotation_keys(&last);
    let host_holds = all.iter().any(|k| plc.is_server_key(k));
    let ours = all.iter().filter(|k| plc.is_operator_key(k)).count();
    let max = ROTATION_KEYS_AT_MOST.saturating_sub(ours.max(1));
    Ok((plc, Keys { all, host_holds, max }))
}

/// The group's rotation keys, highest ranked first: whose each is
/// (`steward`, this server's `host`, its operator's `operator`) and who
/// added a steward's here.
async fn list_recovery_keys(State(app): AppState, req: Request) -> XResult<Response> {
    let (_, acct, _) = answer!(query::<GroupIn>(&app, LIST_RECOVERY_KEYS, req).await?);
    let (plc, keys) = keys_of(&app, &acct.did).await?;
    let notes = super::server::scan_private(&app, &acct.did, KEY_NOTE).await?;
    let listed: Vec<J> = keys
        .all
        .iter()
        .map(|key| {
            let holder = match () {
                _ if plc.is_server_key(key) => "host",
                _ if plc.is_operator_key(key) => "operator",
                _ => "steward",
            };
            let mut view = json!({"key": key, "holder": holder});
            let note = notes.iter().find(|(n, _)| n.strip_prefix(KEY_NOTE) == Some(key.as_str()));
            if let Some(n) = note.and_then(|(_, v)| serde_json::from_slice::<J>(v).ok()) {
                view["addedBy"] = n["by"].clone();
                view["addedAt"] = n["at"].clone();
            }
            view
        })
        .collect();
    Ok(Json(json!({"keys": listed, "hostHolds": keys.host_holds, "max": keys.max})).into_response())
}

#[derive(Deserialize)]
struct KeyIn {
    group: Option<String>,
    key: String,
}

impl GroupInput for KeyIn {
    fn group(&self) -> Option<String> {
        self.group.clone()
    }
}

fn not_controller() -> XrpcError {
    bad("NotController", "this server no longer holds a rotation key for the group, so it cannot change them")
}

/// Puts a steward's key on the group's DID, ahead of this server's (and its
/// operator's), after any earlier ones: whoever holds it can undo, for 72
/// hours, anything this server does to the group's identity, and take the
/// group elsewhere without it.
async fn add_recovery_key(State(app): AppState, req: Request) -> XResult<Response> {
    let (me, acct, input) = answer!(procedure::<KeyIn>(&app, ADD_RECOVERY_KEY, req).await?);
    let key = input.key.trim().to_string();
    if !crate::plc::valid_did_key(&key) {
        return Err(bad("InvalidKey", "not a did:key the directory takes (secp256k1 or P-256)"));
    }
    let (plc, keys) = keys_of(&app, &acct.did).await?;
    if !keys.host_holds {
        return Err(not_controller());
    }
    if keys.all.contains(&key) {
        return Err(bad("AlreadyAdded", "that key is a rotation key already"));
    }
    let stewards = keys.all.iter().filter(|k| !plc.is_operator_key(k)).count();
    if stewards >= keys.max {
        return Err(bad("TooManyKeys", format!("a group has {} recovery keys at most", keys.max)));
    }
    let max = keys.max;
    plc.set_foreign_rotation_keys(&acct.did, |theirs| {
        if theirs.contains(&key) {
            return Ok(None);
        }
        if theirs.len() >= max {
            return Err(crate::plc::PlcError::Invalid(format!("a group has {max} recovery keys at most")));
        }
        Ok(Some(theirs.iter().cloned().chain([key.clone()]).collect()))
    })
    .await?;
    let note = json!({"by": me, "at": vlatproto::events::now_rfc3339()});
    let name = format!("{KEY_NOTE}{key}");
    let row = super::server::pmut(&acct.did, &name, Some(super::server::to_json_bytes(&note)));
    app.put_private(&acct.did, vec![row]).await?;
    Ok(Json(json!({})).into_response())
}

/// Takes a steward's key off the group's DID; this server's and its
/// operator's stay.
async fn remove_recovery_key(State(app): AppState, req: Request) -> XResult<Response> {
    let (_, acct, input) = answer!(procedure::<KeyIn>(&app, REMOVE_RECOVERY_KEY, req).await?);
    let key = input.key.trim().to_string();
    let (plc, keys) = keys_of(&app, &acct.did).await?;
    if !keys.host_holds {
        return Err(not_controller());
    }
    if plc.is_operator_key(&key) {
        return Err(bad("HostKey", "this server's own keys are not recovery keys"));
    }
    if !keys.all.contains(&key) {
        return Err(bad("UnknownKey", "that key is not one of the group's recovery keys"));
    }
    plc.set_foreign_rotation_keys(&acct.did, |theirs| match theirs.contains(&key) {
        true => Ok(Some(theirs.iter().filter(|k| **k != key).cloned().collect())),
        false => Ok(None),
    })
    .await?;
    let name = format!("{KEY_NOTE}{key}");
    app.put_private(&acct.did, vec![super::server::pmut(&acct.did, &name, None)]).await?;
    Ok(Json(json!({})).into_response())
}

// --- moving out ---

/// What moving the group out takes from a group session, the methods of the
/// standard migration that would otherwise refuse it (`getServiceAuth` for
/// `createAccount` at the new host, the PLC operation): a member whose
/// roles hold `authManageAdmin` and the whole repo, the session's scope
/// holding `rpc:<lxm>` for `aud`. Else 403.
pub(super) async fn may_move(app: &App, creds: &Credentials, lxm: &str, aud: &str) -> XResult<()> {
    let Some(actor) = creds.group() else { return Ok(()) };
    session_scope(creds, lxm, aud)?;
    let group = creds.user_did()?;
    let held = GroupView::load(app, group).await?.held(&actor.member).await?;
    match held.is_some_and(|h| configures(group, &h) && perms::holds_whole_repo(&h.atoms)) {
        true => Ok(()),
        false => Err(crate::groups::roles_refused()),
    }
}
