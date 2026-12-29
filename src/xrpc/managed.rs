//! Managed accounts (`--managed-accounts`, docs/operations/managed-accounts.md):
//! controlled accounts (`controlled`) that sign in to apps themselves,
//! under rules only their controllers can change:
//!
//! - which apps may sign in at all, by exact `client_id`;
//! - which record types they may not write and which methods they may not
//!   call (`oauth::narrow::Entry`), per app less what is lifted for it.
//!
//! The rules are applied where a token is issued ([`issuing`], from
//! `oauth::issue_tokens`: a code, a refresh, a delegation): an app that
//! isn't allowed gets none, and any other gets the scope the rules leave.
//! Nothing is asked again when the token is used: the usual scope check is
//! enough, because changing the rules makes the account's access tokens
//! void ([`apply`]), so each app has to refresh.
//!
//! The account has OAuth sessions only. Anything else is a full session or
//! an app password, which no scope limits, so `create_session_tokens_for`
//! refuses those ([`refuse_legacy`]) unless a controller started them.
//! All this holds for a managed account whatever `--managed-accounts` is
//! now; without the flag it can't sign in at all.
//!
//!   Account.extra.managed            [`Policy`]
//!   p/_controls:{ctrl}\0managed      the operator lets `ctrl` have managed
//!                                    accounts (without --managed-accounts-open)

use std::collections::{BTreeMap, BTreeSet};

use super::authn::{Auth, Credentials};
use super::controlled::{controllers, index_routing, Caller, ControllerAuth};
use super::moderation::{audit, ClientIp, SubjectRef, Who};
use super::server::{get_json, pmut, to_json_bytes};
use super::*;
use crate::oauth::client::{self, Client};
use crate::oauth::narrow::{narrow, Blocked, Entry, Limits, Narrowed};
use crate::oauth::store::{self, Session};
use crate::oauth::OAuthError;
use serde::Serialize;

/// Account.extra key.
pub(super) const MANAGED: &str = "managed";
const APPROVED: &str = "managed";
const MAX_BLOCKED: usize = 200;
const MAX_APPS: usize = 200;

/// Methods run on the node holding the account in their `account` input
/// (`crate::forward`), whoever calls: it changes there.
pub const ACCOUNT_ROUTED: [&str; 11] = [
    "vlpds.account.setManaged",
    "vlpds.account.getManagedAccount",
    "vlpds.account.setManagedApp",
    "vlpds.account.setManagedBlocked",
    "vlpds.account.createManagedSetupLink",
    "vlpds.account.revokeManagedSetupLink",
    "vlpds.account.removeManagedPasskey",
    "vlpds.account.previewManagedApp",
    "vlpds.account.dismissManagedAsk",
    "vlpds.account.searchManagedApps",
    "vlpds.account.getListedApp",
];

pub fn routes() -> Router<Arc<App>> {
    Router::new()
        .route("/xrpc/vlpds.account.setManaged", post(set_managed))
        .route("/xrpc/vlpds.account.getManagedAccount", get(get_managed_account))
        .route("/xrpc/vlpds.account.setManagedApp", post(set_managed_app))
        .route("/xrpc/vlpds.account.setManagedBlocked", post(set_managed_blocked))
        .route("/xrpc/vlpds.admin.getManagedAccount", get(admin_get_managed_account))
        .route("/xrpc/vlpds.admin.updateManagedAccount", post(admin_update_managed_account))
        .route("/xrpc/vlpds.admin.setManagedAccountApproval", post(set_approval))
}

// --- the rules ---

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct AppRule {
    /// Nothing is blocked for this app.
    #[serde(default)]
    full: bool,
    /// Entries lifted for this app.
    #[serde(default)]
    allow: Vec<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Policy {
    /// Copied from --managed-accounts-blocked when the account became
    /// managed, so a change of the server's list never loosens it.
    blocked: Vec<String>,
    /// Apps a controller allowed or gave a rule, by client_id.
    #[serde(default)]
    apps: BTreeMap<String, AppRule>,
    /// The server's default apps a controller removed. The others follow
    /// the server's list as it is now.
    #[serde(default)]
    removed: BTreeSet<String>,
}

impl Policy {
    fn new(app: &App) -> Policy {
        Policy { blocked: app.config.managed_accounts_blocked.clone(), ..Default::default() }
    }

    /// The rule `client_id` signs in under (None: it isn't allowed).
    fn rule(&self, app: &App, client_id: &str) -> Option<AppRule> {
        if let Some(r) = self.apps.get(client_id) {
            return Some(r.clone());
        }
        if self.removed.contains(client_id) {
            return None;
        }
        let has = |l: &[String]| l.iter().any(|c| c == client_id);
        let full = has(&app.config.managed_accounts_full_access_apps);
        (full || has(&app.config.managed_accounts_apps)).then_some(AppRule { full, allow: vec![] })
    }

    fn blocked_for(&self, r: &AppRule) -> XResult<Blocked> {
        match r.full {
            true => Ok(Blocked::default()),
            false => Ok(Blocked::new(parse_entries(&self.blocked)?, parse_entries(&r.allow)?)),
        }
    }
}

fn parse_entries(v: &[String]) -> XResult<Vec<Entry>> {
    v.iter()
        .map(|s| {
            Entry::parse(s).ok_or_else(|| {
                XrpcError::bad(
                    "InvalidRequest",
                    format!("not a record type (com.example.type or com.example.*) or method (rpc:com.example.*): {s}"),
                )
            })
        })
        .collect()
}

pub(super) fn is_managed(a: &Account) -> bool {
    a.extra.get(MANAGED).is_some_and(|v| !v.is_null())
}

/// A managed account's rules. Ones that can't be read are an error, never
/// no rules.
fn policy(a: &Account) -> XResult<Option<Policy>> {
    match a.extra.get(MANAGED).filter(|v| !v.is_null()) {
        None => Ok(None),
        Some(v) => serde_json::from_value(v.clone()).map(Some).map_err(XrpcError::from_err),
    }
}

/// `managed` for an account being created.
pub(super) fn new_policy(app: &App) -> J {
    json!(Policy::new(app))
}

/// What the rules make of a sign-in.
pub(super) enum Verdict {
    NotAllowed,
    /// The app asked for more than signing in and nothing of it is left.
    NothingLeft,
    Allowed(Narrowed),
}

/// The account page and /migrate themselves: allowed for a controller
/// acting as the account, never for the account.
fn is_own_page(app: &App, client: &Client) -> bool {
    client.id == client::first_party_id(&app.public_url)
}

/// None: `a` isn't managed. `scope`: concrete scopes. `by_controller`: a
/// controller signed in and picked the account.
pub(super) fn verdict(
    app: &App,
    a: &Account,
    client: &Client,
    by_controller: bool,
    scope: &str,
) -> XResult<Option<Verdict>> {
    let Some(p) = policy(a)? else { return Ok(None) };
    if !app.config.managed_accounts {
        return Ok(Some(Verdict::NotAllowed));
    }
    if is_own_page(app, client) {
        return Ok((!by_controller).then_some(Verdict::NotAllowed));
    }
    // any program on the device can be `http://localhost`
    if client.loopback {
        return Ok(Some(Verdict::NotAllowed));
    }
    let Some(rule) = p.rule(app, &client.id) else { return Ok(Some(Verdict::NotAllowed)) };
    let blocked = p.blocked_for(&rule)?;
    let n = narrow(scope, &Limits { ceiling: None, blocked: &blocked, management: false, generic: false });
    if !n.grants_anything() && !n.withheld.is_empty() {
        return Ok(Some(Verdict::NothingLeft));
    }
    Ok(Some(Verdict::Allowed(n)))
}

/// Whether an app asking for `scope` (concrete) could sign in if a controller
/// gave it full access: no use asking for one that couldn't.
pub(super) fn could_allow(app: &App, client: &Client, scope: &str) -> bool {
    if !app.config.managed_accounts || client.loopback || is_own_page(app, client) {
        return false;
    }
    let none = Blocked::default();
    let n = narrow(scope, &Limits { ceiling: None, blocked: &none, management: false, generic: false });
    n.grants_anything() || n.withheld.is_empty()
}

/// The account's blocked entries that something in `scope` (concrete) asks
/// for.
pub(super) fn touches(a: &Account, scope: &str) -> XResult<Vec<String>> {
    let p = policy(a)?.unwrap_or_default();
    let withheld = |blocked: &Blocked| {
        narrow(scope, &Limits { ceiling: None, blocked, management: false, generic: false }).withheld
    };
    let without = withheld(&Blocked::default());
    let mut out = Vec::new();
    for e in &p.blocked {
        let one = Blocked::new(parse_entries(std::slice::from_ref(e))?, vec![]);
        if withheld(&one) != without {
            out.push(e.clone());
        }
    }
    Ok(out)
}

pub(super) const NOT_ALLOWED: &str = "This app isn't allowed on this account";
pub(super) const NOTHING_LEFT: &str = "This app needs access this account can't give";

/// The rules a token was issued under, to look at again once it's stored.
pub(super) struct Issued(J);

/// Before `s` gets a token: refuses an app that isn't allowed, and cuts
/// `s.token_scope` to what is. None: the account isn't managed.
pub(super) async fn issuing(app: &App, client: &Client, s: &mut Session) -> Result<Option<Issued>, OAuthError> {
    let a = super::internal::account_anywhere(app, &s.did).await?;
    let Some(v) = verdict(app, &a, client, s.controller.is_some(), &s.token_scope)? else { return Ok(None) };
    match v {
        Verdict::NotAllowed => Err(OAuthError::invalid_grant(NOT_ALLOWED)),
        Verdict::NothingLeft => Err(OAuthError::invalid_grant(NOTHING_LEFT)),
        Verdict::Allowed(n) => {
            s.token_scope = n.scope();
            Ok(Some(Issued(a.extra.get(MANAGED).cloned().unwrap_or(J::Null))))
        }
    }
}

/// Whether the rules are still those `i` was issued under: a change of
/// them that didn't see the new session yet ([`apply`]) is seen here.
pub(super) async fn still_current(app: &App, did: &str, i: &Issued) -> Result<bool, OAuthError> {
    let a = super::internal::account_anywhere(app, did).await?;
    Ok(a.extra.get(MANAGED).unwrap_or(&J::Null) == &i.0)
}

/// A session or app password no scope limits, for the account itself.
pub(super) fn refuse_legacy(a: &Account) -> XResult<()> {
    match is_managed(a) {
        true => Err(XrpcError {
            status: StatusCode::UNAUTHORIZED,
            error: "OAuthRequired".into(),
            message: "This is a managed account: it signs in to the apps it may use with OAuth".into(),
        }),
        false => Ok(()),
    }
}

/// A service token for `lxm` asked for by an app: one for no method in
/// particular would reach blocked ones, and one for createAccount starts a
/// move to another server.
pub(super) fn check_service_auth(a: &Account, creds: &Credentials, lxm: Option<&str>) -> XResult<()> {
    if !matches!(creds, Credentials::OAuth { .. }) || !is_managed(a) {
        return Ok(());
    }
    match lxm {
        Some(l) if l != "*" && !l.eq_ignore_ascii_case("com.atproto.server.createAccount") => Ok(()),
        _ => Err(XrpcError::bad(
            "InvalidRequest",
            "a managed account's app gets a service auth token only for a method it names",
        )),
    }
}

// --- changing them ---

/// Changes the rules of a managed account and makes its apps follow them:
/// sessions of apps no longer allowed end, and every other access token is
/// void, so its app refreshes and gets what the new rules leave.
async fn apply<F>(app: &App, did: &str, f: F) -> XResult<Account>
where
    F: FnOnce(&mut Policy) -> XResult<()> + Send + 'static,
{
    let a = super::server::update_account(app, did, false, false, move |a| {
        let mut p = policy(a)?.ok_or_else(not_managed)?;
        f(&mut p)?;
        a.extra.insert(MANAGED.into(), json!(p));
        Ok(())
    })
    .await?;
    let p = policy(&a)?.ok_or_else(not_managed)?;
    let oauth = |e: OAuthError| XrpcError::internal(e.description);
    let own = client::first_party_id(&app.public_url);
    for s in store::list_sessions(app, did).await.map_err(oauth)? {
        if s.client_id == own {
            continue;
        }
        if p.rule(app, &s.client_id).is_none() {
            store::revoke_session(app, did, &s.id).await.map_err(oauth)?;
            continue;
        }
        // a refresh meanwhile writes the row first: look again
        while let Some((mut s, raw)) = store::get_session_raw(app, did, &s.id).await.map_err(oauth)? {
            if s.token_id.is_empty() {
                break;
            }
            s.token_id = String::new();
            if store::put_session_if(app, &s, store::SessionGuard::Row(raw)).await.map_err(oauth)? {
                break;
            }
        }
    }
    Ok(a)
}

pub(super) fn need_managed(a: &Account) -> XResult<()> {
    is_managed(a).then_some(()).ok_or_else(not_managed)
}

fn not_managed() -> XrpcError {
    XrpcError::bad("NotManaged", "not a managed account")
}

pub(super) fn enabled(app: &App) -> XResult<()> {
    match app.config.managed_accounts {
        true => Ok(()),
        false => Err(XrpcError {
            status: StatusCode::NOT_IMPLEMENTED,
            error: "MethodNotImplemented".into(),
            message: "Managed accounts are off on this PDS (--managed-accounts)".into(),
        }),
    }
}

/// Whether `controller` may have managed accounts.
pub(super) async fn approved(app: &App, controller: &str) -> XResult<bool> {
    if !app.config.managed_accounts {
        return Ok(false);
    }
    if app.config.managed_accounts_open {
        return Ok(true);
    }
    Ok(get_json::<bool>(app, &index_routing(controller), APPROVED).await?.unwrap_or(false))
}

/// Whether `controller`, hosted elsewhere, may create managed accounts:
/// approved, and with a limit from the operator (`controlled`).
pub(super) async fn may_create_elsewhere(app: &App, controller: &str) -> XResult<bool> {
    Ok(approved(app, controller).await? && super::controlled::limit_override(app, controller).await?.is_some())
}

pub(super) async fn need_approved(app: &App, controller: &str) -> XResult<()> {
    enabled(app)?;
    match approved(app, controller).await? {
        true => Ok(()),
        false => Err(XrpcError {
            status: StatusCode::FORBIDDEN,
            error: "ManagedAccountsNotApproved".into(),
            message: "This server's operator hasn't approved you for managed accounts".into(),
        }),
    }
}

/// The caller as a controller of `account` with full access: its own full
/// session, or (a controller elsewhere) one that signed in at its server.
/// A service JWT isn't enough: any app password there can mint one.
pub(super) async fn controlled_account(app: &App, caller: &Caller, account: &str) -> XResult<(String, Account)> {
    let controller = match caller {
        Caller::Local(creds) => super::server::full_access(creds)?,
        Caller::RemoteOwner(did) => did.clone(),
        Caller::Remote(_) => {
            return Err(XrpcError {
                status: StatusCode::FORBIDDEN,
                error: "Forbidden".into(),
                message: "Managing an account takes a full session: sign in on this server's account page".into(),
            })
        }
    };
    let not_yours = || XrpcError::bad("InvalidRequest", "not an account this caller controls");
    let did = app.resolve_repo(account).await.map_err(|_| not_yours())?;
    let a = super::server::account_if_exists(app, &did).await?.ok_or_else(not_yours)?;
    match controllers(&a).contains(&controller) {
        true => Ok((controller, a)),
        false => Err(not_yours()),
    }
}

/// Makes a controlled account managed, or an ordinary controlled account
/// again. Managed, it loses its password (app passwords stop working on
/// their own); either way its passkeys go and everything signed in to it
/// ends.
async fn switch(app: &App, a: &Account, managed: bool) -> XResult<Account> {
    if is_managed(a) == managed {
        return Ok(a.clone());
    }
    if managed && controllers(a).is_empty() {
        return Err(XrpcError::bad("InvalidRequest", "only a controlled account can be managed"));
    }
    if !managed {
        // before the limits are lifted, so a failure leaves them on
        super::managed_setup::clear(app, &a.did).await?;
    }
    let new = managed.then(|| new_policy(app));
    let out = super::server::update_account(app, &a.did, false, false, move |a| {
        match new {
            Some(p) => {
                a.extra.insert(MANAGED.into(), p);
            }
            None => {
                a.extra.remove(MANAGED);
            }
        }
        Ok(())
    })
    .await?;
    if managed {
        // also ends its sessions and device sign-ins
        super::server::change_password_hashed(app, &a.did, String::new()).await?;
    }
    // (again: a link opened while the rules were still on)
    super::managed_setup::clear(app, &a.did).await?;
    super::server::revoke_everything(app, &a.did).await?;
    Ok(out)
}

fn set_blocked(p: &mut Policy, blocked: Vec<String>) -> XResult<()> {
    p.blocked = clean(blocked)?;
    Ok(())
}

fn clean(v: Vec<String>) -> XResult<Vec<String>> {
    let mut out: Vec<String> = Vec::new();
    for s in v.into_iter().map(|s| s.trim().to_string()) {
        if !out.contains(&s) {
            out.push(s);
        }
    }
    if out.len() > MAX_BLOCKED {
        return Err(XrpcError::bad("InvalidRequest", format!("at most {MAX_BLOCKED} entries")));
    }
    parse_entries(&out)?;
    Ok(out)
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "lowercase")]
enum Access {
    /// Not allowed.
    None,
    /// The blocked list, less `allow`.
    Limited,
    /// Nothing blocked.
    Full,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct AppIn {
    client_id: String,
    access: Access,
    #[serde(default)]
    allow: Vec<String>,
}

impl AppIn {
    /// A client this server would take a sign-in from (not asked of one
    /// being removed: it may be gone).
    async fn check(mut self, app: &App) -> XResult<AppIn> {
        self.client_id = self.client_id.trim().to_string();
        self.allow = clean(self.allow)?;
        if self.access == Access::None {
            return Ok(self);
        }
        let bad = |m: String| XrpcError::bad("InvalidClient", m);
        if self.client_id == client::first_party_id(&app.public_url) {
            return Err(bad("a managed account can't use this server's account page".into()));
        }
        let c = client::get_client(&self.client_id, app.config.dev_mode, &app.public_url)
            .await
            .map_err(|e| bad(format!("not a usable app: {}", e.description)))?;
        if c.loopback {
            return Err(bad("an app on the device itself (http://localhost) can't be told from another".into()));
        }
        Ok(self)
    }

    fn put(self, defaults: &[String], p: &mut Policy) -> XResult<()> {
        let default = defaults.contains(&self.client_id);
        match self.access {
            Access::None => {
                p.apps.remove(&self.client_id);
                if default {
                    p.removed.insert(self.client_id);
                }
            }
            a => {
                p.removed.remove(&self.client_id);
                p.apps.insert(self.client_id, AppRule { full: a == Access::Full, allow: self.allow });
            }
        }
        if p.apps.len() > MAX_APPS {
            return Err(XrpcError::bad("InvalidRequest", format!("at most {MAX_APPS} apps")));
        }
        Ok(())
    }
}

fn default_apps(app: &App) -> Vec<String> {
    let mut v = app.config.managed_accounts_apps.clone();
    for c in &app.config.managed_accounts_full_access_apps {
        if !v.contains(c) {
            v.push(c.clone());
        }
    }
    v
}

pub(super) async fn view(app: &App, a: &Account) -> XResult<J> {
    let base = json!({"did": a.did, "handle": a.handle, "controllers": controllers(a)});
    let mut out = base;
    let Some(p) = policy(a)? else {
        out["managed"] = json!(false);
        return Ok(out);
    };
    let defaults = default_apps(app);
    let mut ids = defaults.clone();
    ids.extend(p.apps.keys().filter(|c| !defaults.contains(c)).cloned());
    let apps: Vec<J> = ids
        .iter()
        .map(|c| {
            let r = p.rule(app, c);
            json!({
                "clientId": c,
                "default": defaults.contains(c),
                "access": match &r {
                    None => Access::None,
                    Some(r) if r.full => Access::Full,
                    Some(_) => Access::Limited,
                },
                "allow": r.map(|r| r.allow).unwrap_or_default(),
            })
        })
        .collect();
    out["managed"] = json!(true);
    out["blocked"] = json!(p.blocked);
    out["apps"] = json!(apps);
    (out["passkeys"], out["setupLink"]) = super::managed_setup::sign_in_view(app, &a.did).await?;
    out["asks"] = super::managed_apps::asks_view(app, &a.did).await?;
    if let Some(d) = super::app_directory::name(app) {
        out["appDirectory"] = json!(d);
    }
    Ok(out)
}

// --- vlpds.account.* ---

#[derive(Deserialize)]
struct AccountQ {
    account: String,
}

async fn get_managed_account(
    State(app): AppState,
    ControllerAuth(caller): ControllerAuth,
    Query(q): Query<AccountQ>,
) -> XResult<Json<J>> {
    enabled(&app)?;
    let (_, a) = controlled_account(&app, &caller, &q.account).await?;
    Ok(Json(view(&app, &a).await?))
}

#[derive(Deserialize)]
struct SetManagedIn {
    account: String,
    managed: bool,
}

async fn set_managed(
    State(app): AppState,
    ControllerAuth(caller): ControllerAuth,
    Json(inp): Json<SetManagedIn>,
) -> XResult<Json<J>> {
    enabled(&app)?;
    let (controller, a) = controlled_account(&app, &caller, &inp.account).await?;
    if inp.managed {
        need_approved(&app, &controller).await?;
    }
    let a = switch(&app, &a, inp.managed).await?;
    Ok(Json(view(&app, &a).await?))
}

#[derive(Deserialize)]
struct SetAppIn {
    account: String,
    #[serde(flatten)]
    app: AppIn,
}

async fn set_managed_app(
    State(app): AppState,
    ControllerAuth(caller): ControllerAuth,
    Json(inp): Json<SetAppIn>,
) -> XResult<Json<J>> {
    enabled(&app)?;
    let (_, a) = controlled_account(&app, &caller, &inp.account).await?;
    let rule = inp.app.check(&app).await?;
    let defaults = default_apps(&app);
    let client_id = rule.client_id.clone();
    let a = apply(&app, &a.did, move |p| rule.put(&defaults, p)).await?;
    super::managed_apps::answered(&app, &a.did, &client_id).await?;
    Ok(Json(view(&app, &a).await?))
}

#[derive(Deserialize)]
struct SetBlockedIn {
    account: String,
    /// The whole list.
    blocked: Vec<String>,
}

async fn set_managed_blocked(
    State(app): AppState,
    ControllerAuth(caller): ControllerAuth,
    Json(inp): Json<SetBlockedIn>,
) -> XResult<Json<J>> {
    enabled(&app)?;
    let (_, a) = controlled_account(&app, &caller, &inp.account).await?;
    let a = apply(&app, &a.did, move |p| set_blocked(p, inp.blocked)).await?;
    Ok(Json(view(&app, &a).await?))
}

// --- vlpds.admin.* ---

#[derive(Deserialize)]
struct DidQ {
    did: String,
}

/// The rules of a managed account, and whether the DID may have managed
/// accounts of its own.
async fn admin_get_managed_account(State(app): AppState, Auth(creds): Auth, Query(q): Query<DidQ>) -> XResult<Json<J>> {
    super::admin::require_admin(&creds)?;
    enabled(&app)?;
    let mut out = match super::server::account_if_exists(&app, &q.did).await? {
        Some(a) => view(&app, &a).await?,
        None => json!({"did": q.did, "managed": false}),
    };
    out["approved"] = json!(approved(&app, &q.did).await?);
    Ok(Json(out))
}

#[derive(Deserialize)]
struct AdminUpdateIn {
    did: String,
    managed: Option<bool>,
    blocked: Option<Vec<String>>,
    app: Option<AppIn>,
    reason: Option<String>,
    actor: Option<String>,
}

async fn admin_update_managed_account(
    State(app): AppState,
    Auth(creds): Auth,
    ClientIp(ip): ClientIp,
    Json(inp): Json<AdminUpdateIn>,
) -> XResult<Json<J>> {
    super::admin::require_admin(&creds)?;
    enabled(&app)?;
    let mut a = app.account(&inp.did).await?;
    // checked before anything changes
    let rule = match inp.app.clone() {
        Some(r) => Some(r.check(&app).await?),
        None => None,
    };
    let blocked = inp.blocked.clone().map(clean).transpose()?;
    if let Some(m) = inp.managed {
        a = switch(&app, &a, m).await?;
    }
    if rule.is_some() || blocked.is_some() {
        let defaults = default_apps(&app);
        a = apply(&app, &a.did, move |p| {
            if let Some(b) = blocked {
                p.blocked = b;
            }
            rule.map_or(Ok(()), |r| r.put(&defaults, p))
        })
        .await?;
    }
    let reason = super::admin_audit::bounded_note(inp.reason.as_deref());
    let who = Who::of(&creds, inp.actor.as_deref(), ip);
    let detail = json!({"managed": inp.managed, "blocked": inp.blocked, "app": inp.app});
    let subject = SubjectRef::account(&a.did);
    audit(&app, &who, "managed.update", Some(&subject), reason.as_deref(), None, Some(detail)).await?;
    Ok(Json(view(&app, &a).await?))
}

#[derive(Deserialize)]
struct ApprovalIn {
    /// The controller (hosted here or not).
    did: String,
    approved: bool,
    reason: Option<String>,
    actor: Option<String>,
}

/// Lets a controller have managed accounts, or no new ones: those it has
/// keep their rules.
async fn set_approval(
    State(app): AppState,
    Auth(creds): Auth,
    ClientIp(ip): ClientIp,
    Json(inp): Json<ApprovalIn>,
) -> XResult<Json<J>> {
    super::admin::require_admin(&creds)?;
    enabled(&app)?;
    if !vlatproto::syntax::valid_did(&inp.did) {
        return Err(XrpcError::bad("InvalidRequest", format!("not a DID: {}", inp.did)));
    }
    let r = index_routing(&inp.did);
    app.put_private(&r, vec![pmut(&r, APPROVED, inp.approved.then(|| to_json_bytes(&true)))]).await?;
    let reason = super::admin_audit::bounded_note(inp.reason.as_deref());
    let who = Who::of(&creds, inp.actor.as_deref(), ip);
    let subject = SubjectRef::account(&inp.did);
    let detail = json!({"approved": inp.approved});
    audit(&app, &who, "managed.approval", Some(&subject), reason.as_deref(), None, Some(detail)).await?;
    Ok(Json(json!({"did": inp.did, "approved": approved(&app, &inp.did).await?})))
}
