//! A managed account's apps, for the person choosing them (`managed`):
//!
//! - **asks**: the page that refuses an app has a button that asks for it.
//!   The ask waits in `p/{did}\0managed-asks` and the first controller with
//!   an address is mailed, once per app until it is answered;
//! - **a preview** of an app before allowing it: its name, which of the
//!   account's blocked entries it asks for (the only ones worth lifting for
//!   it), and whether it would work;
//! - **finding** an app by name in the server's directory (`app_directory`),
//!   for the `client_id` to preview.

use super::cas::{Cond, Op};
use super::controlled::ControllerAuth;
use super::managed::{could_allow, enabled, need_managed, touches, view};
use super::server::{now_secs, to_json_bytes};
use super::*;
use crate::oauth::client::{self, Client};
use serde::Serialize;

pub(super) const ROW: &str = "managed-asks";
const MAX_ASKS: usize = 20;
const CAS_ROUNDS: usize = 8;
const MAX_TERM: usize = 100;

pub fn routes() -> Router<Arc<App>> {
    Router::new()
        .route("/xrpc/vlpds.account.previewManagedApp", get(preview))
        .route("/xrpc/vlpds.account.dismissManagedAsk", post(dismiss))
        .route("/xrpc/vlpds.account.searchManagedApps", get(search))
        .route("/xrpc/vlpds.account.getListedApp", get(listed))
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Ask {
    client_id: String,
    /// As the app's metadata names it.
    name: String,
    asked_at: u64,
}

async fn load(app: &App, did: &str) -> XResult<(Vec<Ask>, Option<Bytes>)> {
    match app.get_private(did, ROW).await? {
        Some(v) => Ok((serde_json::from_slice(&v).map_err(XrpcError::from_err)?, Some(v))),
        None => Ok((vec![], None)),
    }
}

pub(super) async fn asks_view(app: &App, did: &str) -> XResult<J> {
    let (asks, _) = load(app, did).await?;
    let list: Vec<J> = asks
        .iter()
        .map(|a| json!({"clientId": a.client_id, "name": a.name, "askedAt": super::passkeys::rfc3339(a.asked_at)}))
        .collect();
    Ok(json!(list))
}

/// Changes the asks; false: `f` had nothing to change.
async fn change(app: &App, did: &str, f: impl Fn(&mut Vec<Ask>) -> XResult<bool>) -> XResult<bool> {
    for _ in 0..CAS_ROUNDS {
        let (mut asks, raw) = load(app, did).await?;
        if !f(&mut asks)? {
            return Ok(false);
        }
        let val = (!asks.is_empty()).then(|| Bytes::from(to_json_bytes(&asks)));
        if app.private_cas(did, vec![Cond::eq(ROW, raw)], vec![Op::put(ROW, val)]).await?.applied {
            return Ok(true);
        }
    }
    Err(super::server::cas_conflict())
}

/// The account's user asks for `client`; its controller hears of it once.
pub(super) async fn ask(app: &App, a: &Account, client: &Client, name: &str) -> XResult<()> {
    let new = Ask { client_id: client.id.clone(), name: name.to_string(), asked_at: now_secs() };
    let added = change(app, &a.did, |asks| {
        if asks.iter().any(|x| x.client_id == new.client_id) {
            return Ok(false);
        }
        if asks.len() >= MAX_ASKS {
            return Err(XrpcError::bad("TooManyAsks", "Too many apps are waiting for an answer already"));
        }
        asks.push(new.clone());
        Ok(true)
    })
    .await?;
    if added {
        mail(app, a, name).await;
    }
    Ok(())
}

/// Never fails the ask: it waits on the account's page either way.
async fn mail(app: &App, a: &Account, name: &str) {
    let Some(email) = super::controlled::contact_email(app, a).await else { return };
    let purpose = crate::mail::MANAGED_ASK_PURPOSE;
    let permit = match super::server::mail_permit(app, Some(&a.did), &email, purpose, false).await {
        Ok(p) => p,
        Err(e) => {
            tracing::info!(did = %a.did, error = %e.message, "managed ask mail not sent");
            return;
        }
    };
    let link =
        format!("{}/account/managed/{}", super::oauth::issuer(app), crate::oauth::util::encode_uri_component(&a.did));
    let m = crate::mail::Email::ManagedAsk { handle: &a.handle, app: name, link: &link };
    super::server::deliver(app, permit, &email, m);
}

/// The app was answered, or removed.
pub(super) async fn answered(app: &App, did: &str, client_id: &str) -> XResult<()> {
    change(app, did, |asks| {
        let n = asks.len();
        asks.retain(|x| x.client_id != client_id);
        Ok(asks.len() != n)
    })
    .await?;
    Ok(())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AppQ {
    account: String,
    client_id: String,
}

async fn dismiss(
    State(app): AppState,
    ControllerAuth(caller): ControllerAuth,
    Json(inp): Json<AppQ>,
) -> XResult<Json<J>> {
    enabled(&app)?;
    let (_, a) = super::managed::controlled_account(&app, &caller, &inp.account).await?;
    answered(&app, &a.did, &inp.client_id).await?;
    Ok(Json(view(&app, &a).await?))
}

async fn preview(
    State(app): AppState,
    ControllerAuth(caller): ControllerAuth,
    Query(q): Query<AppQ>,
) -> XResult<Json<J>> {
    enabled(&app)?;
    let (_, a) = super::managed::controlled_account(&app, &caller, &q.account).await?;
    need_managed(&a)?;
    let c = client::get_client(q.client_id.trim(), app.config.dev_mode, &app.public_url)
        .await
        .map_err(|e| XrpcError::bad("InvalidClient", format!("not a usable app: {}", e.description)))?;
    let asked = c.scopes.join(" ");
    let scope = super::oauth::concrete_scope(&app, &asked, &a.did).await;
    Ok(Json(json!({
        "clientId": c.id,
        "name": super::oauth::client_name(&c),
        "url": c.metadata["client_uri"].as_str().filter(|u| u.starts_with("https://")),
        // of the account's blocked entries, those this app asks for
        "asksFor": touches(&a, &scope)?,
        // it asks for everything, which no managed account gives
        "wantsEverything": c.scopes.iter().any(|s| s == "transition:generic"),
        "worksWithFullAccess": could_allow(&app, &c, &scope),
    })))
}

#[derive(Deserialize)]
struct SearchQ {
    account: String,
    q: String,
}

/// Both take the account so that only a controller's searches are passed on.
async fn search(
    State(app): AppState,
    ControllerAuth(caller): ControllerAuth,
    Query(q): Query<SearchQ>,
) -> XResult<Json<J>> {
    enabled(&app)?;
    need_managed(&super::managed::controlled_account(&app, &caller, &q.account).await?.1)?;
    let term = q.q.trim();
    if term.is_empty() || term.len() > MAX_TERM {
        return Err(XrpcError::bad("InvalidRequest", "search for an app by a part of its name"));
    }
    Ok(Json(json!({ "apps": super::app_directory::search(&app, term).await? })))
}

#[derive(Deserialize)]
struct ListedQ {
    account: String,
    uri: String,
}

async fn listed(
    State(app): AppState,
    ControllerAuth(caller): ControllerAuth,
    Query(q): Query<ListedQ>,
) -> XResult<Json<J>> {
    enabled(&app)?;
    need_managed(&super::managed::controlled_account(&app, &caller, &q.account).await?.1)?;
    Ok(Json(json!({ "clientId": super::app_directory::client_id(&app, &q.uri).await? })))
}
