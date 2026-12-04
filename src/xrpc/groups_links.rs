//! Join links, invites by email, email notices and the moderation history
//! export (`--groups`; vlpds's own: the spec and the reference group host
//! have none of them). The account page's methods (`vlpds.groups.*`) take
//! the member's own full session, as `groups_account`'s do; the join page's
//! read of a link (`getJoinLink`) and turning notices off from a mail
//! (`turnOffNotices`) need no session.
//!
//! - Links: `crate::groups::links` (rows `grplink/{digest}`, private, on
//!   the group). The join page is `/groups/join/{group}/{code}` in the UI.
//! - Invites by email: a link with one use, mailed to the address as it was
//!   typed. Nothing looks the address up, so neither the answer, the mail
//!   nor the limits say whether it belongs to an account here. Each spends
//!   the inviter's `group-invite-mail` and the mail budgets (the recipient
//!   keyed `mailto:{address}`, as a sign-up code's is).
//! - Notices: a new join request mails the members whose roles answer them
//!   (`listJoinRequests`), a new report those whose roles work the queue
//!   (`mod.querySubjects`). Only members hosted here with a confirmed email,
//!   only with a mailer configured, at most one mail per group, member and
//!   kind an hour, and not to a member who turned that kind off for the
//!   group. Storage: `grpnotice/{member}` (private, on the group):
//!   [`NoticeRow`].
//!
//! - People on other servers: the join page sends someone whose
//!   account is elsewhere to sign in there (`owner_signin`, a
//!   [`Purpose`]). The callback redeems the link for their DID the way
//!   `joinByLink` does, writes their `org.atgrp.confirmation` at their server
//!   with the sign-in's token, and the token is revoked. Leaving is the same
//!   sign-in: `leaveGroup` for them, then the confirmation deleted there.
//!   Either way the browser comes back with a *visitor session*
//!   ([`Visitor`]): a cookie, MAC'd by the server, naming the DID, bound to
//!   the browser's device cookie, gone after [`VISIT_SECS`]. Only
//!   `getJoinLink` (which then answers `viewer`) and `joinByLink` (with the
//!   CSRF token `viewer` carries, from this server's own page) read it; no
//!   other endpoint looks at that cookie.
//!
//! Routing: every method names its `group` ([`GROUP_ROUTED`]), so on a
//! cluster it runs where the group's shard is. The sign-in's callback runs
//! where the browser lands.

use std::collections::BTreeMap;
use std::sync::LazyLock;

use vlsync_store::segment::Mutation;

use super::authn::{Auth, MaybeAuth};
use super::group_acting::follow_now;
use super::groups_account::{about_of, active_person, group_view, handle_of, is_public, me};
use super::owner_signin::{Purpose, Remote, RemoteToken};
use super::*;
use crate::groups::join;
use crate::groups::links::{self, NewLink};
use crate::groups::model::CONFIRMATION;
use crate::groups::perms::{self, Atom, Bundled, Held};
use crate::groups::view::members_space;
use crate::groups::view::GroupView;
use crate::oauth::util as ou;

pub fn routes() -> Router<Arc<App>> {
    Router::new()
        .route("/xrpc/vlpds.groups.createJoinLink", post(create_join_link))
        .route("/xrpc/vlpds.groups.listJoinLinks", get(list_join_links))
        .route("/xrpc/vlpds.groups.revokeJoinLink", post(revoke_join_link))
        .route("/xrpc/vlpds.groups.getJoinLink", get(get_join_link))
        .route("/xrpc/vlpds.groups.joinByLink", post(join_by_link))
        .route("/xrpc/vlpds.groups.inviteByEmail", post(invite_by_email))
        .route("/xrpc/vlpds.groups.setNotices", post(set_notices))
        .route("/xrpc/vlpds.groups.turnOffNotices", post(turn_off_notices))
        .route("/xrpc/vlpds.groups.exportModeration", get(export_moderation))
}

/// The methods here, each naming a `group` (the query of a GET, the body
/// of a POST): they run where the group's shard is.
pub const GROUP_ROUTED: [&str; 9] = [
    "vlpds.groups.createJoinLink",
    "vlpds.groups.listJoinLinks",
    "vlpds.groups.revokeJoinLink",
    "vlpds.groups.getJoinLink",
    "vlpds.groups.joinByLink",
    "vlpds.groups.inviteByEmail",
    "vlpds.groups.setNotices",
    "vlpds.groups.turnOffNotices",
    "vlpds.groups.exportModeration",
];

/// How long an invite by email works unless the inviter says otherwise.
const EMAIL_INVITE_DAYS: i64 = 7;

/// Longest invite message.
const MAX_MESSAGE: usize = 1000;

fn origin(app: &App) -> &str {
    app.public_url.trim_end_matches('/')
}

/// The join page for `code`.
pub fn join_url(app: &App, group: &str, code: &str) -> String {
    format!("{}/groups/join/{group}/{code}", origin(app))
}

fn groups_on(app: &App) -> XResult<()> {
    match app.config.groups {
        true => Ok(()),
        false => Err(crate::groups::off()),
    }
}

/// A group's name as mail shows it.
async fn display_name(app: &App, view: &GroupView) -> String {
    let about = about_of(view).await.unwrap_or_default();
    match about["displayName"].as_str() {
        Some(n) if !n.is_empty() => n.to_string(),
        _ => handle_of(app, &view.did).await.map(|h| format!("@{h}")).unwrap_or_else(|| view.did.clone()),
    }
}

// ---------------------------------------------------------------- links

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreateIn {
    group: String,
    expires_at: Option<String>,
    max_uses: Option<u32>,
    #[serde(default)]
    roles: Vec<String>,
}

/// vlpds.groups.createJoinLink: a new link, for a member whose roles may
/// invite. The code is in the answer only.
async fn create_join_link(State(app): AppState, Auth(creds): Auth, Json(inp): Json<CreateIn>) -> XResult<Json<J>> {
    let me = me(&app, &creds)?;
    crate::ratelimit::check_space_write(Some(&me), crate::ratelimit::CREATE_POINTS)?;
    let new = NewLink {
        expires_at: inp.expires_at.filter(|e| !e.is_empty()),
        max_uses: inp.max_uses,
        roles: inp.roles,
        email: None,
    };
    let (code, row) = links::create(&app, &inp.group, &me, new).await?;
    let now = chrono::Utc::now().timestamp_millis();
    Ok(Json(json!({"code": code, "url": join_url(&app, &inp.group, &code), "link": row.view(now)})))
}

#[derive(Deserialize)]
struct GroupQ {
    group: String,
}

/// vlpds.groups.listJoinLinks: the group's links, newest first, with their
/// makers' handles, for a member whose roles may invite.
async fn list_join_links(State(app): AppState, Auth(creds): Auth, Query(q): Query<GroupQ>) -> XResult<Json<J>> {
    let me = me(&app, &creds)?;
    let now = chrono::Utc::now().timestamp_millis();
    let mut out = Vec::new();
    for row in links::list(&app, &q.group, &me).await? {
        let mut v = row.view(now);
        v["createdByHandle"] = json!(handle_of(&app, &row.created_by).await);
        out.push(v);
    }
    Ok(Json(json!({"links": out})))
}

#[derive(Deserialize)]
struct IdIn {
    group: String,
    id: String,
}

/// vlpds.groups.revokeJoinLink: deletes a link, for a member whose roles
/// may invite.
async fn revoke_join_link(State(app): AppState, Auth(creds): Auth, Json(inp): Json<IdIn>) -> XResult<Json<J>> {
    let me = me(&app, &creds)?;
    crate::ratelimit::check_space_write(Some(&me), crate::ratelimit::DELETE_POINTS)?;
    links::revoke(&app, &inp.group, &me, &inp.id).await?;
    Ok(Json(json!({})))
}

#[derive(Deserialize)]
struct CodeQ {
    group: String,
    code: String,
}

/// vlpds.groups.getJoinLink (no session): what the join page shows for a
/// code. The group's DID and handle always; its name, description and join
/// policy when the link works or the group is public; `state` (`live`,
/// `expired`, `usedUp`, `notFound`), and a live link's expiry and roles.
/// With a visitor session, `viewer`: who it is, whether they're in the
/// group (then the group's name too), whether the group has heard of their
/// confirmation, and the CSRF token their `joinByLink` sends.
async fn get_join_link(State(app): AppState, headers: HeaderMap, Query(q): Query<CodeQ>) -> XResult<Response> {
    groups_on(&app)?;
    let peek = links::peek(&app, &q.group, &q.code).await?;
    let view = GroupView::load(&app, &q.group).await?;
    let handle = super::internal::account_anywhere(&app, &q.group).await?.handle;
    let public = is_public(&view);
    let viewer = visitor(&app, &headers);
    let member = match &viewer {
        Some(v) => view.membership(&v.did).await?.is_some(),
        None => false,
    };
    let mut group = json!({"did": q.group, "handle": handle, "public": public});
    if peek.state == "live" || public || member {
        let about = about_of(&view).await?;
        group["displayName"] = json!(about["displayName"].as_str().unwrap_or(&handle));
        group["description"] = about["description"].clone();
        group["joinPolicy"] = json!(join::join_policy(&view).await?);
    }
    let mut out = json!({"group": group, "state": peek.state});
    if let Some(row) = peek.row.filter(|_| peek.state == "live") {
        out["expiresAt"] = json!(row.expires_at);
        out["roles"] = json!(row.roles);
        out["single"] = json!(row.max_uses == Some(1));
    }
    if let Some(v) = viewer {
        let confirmed = member && view.writers_with_records(&members_space(&q.group)).await?.contains(&v.did);
        out["viewer"] = json!({
            "did": v.did,
            "handle": v.handle,
            "member": member,
            "confirmed": confirmed,
            "csrf": visit_csrf(&app, &v),
        });
    }
    let mut r = Json(out).into_response();
    r.headers_mut().insert(header::CACHE_CONTROL, axum::http::HeaderValue::from_static("no-store"));
    Ok(r)
}

#[derive(Deserialize)]
struct RedeemIn {
    group: String,
    code: String,
}

/// vlpds.groups.joinByLink: joins the signed-in account with a link
/// ([`redeem_link`]), or a visitor session's DID (someone on another
/// server; their confirmation is theirs to write, as the sign-in's token
/// is gone).
async fn join_by_link(
    State(app): AppState,
    headers: HeaderMap,
    MaybeAuth(creds): MaybeAuth,
    Json(inp): Json<RedeemIn>,
) -> XResult<Json<J>> {
    let Some(creds) = creds else {
        groups_on(&app)?;
        let v = visitor_writing(&app, &headers)?;
        return Ok(Json(redeem_link(&app, &v.did, &inp.group, &inp.code).await?.to_json()));
    };
    let me = me(&app, &creds)?;
    active_person(&app, &me).await?;
    let joined = redeem_link(&app, &me, &inp.group, &inp.code).await?;
    if matches!(joined, join::Joined::Admitted { .. }) {
        super::groups_member::confirm_if_here(&app, &me, &inp.group).await;
    }
    Ok(Json(joined.to_json()))
}

/// Joins `who` (here or elsewhere) to `group` with `code`
/// (`crate::groups::links::redeem`): every redemption's path.
async fn redeem_link(app: &Arc<App>, who: &str, group: &str, code: &str) -> XResult<join::Joined> {
    crate::ratelimit::check_space_write(Some(who), crate::ratelimit::CREATE_POINTS)?;
    let joined = links::redeem(app, group, who, code).await?;
    follow_now(app, group).await;
    Ok(joined)
}

// ---------------------------------------------------------------- people on other servers

/// The visitor session's cookie.
const VISIT_COOKIE: &str = "vlpds-visit";
/// How long a visitor session lasts.
pub const VISIT_SECS: i64 = 600;
/// The header a visitor's `joinByLink` carries: `viewer.csrf`.
pub const VISIT_CSRF_HEADER: &str = "x-vlpds-visit";

/// Someone whose account is on another server, back from signing in there:
/// their DID, for `getJoinLink` and `joinByLink` only.
pub(super) struct Visitor {
    pub did: String,
    pub handle: String,
    raw: String,
}

fn visit_key(app: &App, what: &str) -> [u8; 32] {
    ou::derive_secret(&app.config.jwt_secret, what)
}

/// The visitor session's cookie for `remote`, bound to `device` (the
/// browser's device cookie).
fn visit_cookie(app: &App, remote: &Remote, device: &str) -> axum::http::HeaderValue {
    let exp = ou::now_secs() + VISIT_SECS;
    let j = json!({"did": remote.did, "handle": remote.handle, "dev": device, "exp": exp});
    let payload = ou::b64u(super::server::to_json_bytes(&j));
    let mac = ou::b64u(ou::hmac_sha256(&visit_key(app, "group-visit"), &[payload.as_bytes()]));
    let secure = if app.public_url.starts_with("https://") { "; Secure" } else { "" };
    // XRPC calls only, from this site's own pages only
    let c =
        format!("{VISIT_COOKIE}={payload}.{mac}; Path=/xrpc; HttpOnly; SameSite=Strict; Max-Age={VISIT_SECS}{secure}");
    axum::http::HeaderValue::from_str(&c).expect("a cookie of base64url")
}

/// The browser's visitor session: the server's MAC, unexpired, and bound to
/// the device cookie the request carries.
pub(super) fn visitor(app: &App, headers: &HeaderMap) -> Option<Visitor> {
    if !app.config.groups {
        return None;
    }
    let raw = super::oauth::cookie(headers, VISIT_COOKIE)?;
    let (payload, mac) = raw.split_once('.')?;
    let want = ou::b64u(ou::hmac_sha256(&visit_key(app, "group-visit"), &[payload.as_bytes()]));
    if !vlatproto::xrpc::token_eq(mac, &want) {
        return None;
    }
    let j: J = serde_json::from_slice(&ou::b64u_decode(payload)?).ok()?;
    if j["exp"].as_i64()? < ou::now_secs() {
        return None;
    }
    let device = super::oauth::device_cookie_id(headers)?;
    if j["dev"].as_str() != Some(device.as_str()) {
        return None;
    }
    Some(Visitor { did: j["did"].as_str()?.into(), handle: j["handle"].as_str().unwrap_or("").into(), raw })
}

fn visit_csrf(app: &App, v: &Visitor) -> String {
    ou::b64u(ou::hmac_sha256(&visit_key(app, "group-visit-csrf"), &[v.raw.as_bytes()]))
}

/// A visitor's write: from this server's own page (Fetch-Metadata) with the
/// CSRF token `getJoinLink` gave it.
fn visitor_writing(app: &App, headers: &HeaderMap) -> XResult<Visitor> {
    let none = || XrpcError::auth("Sign in to join");
    let v = visitor(app, headers).ok_or_else(none)?;
    let sent = headers.get(VISIT_CSRF_HEADER).and_then(|h| h.to_str().ok());
    if !super::server::own_page(headers) || !sent.is_some_and(|t| vlatproto::xrpc::token_eq(t, &visit_csrf(app, &v))) {
        return Err(none());
    }
    Ok(v)
}

/// The group's page a [`Purpose`] came from, with `query` (what came of it).
pub(super) fn back_to_page(p: &Purpose, query: &str) -> Response {
    let enc = ou::encode_uri_component;
    let path = match p {
        Purpose::Join { group, code } => {
            let code = code.as_bytes().chunks(4).map(|c| String::from_utf8_lossy(c).into_owned()).collect::<Vec<_>>();
            format!("/groups/join/{}/{}", enc(group), enc(&code.join("-")))
        }
        Purpose::Leave { group } => format!("/groups/leave/{}", enc(group)),
    };
    super::oauth::redirect_to(&format!("{path}?{query}"))
}

/// Back from signing in at `remote`'s own server for `p`, with its token
/// (which the caller revokes once this returns): join with the link and
/// then write their confirmation there, or leave and then delete it. The
/// confirmation's write comes after the membership, so the group already
/// takes their server's notice of it. Answers the way back to the page,
/// with a visitor session for this browser (`device`).
pub(super) async fn signed_in_elsewhere(
    app: &Arc<App>,
    remote: &Remote,
    device: &str,
    p: &Purpose,
    tok: &mut RemoteToken,
) -> Response {
    let fail = |e: XrpcError| format!("error={}", ou::encode_uri_component(&e.error));
    let outcome = match p {
        Purpose::Join { group, code } => match redeem_link(app, &remote.did, group, code).await {
            Ok(_) => match confirmation_there(app, tok, group, true).await {
                true => "joined=1".to_string(),
                false => "joined=1&unconfirmed=1".to_string(),
            },
            Err(e) => fail(e),
        },
        Purpose::Leave { group } => {
            let left = async {
                crate::ratelimit::check_space_write(Some(&remote.did), crate::ratelimit::DELETE_POINTS)?;
                join::leave_group(app, &remote.did, group).await?;
                follow_now(app, group).await;
                Ok::<_, XrpcError>(())
            };
            match left.await {
                Ok(()) => match confirmation_there(app, tok, group, false).await {
                    true => "left=1".to_string(),
                    false => "left=1&kept=1".to_string(),
                },
                Err(e) if e.error == "NotAMember" => {
                    // out already (put out, or left before): tidy theirs
                    confirmation_there(app, tok, group, false).await;
                    fail(e)
                }
                Err(e) => fail(e),
            }
        }
    };
    let mut r = back_to_page(p, &outcome);
    r.headers_mut().append(header::SET_COOKIE, visit_cookie(app, remote, device));
    r
}

/// Writes (`put`) or deletes the person's `org.atgrp.confirmation/self` in
/// `group`'s members space at their own server, with their token. False
/// when their server refuses (no space scope granted, no Spaces) or can't
/// be reached: logged, and their membership stands.
async fn confirmation_there(app: &App, tok: &mut RemoteToken, group: &str, put: bool) -> bool {
    let did = tok.did().to_string();
    let current = members_space(group).uri();
    // an older Spaces alpha names a space `at://{authority}/space/{type}/{skey}`
    let legacy = crate::state::stored_space_uri(&current).into_owned();
    for (i, space) in [current, legacy].into_iter().enumerate() {
        let (nsid, body) = match put {
            true => (
                "com.atproto.space.putRecord",
                json!({"space": space, "repo": did, "collection": CONFIRMATION, "rkey": "self",
                    "record": {"$type": CONFIRMATION, "createdAt": vlatproto::events::now_rfc3339()}}),
            ),
            false => (
                "com.atproto.space.deleteRecord",
                json!({"space": space, "repo": did, "collection": CONFIRMATION, "rkey": "self"}),
            ),
        };
        match tok.xrpc(app, nsid, Some(&body)).await {
            Ok((200, _)) => return true,
            Ok((st, b)) => {
                tracing::info!(group, %did, %st, "a confirmation at the member's server: {nsid} refused: {b}");
                if i > 0 || st != 400 || b["error"] != "InvalidRequest" {
                    return false;
                }
            }
            Err(e) => {
                tracing::info!(group, %did, "a confirmation at the member's server: {nsid}: {e}");
                return false;
            }
        }
    }
    false
}

/// Whether `p`'s link lets anyone in now (`getJoinLink`'s `live`), before
/// anyone is sent off to sign in for it: else the refusal's code.
pub(super) async fn live_link(app: &App, p: &Purpose) -> Result<(), String> {
    let Purpose::Join { group, code } = p else { return Ok(()) };
    match links::peek(app, group, code).await {
        Ok(peek) => match peek.state {
            "live" => Ok(()),
            "expired" => Err("JoinLinkExpired".into()),
            "usedUp" => Err("JoinLinkUsedUp".into()),
            _ => Err("JoinLinkNotFound".into()),
        },
        Err(e) => Err(e.error),
    }
}

// ---------------------------------------------------------------- invites by email

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct EmailIn {
    group: String,
    email: String,
    message: Option<String>,
    expires_at: Option<String>,
}

/// vlpds.groups.inviteByEmail: mails a single-use link to an address, for
/// a member whose roles may invite. The answer is the same whoever the
/// address belongs to.
async fn invite_by_email(State(app): AppState, Auth(creds): Auth, Json(inp): Json<EmailIn>) -> XResult<Json<J>> {
    let me = me(&app, &creds)?;
    active_person(&app, &me).await?;
    if app.config.mailer.is_none() {
        return Err(XrpcError::bad("InvalidRequest", "This server sends no email"));
    }
    let email = inp.email.trim().to_string();
    if !super::server::valid_email(&email) {
        return Err(XrpcError::bad("InvalidEmail", "That isn't an email address"));
    }
    let message = inp.message.as_deref().map(str::trim).filter(|m| !m.is_empty()).map(String::from);
    if message.as_ref().is_some_and(|m| m.chars().count() > MAX_MESSAGE) {
        return Err(XrpcError::bad("InvalidRequest", format!("A message is at most {MAX_MESSAGE} characters")));
    }
    let view = group_view(&app, &inp.group).await?;
    let held = view.held(&me).await?.ok_or_else(crate::groups::roles_refused)?;
    links::may_make(&view, &held, &me, &[])?;
    let expires_at = match inp.expires_at.filter(|e| !e.is_empty()) {
        Some(e) => e,
        None => (chrono::Utc::now() + chrono::Duration::days(EMAIL_INVITE_DAYS))
            .to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
    };
    crate::ratelimit::check(&[&crate::ratelimit::GROUP_INVITE_MAIL], &me, 1)?;
    let purpose = crate::mail::GROUP_INVITE_PURPOSE;
    // keyed `mailto:{address}`, never an account's, and no RateLimit-*
    // headers: neither tells whether the address has an account here
    let permit = super::server::mail_permit(&app, None, &email, purpose, false).await?;
    let new =
        NewLink { expires_at: Some(expires_at), max_uses: Some(1), roles: Vec::new(), email: Some(email.clone()) };
    let (code, row) = links::create(&app, &inp.group, &me, new).await?;
    let inviter = super::internal::account_anywhere(&app, &me).await?.handle;
    let group = display_name(&app, &view).await;
    let until = row
        .expires_at
        .as_deref()
        .and_then(|e| chrono::DateTime::parse_from_rfc3339(e).ok())
        .map(|t| t.with_timezone(&chrono::Utc).format("%Y-%m-%d %H:%M UTC").to_string())
        .unwrap_or_default();
    let link = join_url(&app, &inp.group, &code);
    super::server::deliver(
        &app,
        permit,
        &email,
        crate::mail::Email::GroupInvite {
            group: &group,
            inviter: &inviter,
            message: message.as_deref(),
            link: &link,
            until: &until,
        },
    );
    Ok(Json(json!({"id": row.id, "email": email, "expiresAt": row.expires_at})))
}

// ---------------------------------------------------------------- notices

/// What a notice is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Notice {
    /// A new request to join: to members whose roles answer them.
    JoinRequests,
    /// A new report: to members whose roles work the moderation queue.
    Reports,
}

impl Notice {
    pub const ALL: [Notice; 2] = [Notice::JoinRequests, Notice::Reports];

    pub fn as_str(self) -> &'static str {
        match self {
            Notice::JoinRequests => "joinRequests",
            Notice::Reports => "reports",
        }
    }

    fn parse(s: &str) -> Option<Notice> {
        Notice::ALL.into_iter().find(|n| n.as_str() == s)
    }

    /// The method whose holders get it.
    fn lxm(self) -> &'static str {
        match self {
            Notice::JoinRequests => join::LIST_JOIN_REQUESTS,
            Notice::Reports => crate::groups::moderation::QUERY_SUBJECTS,
        }
    }

    fn holds(self, app: &App, held: &Held) -> bool {
        perms::allows(&held.atoms, &Atom::rpc(self.lxm(), &app.jwt.service_did))
    }
}

/// The value of a `grpnotice/{member}` row (JSON, on the group): the kinds
/// the member turned off, and when each kind was last mailed (unix ms).
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, Deserialize)]
pub struct NoticeRow {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub off: Vec<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub sent: BTreeMap<String, i64>,
}

impl NoticeRow {
    fn on(&self, n: Notice) -> bool {
        !self.off.iter().any(|o| o == n.as_str())
    }
    fn set(&mut self, n: Notice, on: bool) {
        self.off.retain(|o| o != n.as_str());
        if !on {
            self.off.push(n.as_str().into());
        }
    }
}

const NOTICE_ROW: &str = "grpnotice/";

/// At most one mail per group, member and kind in this long.
pub const NOTICE_EVERY_MS: i64 = 3_600_000;

fn notice_name(member: &str) -> String {
    format!("{NOTICE_ROW}{member}")
}

async fn notice_row(app: &App, group: &str, member: &str) -> XResult<NoticeRow> {
    match app.get_private(group, &notice_name(member)).await? {
        Some(v) => Ok(serde_json::from_slice(&v).unwrap_or_default()),
        None => Ok(NoticeRow::default()),
    }
}

async fn put_notice_row(app: &App, group: &str, member: &str, row: &NoticeRow) -> XResult<()> {
    let name = notice_name(member);
    let val = (row != &NoticeRow::default()).then(|| super::server::to_json_bytes(row).into());
    app.put_private(group, vec![Mutation { key: state::private_key(group, &name).into(), val }]).await
}

/// Notice rows change under a lock per group, at its owner node.
static NOTICE_LOCKS: LazyLock<Vec<tokio::sync::Mutex<()>>> =
    LazyLock::new(|| (0..64).map(|_| tokio::sync::Mutex::new(())).collect());

fn notice_lock(group: &str) -> &'static tokio::sync::Mutex<()> {
    &NOTICE_LOCKS[(state::did_hash(group) % NOTICE_LOCKS.len() as u64) as usize]
}

/// The signature of a turn-off link.
fn off_sig(app: &App, group: &str, member: &str, n: Notice) -> String {
    let key = crate::oauth::util::derive_secret(&app.config.jwt_secret, "group-notice-off");
    let mac = crate::oauth::util::hmac_sha256(
        &key,
        &[group.as_bytes(), b"\0", member.as_bytes(), b"\0", n.as_str().as_bytes()],
    );
    hex::encode(&mac[..16])
}

/// The page a mail's "turn these off" link opens.
fn off_url(app: &App, group: &str, member: &str, n: Notice) -> String {
    let enc = crate::oauth::util::encode_uri_component;
    format!(
        "{}/groups/notices?group={}&member={}&kind={}&sig={}",
        origin(app),
        enc(group),
        enc(member),
        n.as_str(),
        off_sig(app, group, member, n)
    )
}

/// Mails the members of `group` who answer `n` about a new one (`what`:
/// one sentence), as the module docs say. Never fails the request that
/// caused it: what goes wrong is logged.
pub async fn notify(app: &App, group: &str, n: Notice, what: &str) {
    if !app.config.groups || app.config.mailer.is_none() {
        return;
    }
    if let Err(e) = notify_inner(app, group, n, what).await {
        tracing::warn!(group, kind = n.as_str(), "group notices not sent: {}", e.message);
    }
}

async fn notify_inner(app: &App, group: &str, n: Notice, what: &str) -> XResult<()> {
    let view = GroupView::load(app, group).await?;
    let mut to = Vec::new();
    for (member, roles) in view.memberships().await? {
        if n.holds(app, &perms::held(group, &roles, &view.roles, &view.spaces, &Bundled)) {
            to.push(member);
        }
    }
    if to.is_empty() {
        return Ok(());
    }
    let name = display_name(app, &view).await;
    let link = format!("{}/account/groups/{}", origin(app), crate::oauth::util::encode_uri_component(group));
    let _g = notice_lock(group).lock().await;
    let now = chrono::Utc::now().timestamp_millis();
    for member in to {
        let mut row = notice_row(app, group, &member).await?;
        if !row.on(n) || row.sent.get(n.as_str()).is_some_and(|t| now - t < NOTICE_EVERY_MS) {
            continue;
        }
        // hosted here, a person, active, with a confirmed address
        let acct = match super::internal::account_anywhere(app, &member).await {
            Ok(a) => a,
            Err(e) if e.error == "AccountNotFound" => continue,
            Err(e) => {
                tracing::info!(group, member, "group notice: the member's account: {}", e.message);
                continue;
            }
        };
        if crate::groups::is_group(&acct) || acct.status.is_some() || super::server::is_takendown_account(&acct) {
            continue;
        }
        let Some(email) = acct.email.clone().filter(|_| acct.email_confirmed) else { continue };
        let purpose = crate::mail::GROUP_NOTICE_PURPOSE;
        let permit = match super::server::mail_permit(app, Some(&member), &email, purpose, false).await {
            Ok(p) => p,
            Err(e) => {
                tracing::info!(group, member, error = %e.message, "group notice not sent");
                continue;
            }
        };
        row.sent.insert(n.as_str().into(), now);
        put_notice_row(app, group, &member, &row).await?;
        let off = off_url(app, group, &member, n);
        super::server::deliver(
            app,
            permit,
            &email,
            crate::mail::Email::GroupNotice { group: &name, what, link: &link, off_link: &off },
        );
    }
    Ok(())
}

/// [`notify`] of a new request to join by `member`.
pub async fn notify_join_request(app: &App, group: &str, member: &str) {
    if !app.config.groups || app.config.mailer.is_none() {
        return;
    }
    let who = handle_of(app, member).await.map(|h| format!("@{h}")).unwrap_or_else(|| member.to_string());
    notify(app, group, Notice::JoinRequests, &format!("{who} asked to join.")).await
}

/// [`notify`] of a new report (`reason_type`, of a record or an account).
/// Nobody is named: the queue says who reported what.
pub async fn notify_report(app: &App, group: &str, reason_type: &str, record: bool) {
    if !app.config.groups || app.config.mailer.is_none() {
        return;
    }
    let what = format!(
        "A report about {} is waiting in the moderation queue (reason: {}).",
        if record { "a record" } else { "an account" },
        reason_label(reason_type)
    );
    notify(app, group, Notice::Reports, &what).await
}

/// `org.atgrp.mod.defs#reasonRude` -> `rude`; anything else as it is.
fn reason_label(reason_type: &str) -> String {
    match reason_type.rsplit_once('#') {
        Some((_, r)) => {
            let r = r.strip_prefix("reason").unwrap_or(r);
            let mut out = String::new();
            for (i, c) in r.chars().enumerate() {
                if c.is_ascii_uppercase() && i > 0 {
                    out.push(' ');
                }
                out.push(c.to_ascii_lowercase());
            }
            out
        }
        None => reason_type.to_string(),
    }
}

/// For a group's page (`getGroup`): each notice `me`'s roles would get,
/// whether it's on.
pub(super) async fn notices_for(app: &App, group: &str, me: &str, held: &Held) -> XResult<J> {
    let row = notice_row(app, group, me).await?;
    let mut out = json!({});
    for n in Notice::ALL.into_iter().filter(|n| n.holds(app, held)) {
        out[n.as_str()] = json!(row.on(n));
    }
    Ok(out)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct NoticesIn {
    group: String,
    join_requests: Option<bool>,
    reports: Option<bool>,
}

/// vlpds.groups.setNotices: turns the signed-in member's notices for the
/// group on or off, by kind. Answers `notices` as `getGroup` does.
async fn set_notices(State(app): AppState, Auth(creds): Auth, Json(inp): Json<NoticesIn>) -> XResult<Json<J>> {
    let me = me(&app, &creds)?;
    let view = group_view(&app, &inp.group).await?;
    let held = view.held(&me).await?.ok_or_else(|| XrpcError::bad("NotAMember", "You are not in this group"))?;
    {
        let _g = notice_lock(&inp.group).lock().await;
        let mut row = notice_row(&app, &inp.group, &me).await?;
        for (n, want) in [(Notice::JoinRequests, inp.join_requests), (Notice::Reports, inp.reports)] {
            if let Some(on) = want {
                row.set(n, on);
            }
        }
        put_notice_row(&app, &inp.group, &me, &row).await?;
    }
    Ok(Json(json!({"notices": notices_for(&app, &inp.group, &me, &held).await?})))
}

#[derive(Deserialize)]
struct OffIn {
    group: String,
    member: String,
    kind: String,
    sig: String,
}

/// vlpds.groups.turnOffNotices (no session): a mail's link, turning one
/// kind of notice off for its member and group. Signed by the server
/// (`InvalidToken` otherwise).
async fn turn_off_notices(State(app): AppState, Json(inp): Json<OffIn>) -> XResult<Json<J>> {
    groups_on(&app)?;
    let Some(n) = Notice::parse(&inp.kind) else {
        return Err(XrpcError::bad("InvalidRequest", "kind must be joinRequests or reports"));
    };
    if !vlatproto::xrpc::token_eq(&inp.sig, &off_sig(&app, &inp.group, &inp.member, n)) {
        return Err(XrpcError::bad("InvalidToken", "This link isn't one the server sent"));
    }
    join::require(&app, &inp.group).await?;
    let _g = notice_lock(&inp.group).lock().await;
    let mut row = notice_row(&app, &inp.group, &inp.member).await?;
    row.set(n, false);
    put_notice_row(&app, &inp.group, &inp.member, &row).await?;
    let view = GroupView::load(&app, &inp.group).await?;
    Ok(Json(json!({"group": {"did": inp.group, "displayName": display_name(&app, &view).await}, "kind": n.as_str()})))
}

// ---------------------------------------------------------------- export

/// vlpds.groups.exportModeration: the group's moderation history as JSON
/// lines (`crate::groups::moderation::export_history`), for a member whose
/// roles may query the queue.
async fn export_moderation(State(app): AppState, Auth(creds): Auth, Query(q): Query<GroupQ>) -> XResult<Response> {
    let me = me(&app, &creds)?;
    let view = group_view(&app, &q.group).await?;
    let held = view.held(&me).await?.unwrap_or_default();
    let body = crate::groups::moderation::export_history(&app, &q.group, &held).await?;
    let handle = handle_of(&app, &q.group).await.unwrap_or_else(|| "group".into());
    let file = format!("moderation-{}.jsonl", handle.replace(|c: char| !c.is_ascii_alphanumeric() && c != '.', "-"));
    Ok((
        [
            (header::CONTENT_TYPE, "application/jsonl; charset=utf-8".to_string()),
            (header::CONTENT_DISPOSITION, format!("attachment; filename=\"{file}\"")),
        ],
        body,
    )
        .into_response())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn notice_rows() {
        let mut r = NoticeRow::default();
        assert!(r.on(Notice::JoinRequests) && r.on(Notice::Reports));
        r.set(Notice::Reports, false);
        r.set(Notice::Reports, false);
        assert_eq!(r.off, ["reports"]);
        assert!(r.on(Notice::JoinRequests) && !r.on(Notice::Reports));
        r.sent.insert("joinRequests".into(), 7);
        let s = serde_json::to_string(&r).unwrap();
        assert_eq!(s, r#"{"off":["reports"],"sent":{"joinRequests":7}}"#);
        assert_eq!(serde_json::from_str::<NoticeRow>(&s).unwrap(), r);
        r.set(Notice::Reports, true);
        assert!(r.off.is_empty());
        assert_eq!(serde_json::to_string(&NoticeRow::default()).unwrap(), "{}");
        assert_eq!(Notice::parse("reports"), Some(Notice::Reports));
        assert_eq!(Notice::parse("nope"), None);
        assert_eq!(reason_label("org.atgrp.mod.defs#reasonRude"), "rude");
        assert_eq!(reason_label("com.atproto.moderation.defs#reasonSexualContent"), "sexual content");
        assert_eq!(reason_label("other"), "other");
    }
}
