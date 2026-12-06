//! The account page's Groups screens (`--groups`;
//! ui/src/pages/account/Groups.tsx): the signed-in account's groups (hosted
//! here, and elsewhere through `groups_member`), making one, running one
//! hosted here as far as its roles allow, its moderation queue, and the
//! account's inbox of invites.
//!
//! The account page is a first-party session of the *member*, never a
//! session of the group. A method that changes a group takes `group` and
//! writes as that member through the path a group's own session takes:
//! records through `group_acting::space_writes` (the member's roles re-read
//! under the group generation, judged by `groups::check::Batch`, followed
//! up), invites and join requests through `groups::join` with the member's
//! [`Held`] from the same snapshot. So the page can do nothing the member's
//! roles don't allow an app signed in to the group for them.
//!
//! The person methods (`join`, `cancelJoinRequest`, `leave`) are
//! `org.atgrp.requestJoin` and the rest for the signed-in account, served
//! in process for a group here and at the group's host for one elsewhere,
//! with the account's `org.atgrp.confirmation` kept in step
//! (`groups_member`).
//!
//! Routing: methods naming a `group` run on the node holding the group's
//! shard ([`GROUP_ROUTED`], `crate::forward`), where its generation guard
//! lives; the person methods run on the caller's. The listings (`listMyGroups`, `listMyInvites`) read groups
//! through `GroupView` on the caller's node, so on a cluster they show only
//! the groups whose shards it holds, as the OAuth chooser does.
//!
//! The group's sessions and app passwords: a member lists and ends
//! their own OAuth sessions as the group and makes, lists and revokes app
//! passwords for it, each acting for them (`apppass/` rows of the group,
//! whose `member` names them; `Credentials::AppPassword::group`); a member
//! whose roles hold `authManageAdmin` sees and ends everyone's.
//!
//! The moderation queue as the member (`querySubjects`,
//! `querySubjectHistory`, `updateSubject`): `org.atgrp.mod.*` with the
//! member's roles held now, each subject with its handle.
//!
//! Storage (private): `_invites:{invitee}` / `g:{group}`, a hint that
//! `group` wrote an invite in `invitee`'s inbox, checked against the
//! group's records whenever it is read and dropped once none is live.

use std::collections::BTreeSet;

use super::authn::{Auth, Credentials};
use super::group_acting::{follow_now, groups_of};
use super::space::Space;
use super::*;
use crate::groups::join::{self, RequestJoinIn};
use crate::groups::model::{
    did_to_record_key, record_key_to_did, valid_role_id, Membership, Role, SpaceRef, ABOUT, CONFIG, INBOX_SPACE,
    INVITE, JOIN_POLICIES, MEMBERSHIP, META_SPACE, ROLE,
};
use crate::groups::perms::{self, Access, Atom, Bundled, Held};
use crate::groups::view::{members_space, GroupView};
use crate::space::repo::SpaceWrite;

pub fn routes() -> Router<Arc<App>> {
    Router::new()
        .route("/xrpc/vlpds.groups.listMyGroups", get(list_my_groups))
        .route("/xrpc/vlpds.groups.createGroup", post(create_group))
        .route("/xrpc/vlpds.groups.getGroup", get(get_group))
        .route("/xrpc/vlpds.groups.putMember", post(put_member))
        .route("/xrpc/vlpds.groups.removeMember", post(remove_member))
        .route("/xrpc/vlpds.groups.putRole", post(put_role))
        .route("/xrpc/vlpds.groups.deleteRole", post(delete_role))
        .route("/xrpc/vlpds.groups.updateGroup", post(update_group))
        .route("/xrpc/vlpds.groups.listJoinRequests", get(list_join_requests))
        .route("/xrpc/vlpds.groups.denyJoinRequest", post(deny_join_request))
        .route("/xrpc/vlpds.groups.listInvites", get(list_invites))
        .route("/xrpc/vlpds.groups.invite", post(invite))
        .route("/xrpc/vlpds.groups.revokeInvite", post(revoke_invite))
        .route("/xrpc/vlpds.groups.join", post(join_group))
        .route("/xrpc/vlpds.groups.cancelJoinRequest", post(cancel_join_request))
        .route("/xrpc/vlpds.groups.leave", post(leave_group))
        .route("/xrpc/vlpds.groups.listMyInvites", get(list_my_invites))
        .route("/xrpc/vlpds.groups.createInbox", post(create_inbox))
        .route("/xrpc/vlpds.groups.listSessions", get(list_sessions))
        .route("/xrpc/vlpds.groups.revokeSession", post(revoke_session))
        .route("/xrpc/vlpds.groups.createAppPassword", post(create_app_password))
        .route("/xrpc/vlpds.groups.listAppPasswords", get(list_app_passwords))
        .route("/xrpc/vlpds.groups.revokeAppPassword", post(revoke_app_password))
        .route("/xrpc/vlpds.groups.querySubjects", get(query_subjects))
        .route("/xrpc/vlpds.groups.querySubjectHistory", get(query_subject_history))
        .route("/xrpc/vlpds.groups.updateSubject", post(update_subject))
}

/// The methods that name a `group` (the query of a GET, the body of a
/// POST) and run where the group's shard is. `join`, `cancelJoinRequest`
/// and `leave` aren't: they run where the caller's shard is
/// (`groups_member`), which writes their confirmation, and reach the group
/// wherever it is.
pub const GROUP_ROUTED: [&str; 19] = [
    "vlpds.groups.getGroup",
    "vlpds.groups.putMember",
    "vlpds.groups.removeMember",
    "vlpds.groups.putRole",
    "vlpds.groups.deleteRole",
    "vlpds.groups.updateGroup",
    "vlpds.groups.listJoinRequests",
    "vlpds.groups.denyJoinRequest",
    "vlpds.groups.listInvites",
    "vlpds.groups.invite",
    "vlpds.groups.revokeInvite",
    "vlpds.groups.listSessions",
    "vlpds.groups.revokeSession",
    "vlpds.groups.createAppPassword",
    "vlpds.groups.listAppPasswords",
    "vlpds.groups.revokeAppPassword",
    "vlpds.groups.querySubjects",
    "vlpds.groups.querySubjectHistory",
    "vlpds.groups.updateSubject",
];

/// The permission sets a role's permissions are picked from: the bundled
/// `org.atgrp.*` sets for group sessions (`authParticipate` is a person's).
pub const PERMISSION_SETS: [&str; 4] =
    ["org.atgrp.authManageAdmin", "org.atgrp.authManageMembers", "org.atgrp.authManageBasic", "org.atgrp.authModerate"];

/// Most members, invites and inbox spaces one listing reads.
const LIST_MAX: usize = 1000;

fn forbidden(message: &str) -> XrpcError {
    XrpcError { status: StatusCode::FORBIDDEN, error: "Forbidden".into(), message: message.into() }
}

/// The signed-in account: a full session of an account here (the account
/// page's), groups on.
pub(super) fn me(app: &App, creds: &Credentials) -> XResult<String> {
    if !app.config.groups {
        return Err(crate::groups::off());
    }
    if creds.group().is_some() {
        return Err(forbidden("A group's session can't use the account page"));
    }
    super::server::full_access(creds)
}

/// An active account here, not a group.
pub(super) async fn active_person(app: &App, did: &str) -> XResult<()> {
    let a = super::internal::account_anywhere(app, did).await?;
    if a.status.is_some() || super::server::is_takendown_account(&a) {
        return Err(XrpcError::bad("AccountInactive", "this account is not active"));
    }
    if crate::groups::is_group(&a) {
        return Err(XrpcError::bad("InvalidRequest", "A group has no account page of its own"));
    }
    Ok(())
}

/// The handle to show for `did`: an active account in this cluster's own,
/// else (an account on another server) the handle its DID document claims,
/// if that handle resolves back to the DID. None: show the DID.
pub(super) async fn handle_of(app: &App, did: &str) -> Option<String> {
    match super::internal::account_anywhere(app, did).await {
        Ok(a) => a.status.is_none().then_some(a.handle),
        Err(_) => remote_handle(app, did).await,
    }
}

/// [`handle_of`] for many DIDs at once, in order, a few lookups at a time.
pub(super) async fn handles_of(app: &App, dids: &[String]) -> Vec<Option<String>> {
    use futures::StreamExt;
    let futs: Vec<_> = dids.iter().cloned().map(|d| async move { handle_of(app, &d).await }).collect();
    futures::stream::iter(futs).buffered(8).collect().await
}

const REMOTE_HANDLE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(4);
const REMOTE_HANDLE_TTL: std::time::Duration = std::time::Duration::from_secs(600);
const REMOTE_HANDLE_CACHE_MAX: usize = 4096;

type HandleCache = std::sync::Mutex<std::collections::HashMap<String, (Option<String>, std::time::Instant)>>;

fn remote_handles() -> &'static HandleCache {
    static CACHE: std::sync::OnceLock<HandleCache> = std::sync::OnceLock::new();
    CACHE.get_or_init(Default::default)
}

/// The first `at://` handle in a DID document's `alsoKnownAs`, lowercased,
/// if it is a valid handle.
pub(super) fn claimed_handle(doc: &J) -> Option<String> {
    let h = doc["alsoKnownAs"].as_array()?.iter().find_map(|v| v.as_str()?.strip_prefix("at://"))?;
    let h = h.to_ascii_lowercase();
    vlatproto::syntax::valid_handle(&h).then_some(h)
}

/// A DID elsewhere's verified handle (atproto's bidirectional check: the
/// document claims the handle and the handle resolves to the DID), cached for
/// ten minutes, answers and misses alike.
async fn remote_handle(app: &App, did: &str) -> Option<String> {
    if let Some((h, at)) = remote_handles().lock().ok()?.get(did) {
        if at.elapsed() < REMOTE_HANDLE_TTL {
            return h.clone();
        }
    }
    let found = async {
        let doc = tokio::time::timeout(REMOTE_HANDLE_TIMEOUT, super::proxy::resolve_did(app, did)).await.ok()?.ok()?;
        let handle = claimed_handle(&doc)?;
        let back = tokio::time::timeout(REMOTE_HANDLE_TIMEOUT, super::identity::resolve_external_handle(app, &handle))
            .await
            .ok()??;
        (back == did).then_some(handle)
    }
    .await;
    if let Ok(mut c) = remote_handles().lock() {
        if c.len() >= REMOTE_HANDLE_CACHE_MAX {
            c.retain(|_, (_, at)| at.elapsed() < REMOTE_HANDLE_TTL);
            if c.len() >= REMOTE_HANDLE_CACHE_MAX {
                c.clear();
            }
        }
        c.insert(did.to_string(), (found.clone(), std::time::Instant::now()));
    }
    found
}

fn meta_space(group: &str) -> SpaceRef {
    SpaceRef::new(group, META_SPACE, "self")
}

fn space_atom(space: &SpaceRef, action: &str, collection: &str) -> Atom {
    Atom::Space {
        authority: space.authority.clone(),
        space_type: space.space_type.clone(),
        skey: space.skey.clone(),
        action: action.into(),
        collection: collection.into(),
    }
}

/// What `held` lets its member do on the group's page, by the same atoms
/// the checks ask for. `me` stands in for an invitee (an invite is
/// written in someone else's inbox).
fn abilities(app: &App, group: &str, me: &str, held: &Held) -> J {
    let (members, meta) = (members_space(group), meta_space(group));
    let can = |a: Atom| perms::allows(&held.atoms, &a);
    let rpc = |lxm: &str| can(Atom::rpc(lxm, &app.jwt.service_did));
    let assign: Vec<&String> = held.assignable.0.iter().collect();
    json!({
        "members": can(space_atom(&members, "update", MEMBERSHIP)) || can(space_atom(&members, "create", MEMBERSHIP)),
        "removeMembers": can(space_atom(&members, "delete", MEMBERSHIP)),
        "roles": can(space_atom(&members, "update", ROLE)) || can(space_atom(&members, "create", ROLE)),
        "about": can(space_atom(&meta, "update", ABOUT)),
        "config": can(space_atom(&meta, "update", CONFIG)),
        "invite": can(space_atom(&join::inbox(me), "create", INVITE)),
        "requests": rpc(join::LIST_JOIN_REQUESTS),
        "moderate": rpc(crate::groups::moderation::QUERY_SUBJECTS),
        "assign": assign,
    })
}

fn can_manage(abilities: &J) -> bool {
    ["members", "removeMembers", "roles", "about", "config", "invite", "requests", "moderate"]
        .iter()
        .any(|k| abilities[k].as_bool() == Some(true))
}

pub(super) async fn about_of(view: &GroupView) -> XResult<J> {
    let about = view.record_in(&meta_space(&view.did), &format!("{ABOUT}/self")).await?;
    Ok(about.map(|(_, v)| v).unwrap_or_else(|| json!({})))
}

/// Whether anyone may read the group's meta space (its about and config).
pub(super) fn is_public(view: &GroupView) -> bool {
    view.policy(&meta_space(&view.did)).is_some_and(|p| p.public_read())
}

fn role_json(group: &str, role: &Role) -> J {
    let mut v = json!({
        "id": role.id,
        "default": role.default,
        "permissions": role.permissions,
        "canAssign": role.can_assign,
        "admin": perms::is_admin_role(group, role, &Bundled),
    });
    if let Some(d) = &role.display_name {
        v["displayName"] = json!(d);
    }
    if let Some(d) = &role.description {
        v["description"] = json!(d);
    }
    v
}

fn permission_sets() -> Vec<J> {
    PERMISSION_SETS
        .iter()
        .filter_map(|id| {
            let main = &crate::lexicon::bundled(id)?["defs"]["main"];
            Some(json!({"id": format!("include:{id}"), "title": main["title"], "detail": main["detail"]}))
        })
        .collect()
}

/// A group hosted here and live (`GroupNotFound`, `RepoDeactivated`,
/// `RepoTakendown`), and its records now.
pub(super) async fn group_view(app: &App, group: &str) -> XResult<GroupView> {
    join::require(app, group).await?;
    GroupView::load(app, group).await
}

/// One group as a list shows it: name, the caller's roles and what they
/// may do.
async fn summary(app: &App, view: &GroupView, handle: &str, me: &str) -> XResult<J> {
    let about = about_of(view).await?;
    let roles = view.membership(me).await?.map(|m| m.roles).unwrap_or_default();
    let held = view.held(me).await?.unwrap_or_default();
    let can = abilities(app, &view.did, me, &held);
    let admin = roles.iter().any(|r| view.roles.get(r).is_some_and(|r| perms::is_admin_role(&view.did, r, &Bundled)));
    Ok(json!({
        "did": view.did,
        "handle": handle,
        "displayName": about["displayName"].as_str().unwrap_or(handle),
        "description": about["description"],
        "joinPolicy": join::join_policy(view).await?,
        "public": is_public(view),
        "roles": roles,
        "admin": admin,
        "canManage": admin || can_manage(&can),
    }))
}

/// vlpds.groups.listMyGroups: the groups hosted here the caller belongs
/// to, then their groups hosted elsewhere (`groups_member::remote_groups`:
/// from their confirmations and pending requests).
async fn list_my_groups(State(app): AppState, Auth(creds): Auth) -> XResult<Json<J>> {
    let me = me(&app, &creds)?;
    let mut out = Vec::new();
    for (did, handle) in groups_of(&app, &me).await {
        let Ok(view) = GroupView::load(&app, &did).await else { continue };
        out.push(summary(&app, &view, &handle, &me).await?);
    }
    let here: BTreeSet<String> = out.iter().filter_map(|g| g["did"].as_str().map(String::from)).collect();
    out.extend(
        super::groups_member::remote_groups(&app, &me)
            .await
            .into_iter()
            .filter(|g| !g["did"].as_str().is_some_and(|d| here.contains(d))),
    );
    Ok(Json(json!({"groups": out})))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreateIn {
    handle: String,
    display_name: Option<String>,
    description: Option<String>,
    join_policy: Option<String>,
    public_read: Option<bool>,
}

/// vlpds.groups.createGroup: a group with the caller as its founder (first
/// admin), as `prompt=create` makes one; rate-limited as sign-ups are.
async fn create_group(State(app): AppState, Auth(creds): Auth, Json(inp): Json<CreateIn>) -> XResult<Json<J>> {
    let me = me(&app, &creds)?;
    active_person(&app, &me).await?;
    crate::ratelimit::check_ip(&[&crate::ratelimit::CREATE_ACCOUNT], 1)?;
    let typed = inp.handle.trim().trim_start_matches('@').to_ascii_lowercase();
    let (did, handle) = super::groups::create_group(
        &app,
        super::groups::NewGroup {
            handle: app.handle_domains.qualify(&typed),
            founder: me,
            display_name: inp.display_name,
            description: inp.description,
            join_policy: inp.join_policy,
            public_read: inp.public_read,
        },
    )
    .await?;
    follow_now(&app, &did).await;
    Ok(Json(json!({"did": did, "handle": handle})))
}

#[derive(Deserialize)]
struct GroupQ {
    group: String,
}

/// vlpds.groups.getGroup: the group as the caller may see it. Its name and
/// config when its meta space is public, or the caller is a member, has a
/// request in or is invited; its roles and members when the caller's roles
/// may read the members space.
async fn get_group(State(app): AppState, Auth(creds): Auth, Query(q): Query<GroupQ>) -> XResult<Json<J>> {
    let me = me(&app, &creds)?;
    let view = group_view(&app, &q.group).await?;
    let handle = super::internal::account_anywhere(&app, &q.group).await?.handle;
    let membership = view.membership(&me).await?;
    let request = join::request(&app, &q.group, &me).await?;
    let invites = join::live_invites(&view, &me, chrono::Utc::now().timestamp_millis()).await?;
    let held = view.held(&me).await?.unwrap_or_default();
    let can = abilities(&app, &q.group, &me, &held);
    let invited = !invites.is_empty();
    let mut out = json!({
        "did": q.group,
        "handle": handle,
        "public": is_public(&view),
        "member": membership.as_ref().map(|m| json!({"roles": m.roles, "createdAt": m.created_at})),
        "request": request.map(|r| r.to_json()),
        "invites": invites,
        "can": can,
        "mail": app.config.mailer.is_some(),
    });
    if membership.is_some() {
        out["notices"] = super::groups_links::notices_for(&app, &q.group, &me, &held).await?;
    }
    let meta_policy = view.policy(&meta_space(&q.group)).cloned();
    let reads_meta = match &meta_policy {
        Some(p) => view.space_access(p, Some(&me), Access::Read).await?,
        None => false,
    };
    if reads_meta || out["request"].is_object() || invited {
        let about = about_of(&view).await?;
        out["displayName"] = json!(about["displayName"].as_str().unwrap_or(&handle));
        out["description"] = about["description"].clone();
        out["joinPolicy"] = json!(join::join_policy(&view).await?);
    }
    let members_policy = view.policy(&members_space(&q.group)).cloned();
    let reads_members = match &members_policy {
        Some(p) => view.space_access(p, Some(&me), Access::Read).await?,
        None => false,
    };
    if reads_members {
        out["roles"] = json!(view.roles.values().map(|r| role_json(&q.group, r)).collect::<Vec<_>>());
        let mut members = Vec::new();
        // whose confirmation the group has heard of
        let confirmed = view.writers_with_records(&members_space(&q.group)).await?;
        let rows: Vec<(String, Membership)> = view
            .records_in(&members_space(&q.group), MEMBERSHIP)
            .await?
            .into_iter()
            .take(LIST_MAX)
            .map(|(rkey, v)| (record_key_to_did(&rkey), Membership::from_record(&v)))
            .collect();
        let dids: Vec<String> = rows.iter().map(|(d, _)| d.clone()).collect();
        for ((did, m), handle) in rows.into_iter().zip(handles_of(&app, &dids).await) {
            let c = confirmed.contains(&did);
            members.push(
                json!({"did": did, "handle": handle, "roles": m.roles, "createdAt": m.created_at, "confirmed": c}),
            );
        }
        out["members"] = json!(members);
        out["permissionSets"] = json!(permission_sets());
    }
    Ok(Json(out))
}

/// A record the member writes as the group: `$type` set, held to its lexicon.
fn put_write(collection: &str, rkey: &str, mut v: J) -> XResult<SpaceWrite> {
    v["$type"] = json!(collection);
    let cbor = Value::from_json(&v).map_err(XrpcError::from_err)?;
    crate::lexicon::validate_record(collection, rkey, &cbor, Some(true), None)
        .map_err(|e| XrpcError::bad("InvalidRequest", format!("{collection}: {e}")))?;
    let bytes: Bytes = cbor.to_cbor().into();
    let cid = Cid::dag_cbor(&bytes);
    // putRecord: a create or an update by what the path holds at the check
    Ok(SpaceWrite::Update {
        collection: collection.into(),
        rkey: rkey.into(),
        cid,
        bytes,
        blobs: Vec::new(),
        must_exist: false,
        put: None,
    })
}

fn delete_write(collection: &str, rkey: &str) -> SpaceWrite {
    SpaceWrite::Delete { collection: collection.into(), rkey: rkey.into(), must_exist: true }
}

/// Writes `writes` in the group's `space` as `me`, by the path a group
/// session's record writes take (`group_acting::space_writes`): the
/// member's roles now, the escalation and last-admin rules, the generation
/// guard and the follow-up.
async fn write_as_member(
    app: &Arc<App>,
    group: &str,
    me: &str,
    space: &SpaceRef,
    writes: Vec<SpaceWrite>,
) -> XResult<()> {
    crate::ratelimit::check_space_write(Some(me), crate::ratelimit::CREATE_POINTS)?;
    let actor = super::group_acting::actor(app, group, me).await?;
    let space = Space::parse(&space.uri())?;
    super::group_acting::space_writes(app, &actor, group, &space, writes).await?;
    Ok(())
}

/// A member to act on, by DID (or a handle here).
async fn did_of(app: &App, who: &str) -> XResult<String> {
    let who = who.trim().trim_start_matches('@');
    if who.starts_with("did:") {
        return match vlatproto::syntax::valid_did(who) {
            true => Ok(who.to_string()),
            false => Err(XrpcError::bad("InvalidRequest", format!("Invalid DID: {who}"))),
        };
    }
    let handle = who.to_ascii_lowercase();
    if !vlatproto::syntax::valid_handle(&handle) {
        return Err(XrpcError::bad("InvalidRequest", format!("Not a handle or DID: {who}")));
    }
    super::identity::resolve_any_handle(app, &handle)
        .await?
        .ok_or_else(|| XrpcError::bad("InvalidRequest", format!("No account has the handle @{handle}")))
}

#[derive(Deserialize)]
struct MemberIn {
    group: String,
    member: String,
    /// None: the roles held now, or the group's default roles for someone
    /// new (approving a join request).
    roles: Option<Vec<String>>,
}

/// vlpds.groups.putMember: writes a membership (changing someone's roles,
/// or admitting them) as the caller.
async fn put_member(State(app): AppState, Auth(creds): Auth, Json(inp): Json<MemberIn>) -> XResult<Json<J>> {
    let me = me(&app, &creds)?;
    let view = group_view(&app, &inp.group).await?;
    let member = did_of(&app, &inp.member).await?;
    let existing = view.membership(&member).await?;
    let roles = match (inp.roles, &existing) {
        (Some(r), _) => r,
        (None, Some(m)) => m.roles.clone(),
        (None, None) => join::default_roles(&view),
    };
    let created_at =
        existing.map(|m| m.created_at).filter(|c| !c.is_empty()).unwrap_or_else(vlatproto::events::now_rfc3339);
    let w = put_write(MEMBERSHIP, &did_to_record_key(&member), json!({"roles": roles, "createdAt": created_at}))?;
    write_as_member(&app, &inp.group, &me, &members_space(&inp.group), vec![w]).await?;
    Ok(Json(json!({"uri": join::membership_uri(&inp.group, &member)})))
}

#[derive(Deserialize)]
struct WhoIn {
    group: String,
    member: String,
}

/// vlpds.groups.removeMember: deletes a membership as the caller.
async fn remove_member(State(app): AppState, Auth(creds): Auth, Json(inp): Json<WhoIn>) -> XResult<Json<J>> {
    let me = me(&app, &creds)?;
    join::require(&app, &inp.group).await?;
    let member = did_of(&app, &inp.member).await?;
    let w = delete_write(MEMBERSHIP, &did_to_record_key(&member));
    write_as_member(&app, &inp.group, &me, &members_space(&inp.group), vec![w]).await?;
    Ok(Json(json!({})))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RoleIn {
    group: String,
    id: String,
    display_name: Option<String>,
    description: Option<String>,
    #[serde(default)]
    default: bool,
    #[serde(default)]
    permissions: Vec<String>,
    #[serde(default)]
    can_assign: Vec<String>,
}

/// vlpds.groups.putRole: creates or replaces a role as the caller.
async fn put_role(State(app): AppState, Auth(creds): Auth, Json(inp): Json<RoleIn>) -> XResult<Json<J>> {
    let me = me(&app, &creds)?;
    join::require(&app, &inp.group).await?;
    if !valid_role_id(&inp.id) || inp.id.len() > 64 {
        return Err(XrpcError::bad("InvalidRequest", "A role ID is 3 to 64 lowercase letters or dashes"));
    }
    let clean = |v: Vec<String>| -> Vec<String> {
        let mut seen = BTreeSet::new();
        v.into_iter().map(|s| s.trim().to_string()).filter(|s| !s.is_empty() && seen.insert(s.clone())).collect()
    };
    let role = Role {
        id: inp.id.clone(),
        display_name: inp.display_name.map(|s| s.trim().to_string()).filter(|s| !s.is_empty()),
        description: inp.description.map(|s| s.trim().to_string()).filter(|s| !s.is_empty()),
        default: inp.default,
        permissions: clean(inp.permissions),
        can_assign: clean(inp.can_assign),
    };
    let w = put_write(ROLE, &role.id, role.to_record())?;
    write_as_member(&app, &inp.group, &me, &members_space(&inp.group), vec![w]).await?;
    Ok(Json(json!({})))
}

#[derive(Deserialize)]
struct RoleIdIn {
    group: String,
    id: String,
}

/// vlpds.groups.deleteRole: deletes a role as the caller.
async fn delete_role(State(app): AppState, Auth(creds): Auth, Json(inp): Json<RoleIdIn>) -> XResult<Json<J>> {
    let me = me(&app, &creds)?;
    join::require(&app, &inp.group).await?;
    let w = delete_write(ROLE, &inp.id);
    write_as_member(&app, &inp.group, &me, &members_space(&inp.group), vec![w]).await?;
    Ok(Json(json!({})))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct UpdateIn {
    group: String,
    display_name: Option<String>,
    /// "" removes it.
    description: Option<String>,
    join_policy: Option<String>,
}

/// vlpds.groups.updateGroup: the group's about (display name,
/// description; its other fields kept) and config (join policy), in one
/// batch as the caller.
async fn update_group(State(app): AppState, Auth(creds): Auth, Json(inp): Json<UpdateIn>) -> XResult<Json<J>> {
    let me = me(&app, &creds)?;
    let view = group_view(&app, &inp.group).await?;
    let meta = meta_space(&inp.group);
    let mut writes = Vec::new();
    if inp.display_name.is_some() || inp.description.is_some() {
        let mut about = about_of(&view).await?;
        if let Some(o) = about.as_object_mut() {
            o.remove("$type");
        }
        if let Some(d) = inp.display_name.as_deref().map(str::trim) {
            if d.is_empty() {
                return Err(XrpcError::bad("InvalidRequest", "A group needs a display name"));
            }
            about["displayName"] = json!(d);
        }
        match inp.description.as_deref().map(str::trim) {
            Some("") => {
                if let Some(o) = about.as_object_mut() {
                    o.remove("description");
                }
            }
            Some(d) => about["description"] = json!(d),
            None => {}
        }
        writes.push(put_write(ABOUT, "self", about)?);
    }
    if let Some(p) = inp.join_policy {
        if !JOIN_POLICIES.contains(&p.as_str()) {
            return Err(XrpcError::bad(
                "InvalidRequest",
                format!("joinPolicy must be one of {}", JOIN_POLICIES.join(", ")),
            ));
        }
        let mut config = view.record_in(&meta, &format!("{CONFIG}/self")).await?.map(|(_, v)| v).unwrap_or(json!({}));
        if let Some(o) = config.as_object_mut() {
            o.remove("$type");
        }
        config["joinPolicy"] = json!(p);
        writes.push(put_write(CONFIG, "self", config)?);
    }
    if writes.is_empty() {
        return Ok(Json(json!({})));
    }
    write_as_member(&app, &inp.group, &me, &meta, writes).await?;
    Ok(Json(json!({})))
}

/// What `me` holds in `group` now (a non-member holds nothing).
async fn held_now(app: &App, group: &str, me: &str) -> XResult<Held> {
    let view = group_view(app, group).await?;
    Ok(view.held(me).await?.unwrap_or_default())
}

#[derive(Deserialize)]
struct ListQ {
    group: String,
    limit: Option<i64>,
    cursor: Option<String>,
}

/// vlpds.groups.listJoinRequests: `org.atgrp.listJoinRequests` as the
/// caller, with handles.
async fn list_join_requests(State(app): AppState, Auth(creds): Auth, Query(q): Query<ListQ>) -> XResult<Json<J>> {
    let me = me(&app, &creds)?;
    let held = held_now(&app, &q.group, &me).await?;
    let limit = super::extract::limit_param(q.limit, 50, 1, 100)?;
    let mut out = join::list_join_requests(&app, &q.group, &held, limit, q.cursor.as_deref()).await?;
    if let Some(reqs) = out["requests"].as_array_mut() {
        let dids: Vec<String> = reqs.iter().map(|r| r["member"].as_str().unwrap_or_default().to_string()).collect();
        for (r, h) in reqs.iter_mut().zip(handles_of(&app, &dids).await) {
            r["handle"] = json!(h);
        }
    }
    Ok(Json(out))
}

/// vlpds.groups.denyJoinRequest: `org.atgrp.denyJoinRequest` as the caller.
async fn deny_join_request(State(app): AppState, Auth(creds): Auth, Json(inp): Json<WhoIn>) -> XResult<Json<J>> {
    let me = me(&app, &creds)?;
    let held = held_now(&app, &inp.group, &me).await?;
    join::deny_join_request(&app, &inp.group, &held, &inp.member).await?;
    Ok(Json(json!({})))
}

pub(super) fn invite_json(group: &str, invitee: &str, rkey: &str, v: &J, now_ms: i64) -> J {
    let live = match v.get("expiresAt") {
        None | Some(J::Null) => true,
        Some(e) => e
            .as_str()
            .and_then(|e| chrono::DateTime::parse_from_rfc3339(e).ok())
            .is_some_and(|t| t.timestamp_millis() > now_ms),
    };
    json!({
        "uri": join::invite_uri(group, invitee, rkey),
        "invitee": invitee,
        "createdAt": v["createdAt"],
        "expiresAt": v["expiresAt"],
        "message": v["message"],
        "live": live,
    })
}

/// vlpds.groups.listInvites: the group's invites (its records in people's
/// inboxes), for a member who may write them.
async fn list_invites(State(app): AppState, Auth(creds): Auth, Query(q): Query<GroupQ>) -> XResult<Json<J>> {
    let me = me(&app, &creds)?;
    let view = group_view(&app, &q.group).await?;
    let held = view.held(&me).await?.unwrap_or_default();
    if !perms::allows(&held.atoms, &space_atom(&join::inbox(&me), "create", INVITE)) {
        return Err(crate::groups::roles_refused());
    }
    // the group's space repos in inboxes: its own rows, wherever the inbox is
    let p = app.partition(&q.group)?;
    let prefix = state::space_did_prefix(state::SPACE_HEAD_FAMILY, &q.group);
    let mut it =
        p.db.scan(prefix.clone()..vlsync_store::keys::prefix_end(&prefix)).await.map_err(XrpcError::from_err)?;
    let mut inboxes = Vec::new();
    while let Some(kv) = it.next().await.map_err(XrpcError::from_err)? {
        let head = crate::space::rows::HeadRow::decode(&kv.value).map_err(XrpcError::from_err)?;
        let uri = state::current_space_uri(&head.uri).into_owned();
        let Some(u) = vlatproto::syntax::parse_space_uri(&uri) else { continue };
        if u.space_type == INBOX_SPACE && u.skey == "self" {
            inboxes.push(u.authority.to_string());
        }
        if inboxes.len() >= LIST_MAX {
            break;
        }
    }
    let now = chrono::Utc::now().timestamp_millis();
    let mut out = Vec::new();
    for invitee in inboxes {
        let invites = view.records_in(&join::inbox(&invitee), INVITE).await?;
        if invites.is_empty() {
            continue;
        }
        let handle = handle_of(&app, &invitee).await;
        for (rkey, v) in invites {
            let mut i = invite_json(&q.group, &invitee, &rkey, &v, now);
            i["handle"] = json!(handle);
            out.push(i);
        }
    }
    out.sort_by(|a, b| b["createdAt"].as_str().cmp(&a["createdAt"].as_str()));
    Ok(Json(json!({"invites": out})))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct InviteIn {
    group: String,
    /// A handle or DID.
    invitee: String,
    message: Option<String>,
    expires_at: Option<String>,
}

/// vlpds.groups.invite: an invite written in the invitee's inbox as the
/// caller (`groups::join::invite`).
async fn invite(State(app): AppState, Auth(creds): Auth, Json(inp): Json<InviteIn>) -> XResult<Json<J>> {
    let me = me(&app, &creds)?;
    let view = group_view(&app, &inp.group).await?;
    let invitee = did_of(&app, &inp.invitee).await?;
    if view.membership(&invitee).await?.is_some() {
        return Err(XrpcError::bad("InvalidRequest", "They are already a member"));
    }
    crate::ratelimit::check_space_write(Some(&me), crate::ratelimit::CREATE_POINTS)?;
    let mut record = json!({});
    if let Some(m) = inp.message.as_deref().map(str::trim).filter(|m| !m.is_empty()) {
        record["message"] = json!(m);
    }
    if let Some(e) = inp.expires_at.as_deref().filter(|e| !e.is_empty()) {
        record["expiresAt"] = json!(e);
    }
    let (uri, cid) = join::invite(&app, &inp.group, Some(&me), &invitee, record).await?;
    Ok(Json(json!({"uri": uri, "cid": cid, "invitee": invitee})))
}

#[derive(Deserialize)]
struct RevokeIn {
    group: String,
    /// The invite's URI.
    uri: String,
}

/// vlpds.groups.revokeInvite: deletes one of the group's invites as the
/// caller.
async fn revoke_invite(State(app): AppState, Auth(creds): Auth, Json(inp): Json<RevokeIn>) -> XResult<Json<J>> {
    let me = me(&app, &creds)?;
    let uri = state::current_space_uri(&inp.uri).into_owned();
    let parsed = vlatproto::syntax::parse_space_uri(&uri)
        .filter(|u| u.space_type == INBOX_SPACE && u.skey == "self")
        .and_then(|u| Some((u.authority, u.record?)));
    let Some((invitee, (author, collection, rkey))) = parsed else {
        return Err(XrpcError::bad("InvalidRequest", "Not an invite's URI"));
    };
    if author != inp.group || collection != INVITE {
        return Err(XrpcError::bad("InvalidRequest", "Not one of this group's invites"));
    }
    crate::ratelimit::check_space_write(Some(&me), crate::ratelimit::DELETE_POINTS)?;
    join::revoke_invite(&app, &inp.group, Some(&me), invitee, rkey).await?;
    Ok(Json(json!({})))
}

/// vlpds.groups.join: `org.atgrp.requestJoin` for the caller, at the
/// group's host, here or elsewhere; admitted, their confirmation is
/// written (`groups_member::join`).
async fn join_group(State(app): AppState, Auth(creds): Auth, Json(inp): Json<RequestJoinIn>) -> XResult<Json<J>> {
    let me = me(&app, &creds)?;
    active_person(&app, &me).await?;
    crate::ratelimit::check_space_write(Some(&me), crate::ratelimit::CREATE_POINTS)?;
    Ok(Json(super::groups_member::join(&app, &me, &inp).await?))
}

/// vlpds.groups.cancelJoinRequest: `org.atgrp.cancelJoinRequest` for the
/// caller, at the group's host.
async fn cancel_join_request(State(app): AppState, Auth(creds): Auth, Json(inp): Json<GroupQ>) -> XResult<Json<J>> {
    let me = me(&app, &creds)?;
    crate::ratelimit::check_space_write(Some(&me), crate::ratelimit::DELETE_POINTS)?;
    super::groups_member::cancel_join_request(&app, &me, &inp.group).await?;
    Ok(Json(json!({})))
}

/// vlpds.groups.leave: `org.atgrp.leaveGroup` for the caller, at the
/// group's host; their confirmation is deleted.
async fn leave_group(State(app): AppState, Auth(creds): Auth, Json(inp): Json<GroupQ>) -> XResult<Json<J>> {
    let me = me(&app, &creds)?;
    crate::ratelimit::check_space_write(Some(&me), crate::ratelimit::DELETE_POINTS)?;
    super::groups_member::leave(&app, &me, &inp.group).await?;
    Ok(Json(json!({})))
}

// --- the group's sessions and app passwords ---

/// The most app passwords a group holds, as the reference group host caps
/// them (and a PDS an account's).
pub const APP_PASSWORDS_AT_MOST: usize = 25;

/// `me` is a member of `group` (live, here): whether their roles configure
/// it (`authManageAdmin`), so they see and end everyone's sessions and app
/// passwords as it, not only their own.
async fn session_standing(app: &App, group: &str, me: &str) -> XResult<bool> {
    let view = group_view(app, group).await?;
    let held = view.held(me).await?.ok_or_else(|| forbidden("Only the group's members sign apps in to it"))?;
    Ok(super::groups_admin::configures(group, &held))
}

fn not_found(message: &str) -> XrpcError {
    XrpcError::bad("NotFound", message)
}

/// The group's live sessions (OAuth, and its app passwords' legacy ones),
/// each with the member it acts for: everyone's, or `only` that member's.
async fn group_sessions(app: &App, group: &str, only: Option<&str>) -> XResult<Vec<J>> {
    let now = crate::oauth::util::now_secs();
    let ms = |t: i64| (t.max(0) as u64) * 1000;
    let mut out = Vec::new();
    for s in crate::oauth::store::list_sessions(app, group).await.map_err(|e| XrpcError::internal(e.description))? {
        let Some(member) = s.member.clone() else { continue };
        if (s.expires_at > 0 && s.expires_at < now) || only.is_some_and(|m| m != member) {
            continue;
        }
        out.push(json!({
            "id": format!("oauth:{}", s.id),
            "kind": "oauth",
            "clientId": s.client_id,
            "scope": s.scope,
            "member": member,
            "signedInAt": ms(s.created_at),
            "refreshedAt": ms(s.updated_at),
            "expiresAt": (s.expires_at > 0).then(|| ms(s.expires_at)),
        }));
    }
    for s in super::server::legacy_sessions(app, group).await? {
        let Some(member) = s["member"].as_str() else { continue };
        if only.is_some_and(|m| m != member) {
            continue;
        }
        out.push(json!({
            "id": s["id"],
            "kind": "appPassword",
            "appPassword": s["appPassword"],
            "member": member,
            "signedInAt": s["signedInAt"],
            "refreshedAt": s["refreshedAt"],
            "expiresAt": s["expiresAt"],
        }));
    }
    out.sort_by_key(|j| std::cmp::Reverse(j["refreshedAt"].as_u64()));
    for s in &mut out {
        let did = s["member"].as_str().unwrap_or_default().to_string();
        s["handle"] = json!(handle_of(app, &did).await);
    }
    Ok(out)
}

/// vlpds.groups.listSessions: the apps signed in to the group, over OAuth
/// or with one of its app passwords: the caller's own, or everyone's for
/// a member who configures it.
async fn list_sessions(State(app): AppState, Auth(creds): Auth, Query(q): Query<GroupQ>) -> XResult<Json<J>> {
    let me = me(&app, &creds)?;
    let all = session_standing(&app, &q.group, &me).await?;
    let sessions = group_sessions(&app, &q.group, (!all).then_some(me.as_str())).await?;
    Ok(Json(json!({"sessions": sessions, "all": all})))
}

#[derive(Deserialize)]
struct SessionIn {
    group: String,
    /// A listSessions `id`.
    id: String,
}

/// vlpds.groups.revokeSession: ends one of the group's sessions, the
/// caller's own or (configuring it) anyone's. An app password's session
/// ends alone; the app password stays.
async fn revoke_session(State(app): AppState, Auth(creds): Auth, Json(inp): Json<SessionIn>) -> XResult<Json<J>> {
    let me = me(&app, &creds)?;
    let all = session_standing(&app, &inp.group, &me).await?;
    let whose = |member: Option<&str>| match member {
        Some(m) if all || m == me => Ok(()),
        Some(_) => Err(forbidden("Only a member who manages the group ends others' sessions")),
        None => Err(not_found("No such session of this group")),
    };
    if let Some(id) = inp.id.strip_prefix("oauth:") {
        let s = crate::oauth::store::get_session(&app, &inp.group, id)
            .await
            .map_err(|e| XrpcError::internal(e.description))?;
        whose(s.as_ref().and_then(|s| s.member.as_deref()))?;
        crate::oauth::store::revoke_session(&app, &inp.group, id)
            .await
            .map_err(|e| XrpcError::internal(e.description))?;
    } else if let Some(family) = inp.id.strip_prefix("legacy:") {
        let found = super::server::legacy_sessions(&app, &inp.group).await?.into_iter().find(|s| s["id"] == inp.id);
        whose(found.as_ref().and_then(|s| s["member"].as_str()))?;
        super::server::revoke_legacy_family(&app, &inp.group, family).await?;
    } else {
        return Err(not_found("No such session of this group"));
    }
    Ok(Json(json!({})))
}

#[derive(Deserialize)]
struct AppPasswordIn {
    group: String,
    name: String,
    #[serde(default)]
    privileged: bool,
    /// OAuth scopes the password's sessions are held to, beside the
    /// member's roles (as `com.atproto.server.createAppPassword`'s).
    scopes: Option<String>,
}

/// vlpds.groups.createAppPassword: an app password for the group, which
/// the caller makes and which acts for them: a session signed in with it
/// (`createSession` with the group's handle) may do what their roles allow
/// at each request, and its scopes, if it has any. It is never full
/// access, and it ends with their membership. The password is in the
/// answer and nowhere else.
async fn create_app_password(
    State(app): AppState,
    Auth(creds): Auth,
    Json(inp): Json<AppPasswordIn>,
) -> XResult<Json<J>> {
    let me = me(&app, &creds)?;
    session_standing(&app, &inp.group, &me).await?;
    let name = inp.name.trim();
    if name.is_empty() || name.chars().count() > 64 || name.contains('\0') {
        return Err(XrpcError::bad("InvalidName", "An app password's name is 1 to 64 characters"));
    }
    let scopes = super::server::app_password_scopes(inp.scopes.as_deref())?;
    let too_many =
        XrpcError::bad("TooManyAppPasswords", format!("A group holds {APP_PASSWORDS_AT_MOST} app passwords at most"));
    let out = super::server::store_app_password(
        &app,
        &inp.group,
        name,
        inp.privileged,
        scopes.as_deref(),
        Some(&me),
        Some((APP_PASSWORDS_AT_MOST, too_many)),
    )
    .await?
    .ok_or_else(|| XrpcError::bad("DuplicateName", "The group has an app password by that name"))?;
    Ok(Json(out))
}

/// vlpds.groups.listAppPasswords: the group's app passwords (never the
/// passwords): the caller's, or everyone's for a member who configures it,
/// each with whom it acts for.
async fn list_app_passwords(State(app): AppState, Auth(creds): Auth, Query(q): Query<GroupQ>) -> XResult<Json<J>> {
    let me = me(&app, &creds)?;
    let all = session_standing(&app, &q.group, &me).await?;
    let mut out = Vec::new();
    for (_, v) in super::server::scan_private(&app, &q.group, "apppass/").await? {
        let Ok(m) = serde_json::from_slice::<J>(&v) else { continue };
        let Some(member) = m["member"].as_str() else { continue };
        if !all && member != me {
            continue;
        }
        let mut p = json!({
            "name": m["name"],
            "member": member,
            "handle": handle_of(&app, member).await,
            "createdAt": m["createdAt"],
            "privileged": m["privileged"].as_bool().unwrap_or(false),
        });
        if let Some(s) = m["scopes"].as_str() {
            p["scopes"] = json!(s);
        }
        out.push(p);
    }
    out.sort_by(|a, b| b["createdAt"].as_str().cmp(&a["createdAt"].as_str()));
    Ok(Json(json!({"passwords": out, "all": all})))
}

#[derive(Deserialize)]
struct AppPasswordNameIn {
    group: String,
    name: String,
}

/// vlpds.groups.revokeAppPassword: revokes one of the group's app
/// passwords, and ends every session signed in with it: the caller's own,
/// or anyone's for a member who configures the group.
async fn revoke_app_password(
    State(app): AppState,
    Auth(creds): Auth,
    Json(inp): Json<AppPasswordNameIn>,
) -> XResult<Json<J>> {
    let me = me(&app, &creds)?;
    let all = session_standing(&app, &inp.group, &me).await?;
    let name = inp.name.trim();
    let meta = super::server::get_json::<J>(&app, &inp.group, &format!("apppass/{name}")).await?;
    let member =
        meta.as_ref().and_then(|m| m["member"].as_str()).ok_or_else(|| not_found("No app password by that name"))?;
    if !all && member != me {
        return Err(forbidden("Only a member who manages the group revokes others' app passwords"));
    }
    super::server::remove_app_password(&app, &inp.group, name).await?;
    Ok(Json(json!({})))
}

// --- the moderation queue, as the member ---

#[derive(Deserialize)]
struct SubjectsIn {
    group: String,
    status: Option<String>,
    /// One tag to filter by.
    tag: Option<String>,
    sort: Option<String>,
    limit: Option<i64>,
    cursor: Option<String>,
}

/// vlpds.groups.querySubjects: `org.atgrp.mod.querySubjects` as the
/// caller (their roles must hold it: `authModerate`).
async fn query_subjects(State(app): AppState, Auth(creds): Auth, Query(q): Query<SubjectsIn>) -> XResult<Json<J>> {
    use crate::groups::moderation as m;
    let me = me(&app, &creds)?;
    let held = held_now(&app, &q.group, &me).await?;
    let page = m::Page { sort: q.sort, limit: super::extract::limit_param(q.limit, 50, 1, 100)?, cursor: q.cursor };
    let sq = m::SubjectsQ { status: q.status.filter(|s| !s.is_empty()), tags: q.tag.into_iter().collect(), page };
    let mut out = m::query_subjects(&app, &q.group, &held, &sq).await?;
    if let Some(subjects) = out["subjects"].as_array_mut() {
        for s in subjects {
            let subject = s["subject"].as_str().unwrap_or_default().to_string();
            if subject.starts_with("did:") {
                s["handle"] = json!(handle_of(&app, &subject).await);
            }
        }
    }
    Ok(Json(out))
}

#[derive(Deserialize)]
struct SubjectHistoryIn {
    group: String,
    subject: String,
    cid: Option<String>,
    sort: Option<String>,
    limit: Option<i64>,
    cursor: Option<String>,
}

/// vlpds.groups.querySubjectHistory: `org.atgrp.mod.querySubjectHistory`
/// as the caller, with who acted's handles.
async fn query_subject_history(
    State(app): AppState,
    Auth(creds): Auth,
    Query(q): Query<SubjectHistoryIn>,
) -> XResult<Json<J>> {
    use crate::groups::moderation as m;
    let me = me(&app, &creds)?;
    let held = held_now(&app, &q.group, &me).await?;
    let page = m::Page { sort: q.sort, limit: super::extract::limit_param(q.limit, 50, 1, 100)?, cursor: q.cursor };
    let mut out = m::query_subject_history(&app, &q.group, &held, &q.subject, q.cid.as_deref(), &page).await?;
    if let Some(events) = out["events"].as_array_mut() {
        for e in events {
            if let Some(by) = e["createdBy"].as_str().map(String::from) {
                e["createdByHandle"] = json!(handle_of(&app, &by).await);
            }
        }
    }
    Ok(Json(out))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct UpdateSubjectIn {
    group: String,
    #[serde(flatten)]
    update: J,
}

/// vlpds.groups.updateSubject: `org.atgrp.mod.updateSubject` as the
/// caller: resolve or reopen, a note, tags.
async fn update_subject(State(app): AppState, Auth(creds): Auth, Json(inp): Json<UpdateSubjectIn>) -> XResult<Json<J>> {
    use crate::groups::moderation as m;
    let me = me(&app, &creds)?;
    let input = inp.update;
    crate::lexicon::validate_input(m::UPDATE_SUBJECT, &input).map_err(|e| XrpcError::bad("InvalidRequest", e))?;
    let update: m::UpdateIn =
        serde_json::from_value(input).map_err(|e| XrpcError::bad("InvalidRequest", e.to_string()))?;
    crate::ratelimit::check_space_write(Some(&me), crate::ratelimit::UPDATE_POINTS)?;
    let held = held_now(&app, &inp.group, &me).await?;
    Ok(Json(m::update_subject(&app, &inp.group, &me, &held, &update).await?))
}

// --- the caller's inbox ---

fn hint_routing(invitee: &str) -> String {
    format!("_invites:{invitee}")
}

const HINT: &str = "g:";

/// Drops the hint that `group` (here) invited `invitee`.
pub(super) async fn forget_invite_hint(app: &App, invitee: &str, group: &str) {
    let r = hint_routing(invitee);
    let _ = app.put_private(&r, vec![super::server::pmut(&r, &format!("{HINT}{group}"), None)]).await;
}

/// Remembers that `group` wrote an invite in `invitee`'s inbox, so the
/// invitee's account page finds it. A hint only: logged, never failed.
pub async fn note_invite(app: &App, group: &str, invitee: &str) {
    let r = hint_routing(invitee);
    let name = format!("{HINT}{group}");
    let v = json!({"at": vlatproto::events::now_rfc3339()});
    let m = super::server::pmut(&r, &name, Some(super::server::to_json_bytes(&v)));
    if let Err(e) = app.put_private(&r, vec![m]).await {
        tracing::warn!(group, invitee, "noting an invite for the invitee's inbox: {}", e.message);
    }
}

/// The groups that may have invites in `me`'s inbox: the hints, and the
/// writers of the inbox when it is here.
async fn invite_candidates(app: &App, me: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let hints = super::internal::scan_private_anywhere(app, &hint_routing(me), HINT).await.unwrap_or_default();
    out.extend(hints.into_iter().filter_map(|(n, _)| n.strip_prefix(HINT).map(String::from)));
    if let Some(p) = app.partitions.for_key(me) {
        let sid = state::space_id(&join::inbox(me).uri());
        let prefix = state::space_prefix(state::SPACE_WRITER_FAMILY, me, &sid);
        if let Ok(mut it) = p.db.scan(prefix.clone()..vlsync_store::keys::prefix_end(&prefix)).await {
            while let Ok(Some(kv)) = it.next().await {
                if let Ok(did) = std::str::from_utf8(&kv.key[prefix.len()..]) {
                    out.insert(did.to_string());
                }
                if out.len() >= LIST_MAX {
                    break;
                }
            }
        }
    }
    out
}

/// vlpds.groups.listMyInvites: the caller's inbox (whether it exists), the
/// live invites in it from groups here and elsewhere that they aren't in
/// (not from groups they blocked, nor those they ignored; the newest
/// [`super::groups_member::INVITES_PER_GROUP`] of each group's), and the
/// groups they blocked.
async fn list_my_invites(State(app): AppState, Auth(creds): Auth) -> XResult<Json<J>> {
    let me = me(&app, &creds)?;
    let inbox = Space::parse(&join::inbox(&me).uri())?;
    let exists = super::space_policy::space_row_opt(&app, &inbox).await?.is_some_and(|r| r.live());
    let now = chrono::Utc::now().timestamp_millis();
    let blocked = super::groups_member::blocked(&app, &me).await;
    let mut out = Vec::new();
    let mut elsewhere = Vec::new();
    for group in invite_candidates(&app, &me).await {
        if blocked.contains(&group) {
            continue;
        }
        if !super::groups_member::here(&app, &group).await {
            elsewhere.push(group);
            continue;
        }
        let Ok(Some(acct)) = super::server::account_if_exists(&app, &group).await else { continue };
        if acct.status.is_some() {
            continue;
        }
        let Ok(view) = GroupView::load(&app, &group).await else { continue };
        let invites = view.records_in(&join::inbox(&me), INVITE).await?;
        let mut live: Vec<J> = invites
            .iter()
            .map(|(rkey, v)| invite_json(&group, &me, rkey, v, now))
            .filter(|i| i["live"] == json!(true))
            .collect();
        if live.is_empty() {
            forget_invite_hint(&app, &me, &group).await;
            continue;
        }
        if view.membership(&me).await?.is_some() {
            continue;
        }
        let ignored = super::groups_member::ignored(&app, &me, &group).await;
        live.retain(|i| !ignored.contains(i["uri"].as_str().unwrap_or_default()));
        live.sort_by(|a, b| b["createdAt"].as_str().cmp(&a["createdAt"].as_str()));
        live.truncate(super::groups_member::INVITES_PER_GROUP);
        let about = about_of(&view).await?;
        for mut i in live {
            i["group"] = json!({
                "did": group,
                "handle": acct.handle,
                "displayName": about["displayName"].as_str().unwrap_or(&acct.handle),
                "description": about["description"],
            });
            out.push(i);
        }
    }
    out.extend(super::groups_member::remote_invites(&app, &me, elsewhere, now).await);
    out.sort_by(|a, b| b["createdAt"].as_str().cmp(&a["createdAt"].as_str()));
    let blocked = super::groups_member::blocked_list(&app, &me).await;
    Ok(Json(json!({"inbox": {"space": inbox.uri, "exists": exists}, "invites": out, "blocked": blocked})))
}

/// vlpds.groups.createInbox: the caller's `org.atgrp.inbox/self`, a
/// memberspace anyone may write in (groups write their invites there and
/// read only their own), as `com.atproto.space.createSpace` makes one.
async fn create_inbox(State(app): AppState, Auth(creds): Auth) -> XResult<Json<J>> {
    let me = me(&app, &creds)?;
    active_person(&app, &me).await?;
    let space = Space::parse(&join::inbox(&me).uri())?;
    if super::space_policy::space_row_opt(&app, &space).await?.is_some_and(|r| r.live()) {
        return Ok(Json(json!({"space": space.uri})));
    }
    let policy = crate::space::rows::Policy::from_lex(&json!({
        "$type": "com.atproto.memberspace.policy",
        "publicWrite": true,
    }))
    .map_err(|_| XrpcError::internal("the inbox's policy"))?;
    super::space_policy::create_own_space(&app, &me, &space, policy).await?;
    Ok(Json(json!({"space": space.uri})))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_did_documents_claimed_handle() {
        let doc = json!({"alsoKnownAs": ["https://x.example", "at://Immber.Bsky.Social", "at://other.example"]});
        assert_eq!(claimed_handle(&doc).as_deref(), Some("immber.bsky.social"));
        assert_eq!(claimed_handle(&json!({"alsoKnownAs": ["at://not a handle"]})), None);
        assert_eq!(claimed_handle(&json!({"alsoKnownAs": []})), None);
        assert_eq!(claimed_handle(&json!({})), None);
    }

    #[test]
    fn the_permission_sets_are_bundled() {
        let sets = permission_sets();
        assert_eq!(sets.len(), PERMISSION_SETS.len());
        for s in &sets {
            assert!(s["id"].as_str().unwrap().starts_with("include:org.atgrp.auth"), "{s}");
            assert!(s["title"].is_string() && s["detail"].is_string(), "{s}");
        }
    }

    #[test]
    fn invites_read_live_until_they_expire() {
        let now = 1_790_000_000_000;
        let open = invite_json("did:plc:g", "did:plc:b", "3jzfcijpj2z2a", &json!({"createdAt": "x"}), now);
        assert_eq!(open["live"], true);
        assert_eq!(open["uri"], "at:space/did:plc:b/org.atgrp.inbox/self/did:plc:g/org.atgrp.invite/3jzfcijpj2z2a");
        let past = json!({"createdAt": "x", "expiresAt": "2025-10-01T00:00:00.000Z"});
        assert_eq!(invite_json("did:plc:g", "did:plc:b", "k", &past, now)["live"], false);
        let bad = json!({"createdAt": "x", "expiresAt": 7});
        assert_eq!(invite_json("did:plc:g", "did:plc:b", "k", &bad, now)["live"], false);
    }

    #[test]
    fn managing_is_any_ability() {
        assert!(!can_manage(&json!({"members": false, "assign": []})));
        assert!(can_manage(&json!({"requests": true})));
    }
}
