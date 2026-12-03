//! Acting as a group (`--groups`, src/groups): the member a group's OAuth
//! session acts for, their writes as the group, and what follows a change
//! to the group.
//!
//! - A group session names a member ([`actor`], built per request): what
//!   the member's roles hold now limits every `allows_*` of the session.
//! - A write as the group ([`space_writes`], [`create_space`],
//!   [`update_space`], [`delete_space`]) re-reads the group's records from
//!   one snapshot, runs the pure checks of `groups::check` with the
//!   member's roles at that snapshot, and submits under the group's
//!   generation (`GroupGuard`), retrying on a fresh snapshot while the
//!   generation moved ([`with_group_retry`]). So each decision holds for
//!   the state it commits on.
//! - [`follow`] brings what derives from the group's records in step after
//!   a generation-moving write, and for every group at startup: writers who
//!   lost `write` leave each space's writer set, the space index
//!   (`org.atgrp.space` in the members space) lists the spaces that aren't
//!   unlisted, credentials issued to people who lost `read` are revoked
//!   (here, and at the hosts of the space's writers elsewhere, by
//!   `notifyCredentialsRevoked`), former members' app passwords and
//!   sessions as the group end, and each member's index of their groups
//!   (for the OAuth chooser) holds the group. Idempotent.
//! - A group's session speaks as the group elsewhere (getServiceAuth,
//!   `atproto-proxy`) only for a member who may do anything as it
//!   ([`may_speak_as_group`]).
//!
//! Storage (private rows): `_groups:{member}` / `g:{group}` (a member's
//! groups, a hint checked against the membership at each use), and under
//! the group `grpcred/{exp}/{jti}` (`{space, user}`: a space credential
//! issued to a member, until it expires or is revoked).

use std::collections::{BTreeMap, HashMap};

use super::space::{submit_space_guarded, with_group_retry, Space, GROUP_CHANGED};
use super::*;
use crate::groups::check::{self, Action, Batch};
use crate::groups::model::{GroupPolicy, SpaceRef, INBOX_SPACE, INVITE, MEMBERS_SPACE, SPACE_ENTRY};
use crate::groups::perms::{self, Access, Atom, Bundled, Narrowed};
use crate::groups::view::{members_space, GroupView};
use crate::groups::{check_error, policy_error, roles_refused, GroupActor};
use crate::oauth::scopes::SpaceAccess;
use crate::space::repo::{GroupGuard, SpaceAck, SpaceOp, SpaceWrite};
use crate::space::rows::{Policy, SpaceRow};

type XResult<T> = Result<T, XrpcError>;

fn space_ref(space: &Space) -> SpaceRef {
    SpaceRef::new(&space.authority, &space.space_type, &space.skey)
}

fn now_ms() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

// --- who acts ---

/// The member `member` acting for `group`, as the group's records stand
/// now. One who is no longer a member holds nothing.
pub(super) async fn actor(app: &App, group: &str, member: &str) -> XResult<GroupActor> {
    let view = GroupView::load(app, group).await?;
    let held = view.held(member).await?.unwrap_or_default();
    Ok(GroupActor { member: member.into(), held, gen: view.gen })
}

/// `scope` cut down to what `member` holds in `group` now (None: not a
/// member).
pub(super) async fn narrowed(app: &App, group: &str, member: &str, scope: &str) -> XResult<Option<Narrowed>> {
    let view = GroupView::load(app, group).await?;
    Ok(view.held(member).await?.map(|h| perms::narrow(group, &h.atoms, scope, &Bundled)))
}

/// A group hosted here that may be signed in to: active, not taken down.
pub(super) async fn active_group(app: &App, did: &str) -> XResult<bool> {
    match super::server::account_if_exists(app, did).await? {
        Some(a) => Ok(crate::groups::is_group(&a) && a.status.is_none() && !super::server::is_takendown_account(&a)),
        None => Ok(false),
    }
}

/// Whether `member` may act for `group`: groups on, the group active,
/// `member` holding a membership in it, and (`epoch`, a member hosted
/// here) their credential epoch the approving login's, so a password
/// change or signing out everywhere ends their group sessions too.
pub(super) async fn member_holds(app: &App, group: &str, member: &str, epoch: &str) -> XResult<bool> {
    if !app.config.groups || !active_group(app, group).await? {
        return Ok(false);
    }
    if GroupView::load(app, group).await?.membership(member).await?.is_none() {
        return Ok(false);
    }
    if epoch.is_empty() {
        return Ok(true);
    }
    Ok(crate::xrpc::auth_epoch(app, member).await? == epoch)
}

/// The member a group's app password acts for, at this request (its
/// sessions are the group's only legacy ones): groups on, the group
/// switched on, `member` still a member. Else the session is over.
pub(super) async fn app_password_actor(app: &App, group: &str, member: &str) -> XResult<GroupActor> {
    let revoked = || super::server::expired_token("Token has been revoked");
    if !app.config.groups {
        return Err(revoked());
    }
    let acct = super::server::account_if_exists(app, group).await?.ok_or_else(revoked)?;
    if !crate::groups::is_group(&acct) {
        return Err(revoked());
    }
    if let Some(st) = acct.status.as_deref() {
        return Err(super::inactive_account_error(st));
    }
    let view = GroupView::load(app, group).await?;
    if view.membership(member).await?.is_none() {
        return Err(revoked());
    }
    let held = view.held(member).await?.unwrap_or_default();
    Ok(GroupActor { member: member.into(), held, gen: view.gen })
}

/// Whether a group's session may speak as the group to another service:
/// `getServiceAuth` for `lxm` (`*`: a token for any method) at `aud`, or
/// `atproto-proxy` of `lxm` to `aud` (the reference group host's
/// `may_call`). The session's scope must hold the call, and its member's
/// roles now must let them do anything as the group: the whole repo
/// (`repo:*`), the reference's `may_issue`. Decided here, ahead of the
/// roles' `allows`: the host can't see what another service does with
/// the group's name, so no narrower grant (an `org.atgrp.*` method's own,
/// say) stands in for it. Any other session: nothing to check here.
pub(super) fn may_speak_as_group(creds: &Credentials, lxm: &str, aud: &str) -> XResult<()> {
    let Some(actor) = creds.group() else { return Ok(()) };
    creds.need_rpc_scope(lxm, aud)?;
    match perms::holds_whole_repo(&actor.held.atoms) {
        true => Ok(()),
        false => Err(XrpcError {
            status: axum::http::StatusCode::FORBIDDEN,
            error: "Forbidden".into(),
            message: "Only a member whose roles may do anything as the group (repo:*) may call other services as it"
                .into(),
        }),
    }
}

// --- a member's groups (the chooser's index) ---

fn index_routing(member: &str) -> String {
    format!("_groups:{member}")
}

const INDEX: &str = "g:";

async fn index_add(app: &App, member: &str, group: &str) -> XResult<()> {
    let r = index_routing(member);
    let name = format!("{INDEX}{group}");
    if app.get_private(&r, &name).await?.is_some() {
        return Ok(());
    }
    let v = json!({"at": vlatproto::events::now_rfc3339()});
    app.put_private(&r, vec![super::server::pmut(&r, &name, Some(super::server::to_json_bytes(&v)))]).await
}

pub(super) async fn index_remove(app: &App, member: &str, group: &str) -> XResult<()> {
    let r = index_routing(member);
    app.put_private(&r, vec![super::server::pmut(&r, &format!("{INDEX}{group}"), None)]).await
}

/// (did, handle) of the active groups hosted here that `member` belongs to
/// now, by handle. An index row whose membership is gone is dropped.
pub(super) async fn groups_of(app: &App, member: &str) -> Vec<(String, String)> {
    if !app.config.groups {
        return Vec::new();
    }
    let rows = super::internal::scan_private_anywhere(app, &index_routing(member), INDEX).await.unwrap_or_default();
    let mut out = Vec::new();
    for (name, _) in rows {
        let Some(group) = name.strip_prefix(INDEX) else { continue };
        let acct = match super::server::account_if_exists(app, group).await {
            Ok(Some(a)) => a,
            // the group was deleted
            Ok(None) => {
                let _ = index_remove(app, member, group).await;
                continue;
            }
            Err(_) => continue,
        };
        if !crate::groups::is_group(&acct) || acct.status.is_some() {
            continue;
        }
        // the group's records are read where its shard is open
        let Ok(view) = GroupView::load(app, group).await else { continue };
        match view.membership(member).await {
            Ok(Some(_)) => out.push((acct.did.clone(), acct.handle.clone())),
            Ok(None) => {
                let _ = index_remove(app, member, group).await;
            }
            Err(_) => {}
        }
    }
    out.sort_by(|a, b| a.1.cmp(&b.1));
    out
}

// --- writes as the group ---

fn record_json(bytes: &Bytes) -> XResult<serde_json::Value> {
    Ok(Value::decode(bytes).map_err(XrpcError::from_err)?.to_json())
}

/// A space record write batch (createRecord, putRecord, deleteRecord,
/// applyWrites) by `actor`'s group in `space`: placement, roles, the
/// escalation rules and the last-admin rule (`groups::check::Batch`, one
/// batch, judged by the member's roles before it), then submitted under
/// the generation it was checked at. A write to the group's members space
/// moves the generation and is followed up.
pub(super) async fn space_writes(
    app: &Arc<App>,
    actor: &GroupActor,
    group: &str,
    space: &Space,
    writes: Vec<SpaceWrite>,
) -> XResult<SpaceAck> {
    let sref = space_ref(space);
    let own = space.authority == group;
    let bump = own && space.space_type == MEMBERS_SPACE;
    let mut values = Vec::with_capacity(writes.len());
    for w in &writes {
        values.push(match w {
            SpaceWrite::Create { bytes, .. } | SpaceWrite::Update { bytes, .. } => Some(record_json(bytes)?),
            SpaceWrite::Delete { .. } => None,
        });
    }
    let ack = with_group_retry(|| async {
        let view = GroupView::load(app, group).await?;
        let held = view.held(&actor.member).await?.ok_or_else(roles_refused)?;
        let memberships = if own { view.memberships().await? } else { BTreeMap::new() };
        let mut stored = Vec::with_capacity(writes.len());
        for w in &writes {
            let (collection, rkey) = write_path(w);
            stored.push(view.record(&sref, &format!("{collection}/{rkey}")).await?);
        }
        // the batch (and its lexicons) is not Send: judged with no await
        let judge = || -> XResult<crate::groups::check::Effects> {
            let mut batch = Batch::new(group, &sref, Some(&held), view.roles.clone(), memberships, &Bundled, now_ms());
            for ((w, value), stored) in writes.iter().zip(&values).zip(stored) {
                let (collection, rkey) = write_path(w);
                let action = match w {
                    SpaceWrite::Create { .. } => Action::Create,
                    SpaceWrite::Update { must_exist: true, .. } => Action::Update,
                    // putRecord: a create or an update by what the path holds
                    SpaceWrite::Update { .. } if stored.is_some() => Action::Update,
                    SpaceWrite::Update { .. } => Action::Create,
                    SpaceWrite::Delete { .. } => Action::Delete,
                };
                batch.write(action, collection, rkey, stored.as_ref(), value.as_ref()).map_err(check_error)?;
            }
            batch.finish().map_err(check_error)
        };
        let effects = judge()?;
        let guard = GroupGuard { expect: view.gen, bump };
        let ack = submit_space_guarded(app, group, space, SpaceOp::Write { writes: writes.clone() }, guard).await?;
        Ok((ack, effects))
    })
    .await?;
    let (ack, effects) = ack;
    // join requests answered by a membership, invites spent by a join or a
    // removal
    crate::groups::join::follow_up(app, group, &effects).await;
    // labels written or deleted, memberships a member deleted (ejections)
    crate::groups::moderation::record_effects(app, group, Some(&actor.member), &effects).await;
    if space.space_type == INBOX_SPACE
        && !own
        && writes.iter().any(|w| !matches!(w, SpaceWrite::Delete { .. }) && write_path(w).0 == INVITE)
    {
        // an invite: the invitee's account page finds it by this
        super::groups_account::note_invite(app, group, &space.authority).await;
    }
    if bump {
        follow_now(app, group).await;
    }
    Ok(ack)
}

fn write_path(w: &SpaceWrite) -> (&str, &str) {
    match w {
        SpaceWrite::Create { collection, rkey, .. }
        | SpaceWrite::Update { collection, rkey, .. }
        | SpaceWrite::Delete { collection, rkey, .. } => (collection, rkey),
    }
}

/// The member's roles at `view` must still allow `access` in `space` (the
/// request's check was made on an earlier snapshot).
async fn still_allowed(view: &GroupView, actor: &GroupActor, space: &Space, access: SpaceAccess<'_>) -> XResult<()> {
    let held = view.held(&actor.member).await?.ok_or_else(roles_refused)?;
    match perms::allows(&held.atoms, &Atom::space(&space.target(), access)) {
        true => Ok(()),
        false => Err(roles_refused()),
    }
}

/// createSpace as the group: never its meta or members space (they come
/// with it) or an inbox; only under `org.atgrp.policy`, naming roles it has.
pub(super) async fn create_space(app: &Arc<App>, actor: &GroupActor, space: &Space, policy: &J) -> XResult<()> {
    let group = space.authority.as_str();
    let sref = space_ref(space);
    with_group_retry(|| async {
        let view = GroupView::load(app, group).await?;
        still_allowed(&view, actor, space, SpaceAccess::Manage("create")).await?;
        let existing = super::space_policy::space_row_opt(app, space).await?;
        check::check_space_create(&sref, existing.as_ref().is_some_and(|r| r.live())).map_err(check_error)?;
        let policy = GroupPolicy::from_lex(policy, &view.roles).map_err(policy_error)?;
        if existing.as_ref().is_none_or(|r| !r.live()) {
            crate::ratelimit::check(&[&crate::ratelimit::SPACE_CREATE], group, 1)?;
            let (cap, _) = super::space::spaces(app)?.account_caps();
            if super::space_policy::live_spaces(app, group, cap).await? >= cap {
                return Err(XrpcError::bad(
                    "InvalidRequest",
                    format!("this account governs {cap} spaces; delete one first"),
                ));
            }
        }
        if existing.is_some_and(|r| !r.live()) {
            super::space_policy::delete_space_rows(app, space).await?;
        }
        let row = SpaceRow {
            uri: space.uri.clone(),
            policy: Policy::Group(policy),
            created_at: vlatproto::events::now_rfc3339(),
            deleted_at: None,
        };
        let guard = GroupGuard { expect: view.gen, bump: true };
        submit_space_guarded(app, group, space, SpaceOp::CreateSpace { row }, guard).await
    })
    .await?;
    follow_now(app, group).await;
    Ok(())
}

/// updateSpace as the group (vivarium `assertPolicyChange`): a grant
/// changes only for a role the member may assign, and grows only by what
/// they hold. The members space's policy is fixed.
pub(super) async fn update_space(app: &Arc<App>, actor: &GroupActor, space: &Space, policy: &J) -> XResult<()> {
    let group = space.authority.as_str();
    let sref = space_ref(space);
    if sref.space_type == MEMBERS_SPACE {
        return Err(XrpcError::bad("InvalidRequest", "The members space's policy is fixed"));
    }
    with_group_retry(|| async {
        let view = GroupView::load(app, group).await?;
        still_allowed(&view, actor, space, SpaceAccess::Manage("update")).await?;
        let held = view.held(&actor.member).await?.ok_or_else(roles_refused)?;
        let row = super::space_policy::live_space(app, space).await?;
        let Policy::Group(was) = &row.policy else {
            return Err(XrpcError::internal("a group's space without org.atgrp.policy"));
        };
        let now = GroupPolicy::from_lex(policy, &view.roles).map_err(policy_error)?;
        let roles = view.membership(&actor.member).await?.map(|m| m.roles).unwrap_or_default();
        check::check_policy_change(&held, &sref, was, &now, &roles, &view.roles, &Bundled).map_err(check_error)?;
        let guard = GroupGuard { expect: view.gen, bump: true };
        submit_space_guarded(app, group, space, SpaceOp::UpdateSpace { policy: Policy::Group(now) }, guard).await
    })
    .await?;
    follow_now(app, group).await;
    Ok(())
}

/// deleteSpace as the group: never its meta or members space. The caller
/// sweeps the space's rows and tells its registrations, then [`follow_now`].
pub(super) async fn delete_space(app: &Arc<App>, actor: &GroupActor, space: &Space) -> XResult<SpaceAck> {
    let group = space.authority.as_str();
    check::check_space_delete(&space_ref(space)).map_err(check_error)?;
    with_group_retry(|| async {
        let view = GroupView::load(app, group).await?;
        still_allowed(&view, actor, space, SpaceAccess::Manage("delete")).await?;
        let op = SpaceOp::DeleteSpace { deleted_at: vlatproto::events::now_rfc3339() };
        submit_space_guarded(app, group, space, op, GroupGuard { expect: view.gen, bump: true }).await
    })
    .await
}

/// A record written in a group's public repo by its session (vivarium
/// `assertRepoWrite`): `org.atgrp.*` records belong in spaces, but the
/// declaration.
pub(super) fn check_repo_write(creds: &Credentials, collection: &str, rkey: &str) -> XResult<()> {
    let Some(did) = creds.group().and(creds.did()) else { return Ok(()) };
    let place = check::Place::Repo;
    check::check_placement(did, place, collection, rkey, Action::Create, None, false, now_ms()).map_err(check_error)
}

// --- credentials issued to members ---

const CRED: &str = "grpcred/";

/// Remembers a space credential issued to `user` in one of `group`'s
/// spaces, so that losing `read` there revokes it.
pub(super) async fn issued(app: &App, group: &str, space: &str, user: &str, jti: &str, exp: i64) -> XResult<()> {
    let name = format!("{CRED}{exp:016x}/{jti}");
    let v = json!({"space": space, "user": user});
    app.put_private(group, vec![super::server::pmut(group, &name, Some(super::server::to_json_bytes(&v)))]).await
}

/// Revokes the live credentials issued to people who can't read their
/// space now (the space gone, or their roles changed), and forgets the
/// expired ones.
async fn revoke_lost(app: &Arc<App>, view: &GroupView, memberships: &BTreeMap<String, Vec<String>>) -> XResult<()> {
    let group = view.did.as_str();
    let now = vlatproto::tid::now_micros() as i64 / 1_000_000;
    let mut drop = Vec::new();
    let mut lost: HashMap<String, Vec<String>> = HashMap::new();
    for (name, v) in super::server::scan_private(app, group, CRED).await? {
        let rest = &name[CRED.len()..];
        let (exp, jti) = rest.split_once('/').unwrap_or((rest, ""));
        let exp = i64::from_str_radix(exp, 16).unwrap_or(0);
        if exp <= now || jti.is_empty() {
            drop.push(name);
            continue;
        }
        let v: J = serde_json::from_slice(&v).unwrap_or(J::Null);
        let (Some(space), Some(user)) = (v["space"].as_str(), v["user"].as_str()) else {
            drop.push(name);
            continue;
        };
        let readable = vlatproto::syntax::parse_space_uri(space)
            .and_then(|u| view.policy(&SpaceRef::new(u.authority, u.space_type, u.skey)).cloned())
            .is_some_and(|policy| {
                let roles = memberships.get(user).cloned().unwrap_or_default();
                perms::space_access(group, &policy, Some(user), &roles, &view.roles, Access::Read)
            });
        if !readable {
            lost.entry(space.to_string()).or_default().push(jti.to_string());
            drop.push(name);
        }
    }
    if !lost.is_empty() {
        tell_writers_revoked(app, view, &lost).await;
    }
    if let Some(sp) = &app.spaces {
        for (space, jtis) in &lost {
            for chunk in jtis.chunks(100) {
                match sp.revoke(&app.store, space, group, chunk, true).await {
                    Ok(Ok(wrote)) => {
                        if wrote {
                            super::space::nudge_revocation_peers(app, None).await;
                        }
                    }
                    Ok(Err(_)) | Err(_) => {
                        // blocked here by Spaces::revoke: the peers too
                        super::space::nudge_revocation_peers(app, Some(space)).await;
                    }
                }
            }
        }
    }
    if !drop.is_empty() {
        let muts = drop.iter().map(|n| super::server::pmut(group, n, None)).collect();
        app.put_private(group, muts).await?;
    }
    Ok(())
}

/// The method a space's authority revokes credentials with at a repo host
/// (proposal 0016 "Revocation"; the reference group host's
/// `revoke_issued`).
const NOTIFY_REVOKED: &str = "com.atproto.space.notifyCredentialsRevoked";

const NOTIFY_REVOKED_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// Tells the host of each writer elsewhere in the spaces of `lost` (space
/// URI to the `jti`s revoked there) that those credentials are revoked, by
/// `notifyCredentialsRevoked` with the group's service auth addressed to
/// the writer, as the reference group host does: a holder reads the
/// members' repos at their own PDSes, which this server's revocation list
/// doesn't reach. Best effort and in the background (a host that misses it
/// refuses the credential when it lapses, within the hour). Writers on this
/// server or cluster read the revocation list directly.
async fn tell_writers_revoked(app: &Arc<App>, view: &GroupView, lost: &HashMap<String, Vec<String>>) {
    let group = view.did.clone();
    for (space, jtis) in lost {
        let Some(u) = vlatproto::syntax::parse_space_uri(space) else { continue };
        let writers = match view.writers(&SpaceRef::new(u.authority, u.space_type, u.skey)).await {
            Ok(w) => w,
            Err(e) => {
                tracing::warn!(group = %group, "revocation: a space's writers unread: {}", e.message);
                continue;
            }
        };
        for writer in writers {
            if super::space::authority_hosted(app, &writer).await.unwrap_or(true) {
                continue;
            }
            for chunk in jtis.chunks(100) {
                let (app, group, space, writer, jtis) =
                    (app.clone(), group.clone(), space.clone(), writer.clone(), chunk.to_vec());
                tokio::spawn(async move {
                    if let Err(e) = notify_revoked(&app, &group, &writer, &space, &jtis).await {
                        // not the space or the writer: the logs name no one's spaces (privacy.md)
                        tracing::warn!(group = %group, "notifyCredentialsRevoked failed: {e}");
                    }
                });
            }
        }
    }
}

/// One `notifyCredentialsRevoked` to `writer`'s PDS, as the group.
async fn notify_revoked(app: &App, group: &str, writer: &str, space: &str, jtis: &[String]) -> Result<(), String> {
    let (key, _) = super::proxy::account_key_status(app, group).await.map_err(|e| e.message)?;
    let doc = app.did_resolver.resolve(writer).await.map_err(|e| format!("a writer's DID didn't resolve: {e:?}"))?;
    let endpoint = vlatproto::did_resolver::service_endpoint(&doc, "atproto_pds")
        .ok_or_else(|| "a writer's DID document names no PDS".to_string())?;
    let jwt = crate::auth::service_auth_jwt(&key, group, writer, Some(NOTIFY_REVOKED), 60)
        .map_err(|e| format!("service auth: {e}"))?;
    let url = format!("{}/xrpc/{NOTIFY_REVOKED}", endpoint.trim_end_matches('/'));
    let req = vlatproto::http::guarded(app.config.dev_mode)
        .request(reqwest::Method::POST, &url)
        .map_err(|e| format!("{url}: {e}"))?;
    let body = json!({"space": space, "credentials": jtis});
    let sent = req.bearer_auth(jwt).timeout(NOTIFY_REVOKED_TIMEOUT).json(&body).send().await;
    match sent {
        Ok(r) if r.status().is_success() => Ok(()),
        Ok(r) => Err(format!("{} from {url}", crate::space::host::describe_response(r).await)),
        Err(e) => Err(crate::space::host::http_error(&url, e)),
    }
}

// --- former members' sessions ---

/// Ends what former members signed in as the group: their app passwords
/// for it, with every session signed in with one, and their OAuth
/// sessions. Their roles already refuse each request (a former member
/// holds nothing); this ends the sessions themselves, as the reference
/// group host does when someone leaves or is put out.
async fn end_former_members(app: &Arc<App>, group: &str, memberships: &BTreeMap<String, Vec<String>>) -> XResult<()> {
    for (_, v) in super::server::scan_private(app, group, "apppass/").await? {
        let meta: J = serde_json::from_slice(&v).unwrap_or(J::Null);
        let (Some(name), Some(member)) = (meta["name"].as_str(), meta["member"].as_str()) else { continue };
        if !memberships.contains_key(member) {
            super::server::remove_app_password(app, group, name).await?;
        }
    }
    let oauth = |e: crate::oauth::OAuthError| XrpcError::internal(e.description);
    for s in crate::oauth::store::list_sessions(app, group).await.map_err(oauth)? {
        if s.member.as_ref().is_some_and(|m| !memberships.contains_key(m)) {
            crate::oauth::store::delete_session(app, group, &s.id).await.map_err(oauth)?;
        }
    }
    Ok(())
}

// --- following a change ---

/// One follow-up of a group at a time (on this node, which owns its shard).
async fn follow_lock(group: &str) -> tokio::sync::OwnedMutexGuard<()> {
    static LOCKS: std::sync::LazyLock<parking_lot::Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>> =
        std::sync::LazyLock::new(Default::default);
    let m = {
        let mut locks = LOCKS.lock();
        if locks.len() > 10_000 {
            locks.retain(|_, m| Arc::strong_count(m) > 1);
        }
        locks.entry(group.to_string()).or_default().clone()
    };
    m.lock_owned().await
}

/// [`follow`] after a write, logged rather than failed: the write is done,
/// and the next change (or the startup sweep) follows up again. Spawned, so
/// a client that goes away doesn't cut it short, and waited for, so the
/// answer comes once the group is in step.
pub(super) async fn follow_now(app: &Arc<App>, group: &str) {
    let (app, group) = (app.clone(), group.to_string());
    let task = tokio::spawn(async move {
        if let Err(e) = follow(&app, &group).await {
            tracing::warn!(group = %group, "group follow-up failed (retried at the next change or start): {}", e.message);
        }
    });
    let _ = task.await;
}

/// Brings what derives from `group`'s records in step with them: writer
/// sets, the space index, members' credentials and their groups index.
/// Idempotent; each step's writes are guarded by the generation it read.
pub(super) async fn follow(app: &Arc<App>, group: &str) -> XResult<()> {
    let _one = follow_lock(group).await;
    for _ in 0..5 {
        match follow_once(app, group).await {
            Err(e) if e.error == GROUP_CHANGED => continue,
            r => return r,
        }
    }
    Err(XrpcError::unavailable("Unavailable", "the group kept changing during its follow-up"))
}

async fn follow_once(app: &Arc<App>, group: &str) -> XResult<()> {
    let view = GroupView::load(app, group).await?;
    let memberships = view.memberships().await?;
    let guard = GroupGuard { expect: view.gen, bump: false };
    // writers who lost write
    for (sref, policy) in &view.spaces {
        let space = Space::parse(&sref.uri())?;
        for w in view.writers(sref).await? {
            let roles = memberships.get(&w).cloned().unwrap_or_default();
            if !perms::space_access(group, policy, Some(&w), &roles, &view.roles, Access::Write) {
                submit_space_guarded(app, group, &space, SpaceOp::RemoveWriter { writer: w }, guard).await?;
            }
        }
    }
    // the space index: an entry per listed space, none for the rest
    let members = members_space(group);
    let listed: Vec<String> =
        view.spaces.iter().filter(|(s, p)| !s.is_fixed() && !p.unlisted()).map(|(s, _)| s.uri()).collect();
    let mut have: Vec<String> = Vec::new();
    let mut writes = Vec::new();
    for (rkey, v) in view.records(&members, SPACE_ENTRY).await? {
        match v["space"].as_str().filter(|s| listed.iter().any(|l| l == s) && !have.iter().any(|h| h == s)) {
            Some(s) => have.push(s.to_string()),
            None => writes.push(SpaceWrite::Delete { collection: SPACE_ENTRY.into(), rkey, must_exist: false }),
        }
    }
    for uri in listed.iter().filter(|l| !have.contains(l)) {
        let rkey = app.tids.next().to_string();
        let v = json!({"$type": SPACE_ENTRY, "space": uri, "createdAt": vlatproto::events::now_rfc3339()});
        let cbor = Value::from_json(&v).map_err(XrpcError::from_err)?;
        crate::lexicon::validate_record(SPACE_ENTRY, &rkey, &cbor, Some(true), None)
            .map_err(|e| XrpcError::internal(format!("{SPACE_ENTRY}: {e}")))?;
        let bytes: Bytes = cbor.to_cbor().into();
        let cid = Cid::dag_cbor(&bytes);
        writes.push(SpaceWrite::Create { collection: SPACE_ENTRY.into(), rkey, cid, bytes, blobs: Vec::new() });
    }
    if !writes.is_empty() {
        let space = Space::parse(&members.uri())?;
        // the index is read by no check: it doesn't move the generation
        submit_space_guarded(app, group, &space, SpaceOp::Write { writes }, guard).await?;
    }
    revoke_lost(app, &view, &memberships).await?;
    end_former_members(app, group, &memberships).await?;
    for m in memberships.keys() {
        index_add(app, m, group).await?;
    }
    Ok(())
}

/// At startup: [`follow`] every group whose shard is open here, in the
/// background.
pub fn spawn_startup_follow(app: &Arc<App>) {
    if !app.config.groups {
        return;
    }
    let app = app.clone();
    tokio::spawn(async move {
        let mut groups = Vec::new();
        for p in app.partitions.owned() {
            let it = state::FamilyScan::new(p.db.as_ref(), state::ACCOUNT_FAMILY, None, &Default::default()).await;
            let Ok(mut it) = it else { continue };
            while let Ok(Some(kv)) = it.next().await {
                if let Ok(a) = serde_json::from_slice::<Account>(&kv.value) {
                    if crate::groups::is_group(&a) {
                        groups.push(a.did);
                    }
                }
            }
        }
        for g in groups {
            if let Err(e) = follow(&app, &g).await {
                tracing::warn!(group = %g, "group follow-up at startup failed: {}", e.message);
            }
        }
    });
}
