//! Joining a group, leaving it, join requests and invites (spec "Joining";
//! vivarium `groups/host.ts` `requestJoin`, `leave`, `listRequests`,
//! `deleteRequest`, `liveInvites`, `revokeInvites`). The XRPC side is
//! `crate::xrpc::groups_join`; this is the logic, callable with the caller
//! already authenticated: a person by their DID, the group's side by the
//! acting member's [`Held`].
//!
//! - Memberships the host writes (joining, leaving) go through
//!   [`check::Batch`](super::check::Batch) as the host (`actor: None`) and
//!   are submitted under the group generation ([`GroupGuard`], bumped), from
//!   inside `with_group_retry`, so each decision holds for the state it
//!   commits on.
//! - Join requests are private host rows in the group's shard (`sJ/`,
//!   `crate::state::group_join_request_key`), never records: only the group
//!   reads them (`listJoinRequests`).
//! - An invite is an `org.atgrp.invite` record the group writes in the
//!   invitee's `org.atgrp.inbox/self` space (a memberspace with
//!   `publicWrite`, at the invitee's PDS). The group's copy is its own space
//!   repo there, held here whether or not the inbox exists yet, so checking
//!   one reads only the group's own rows.
//!
//! After a membership is written or deleted ([`follow_up`]): the member's
//! join request is answered (deleted) and the group's invites in their
//! inbox are spent ([`cleanup_invites`]). `groups::follow` runs the
//! same for writes made as the group.

use std::sync::LazyLock;

use axum::http::StatusCode;
use bytes::Bytes;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use vlatproto::cid::Cid;
use vlatproto::xrpc::XrpcError;

use super::check::{Action, Batch, CheckErr, Effects};
use super::model::{did_to_record_key, SpaceRef, CONFIG, INBOX_SPACE, INVITE, MEMBERSHIP, META_SPACE};
use super::perms::{self, Atom, Bundled, Held};
use super::view::{members_space, GroupView};
use crate::space::repo::{GroupGuard, SpaceAck, SpaceOp, SpaceOutcome, SpaceWrite};
use crate::state;
use crate::xrpc::space::{submit_space_guarded, with_group_retry, Space};
use crate::xrpc::App;

type XResult<T> = Result<T, XrpcError>;

pub const REQUEST_JOIN: &str = "org.atgrp.requestJoin";
pub const CANCEL_JOIN_REQUEST: &str = "org.atgrp.cancelJoinRequest";
pub const LEAVE_GROUP: &str = "org.atgrp.leaveGroup";
pub const LIST_JOIN_REQUESTS: &str = "org.atgrp.listJoinRequests";
pub const DENY_JOIN_REQUEST: &str = "org.atgrp.denyJoinRequest";

/// The person methods: service auth from the caller's own PDS, routed by
/// their `group` input.
pub const PERSON_METHODS: [&str; 3] = [REQUEST_JOIN, CANCEL_JOIN_REQUEST, LEAVE_GROUP];

/// `org.atgrp.config` `joinPolicy` when the record has none.
pub const DEFAULT_JOIN_POLICY: &str = "approval";

fn bad(error: &str, message: impl Into<String>) -> XrpcError {
    XrpcError::bad(error, message)
}

/// A refused check, with its status.
pub fn check_err(e: CheckErr) -> XrpcError {
    XrpcError {
        status: StatusCode::from_u16(e.status).unwrap_or(StatusCode::BAD_REQUEST),
        error: e.error.into(),
        message: e.message,
    }
}

fn now_ms() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

/// vivarium `require`: a live group hosted here (`GroupNotFound`,
/// `RepoDeactivated`, `RepoTakendown`).
pub async fn require(app: &App, group: &str) -> XResult<()> {
    let not_found = || bad("GroupNotFound", format!("No such group here: {group}"));
    if !vlatproto::syntax::valid_did(group) {
        return Err(not_found());
    }
    let account = match app.account(group).await {
        Ok(a) => a,
        Err(e) if e.error == "AccountNotFound" => return Err(not_found()),
        Err(e) => return Err(e),
    };
    if !super::is_group(&account) {
        return Err(not_found());
    }
    match account.status.as_deref() {
        None => Ok(()),
        Some("deleted") => Err(not_found()),
        Some("deactivated") => Err(bad("RepoDeactivated", format!("Group has been deactivated: {group}"))),
        Some(_) => Err(bad("RepoTakendown", format!("Group has been taken down: {group}"))),
    }
}

/// A pending request to join (`org.atgrp.defs#joinRequest`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JoinRequest {
    pub member: String,
    pub created_at: String,
    pub message: Option<String>,
}

impl JoinRequest {
    pub fn to_json(&self) -> Value {
        let mut v = json!({"member": self.member, "createdAt": self.created_at});
        if let Some(m) = &self.message {
            v["message"] = json!(m);
        }
        v
    }
}

/// The value of a `sJ/{group}\0r{member}` row (JSON). `seq` places it in
/// the order index (`sJ/{group}\0q{!seq}`) and is the list's cursor.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RequestRow {
    pub seq: u64,
    pub created_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

impl RequestRow {
    pub fn encode(&self) -> Vec<u8> {
        serde_json::to_vec(self).expect("a request row serializes")
    }
    pub fn decode(v: &[u8]) -> anyhow::Result<RequestRow> {
        Ok(serde_json::from_slice(v)?)
    }
    fn request(self, member: &str) -> JoinRequest {
        JoinRequest { member: member.into(), created_at: self.created_at, message: self.message }
    }
}

/// Join request rows change under a lock per group (a read, then the row
/// and its order entry in one log entry), held at the group's owner node,
/// where every join method runs.
static LOCKS: LazyLock<Vec<tokio::sync::Mutex<()>>> =
    LazyLock::new(|| (0..64).map(|_| tokio::sync::Mutex::new(())).collect());

fn lock_of(group: &str) -> &'static tokio::sync::Mutex<()> {
    // FNV-1a: stable, and the DIDs are not attacker-chosen in volume
    let h = group.bytes().fold(0xcbf2_9ce4_8422_2325u64, |h, b| (h ^ b as u64).wrapping_mul(0x100_0000_01b3));
    &LOCKS[(h % LOCKS.len() as u64) as usize]
}

async fn request_row(app: &App, group: &str, member: &str) -> XResult<Option<RequestRow>> {
    let p = app.partition(group)?;
    match p.db.get(state::group_join_request_key(group, member)).await.map_err(XrpcError::from_err)? {
        Some(v) => Ok(Some(RequestRow::decode(&v).map_err(XrpcError::from_err)?)),
        None => Ok(None),
    }
}

/// `member`'s pending request to join `group`.
pub async fn request(app: &App, group: &str, member: &str) -> XResult<Option<JoinRequest>> {
    Ok(request_row(app, group, member).await?.map(|r| r.request(member)))
}

fn put(key: Vec<u8>, val: Vec<u8>) -> vlsync_store::segment::Mutation {
    vlsync_store::segment::Mutation { key: key.into(), val: Some(val.into()) }
}
fn del(key: Vec<u8>) -> vlsync_store::segment::Mutation {
    vlsync_store::segment::Mutation { key: key.into(), val: None }
}

/// Stores a request unless `member` has one. Ok(Err(existing)) if they do.
async fn insert_request(
    app: &App,
    group: &str,
    member: &str,
    message: Option<String>,
) -> XResult<Result<JoinRequest, JoinRequest>> {
    let _g = lock_of(group).lock().await;
    if let Some(r) = request_row(app, group, member).await? {
        return Ok(Err(r.request(member)));
    }
    let row = RequestRow { seq: app.tids.next().0, created_at: vlatproto::events::now_rfc3339(), message };
    let p = app.partition(group)?;
    let muts = vec![
        put(state::group_join_request_key(group, member), row.encode()),
        put(state::group_join_order_key(group, row.seq), member.as_bytes().to_vec()),
    ];
    crate::xrpc::write_private_local(&p, muts).await?;
    Ok(Ok(row.request(member)))
}

/// Deletes `member`'s request to join `group`: whether there was one.
pub async fn delete_request(app: &App, group: &str, member: &str) -> XResult<bool> {
    let _g = lock_of(group).lock().await;
    let Some(row) = request_row(app, group, member).await? else { return Ok(false) };
    let p = app.partition(group)?;
    let muts =
        vec![del(state::group_join_request_key(group, member)), del(state::group_join_order_key(group, row.seq))];
    crate::xrpc::write_private_local(&p, muts).await?;
    Ok(true)
}

/// A page of `group`'s requests, newest first, and the next page's cursor
/// (only on a full page, as vivarium). `cursor` is the `seq` of the last
/// request seen, in decimal; anything else is `InvalidCursor`.
pub async fn list_requests(
    app: &App,
    group: &str,
    limit: usize,
    cursor: Option<&str>,
) -> XResult<(Vec<JoinRequest>, Option<String>)> {
    let after = match cursor {
        None => None,
        Some(c) => match c.bytes().all(|b| b.is_ascii_digit()).then(|| c.parse::<u64>().ok()).flatten() {
            Some(n) => Some(n),
            None => return Err(bad("InvalidCursor", "Malformed cursor")),
        },
    };
    let p = app.partition(group)?;
    let prefix = state::group_join_order_prefix(group);
    let end = vlsync_store::keys::prefix_end(&prefix);
    let start = match after {
        // past the cursor's own entry (the inverted seq orders newest first)
        Some(0) => return Ok((Vec::new(), None)),
        Some(n) => state::group_join_order_key(group, n - 1),
        None => prefix.clone(),
    };
    let mut iter = p.db.scan(start..end).await.map_err(XrpcError::from_err)?;
    let mut out = Vec::new();
    let mut last = 0;
    while out.len() < limit {
        let Some(kv) = iter.next().await.map_err(XrpcError::from_err)? else { break };
        let member = String::from_utf8(kv.value.to_vec()).map_err(XrpcError::from_err)?;
        // an order entry whose request moved on (deleted since) is skipped
        let Some(row) = request_row(app, group, &member).await? else { continue };
        let seq = u64::MAX - u64::from_be_bytes(kv.key[prefix.len()..].try_into().map_err(XrpcError::from_err)?);
        if row.seq != seq {
            continue;
        }
        last = seq;
        out.push(row.request(&member));
    }
    let cursor = (out.len() == limit && limit > 0).then(|| last.to_string());
    Ok((out, cursor))
}

/// A record the host writes: `$type` set, held to its lexicon.
fn encode(collection: &str, rkey: &str, mut v: Value) -> XResult<(Cid, Bytes)> {
    v["$type"] = json!(collection);
    let cbor = vlatproto::cbor::Value::from_json(&v).map_err(XrpcError::from_err)?;
    crate::lexicon::validate_record(collection, rkey, &cbor, Some(true), None)
        .map_err(|e| bad("InvalidRequest", format!("{collection}: {e}")))?;
    let bytes = cbor.to_cbor();
    Ok((Cid::dag_cbor(&bytes), bytes.into()))
}

/// One write of a batch as the group.
pub struct GroupWrite {
    pub action: Action,
    pub collection: String,
    pub rkey: String,
    /// None for a delete.
    pub value: Option<Value>,
}

/// One batch by the group in `space`, checked by [`Batch`] against `view`
/// (`actor`: the acting member's [`Held`] from the same view, None for the
/// host) and submitted under `view`'s generation, bumped. Run it inside
/// `with_group_retry`, loading `view` there. What the batch changed comes
/// back for [`follow_up`], which the caller runs after.
pub async fn write_checked(
    app: &App,
    view: &GroupView,
    space: &SpaceRef,
    actor: Option<&Held>,
    writes: Vec<GroupWrite>,
) -> XResult<(Vec<SpaceOutcome>, Effects)> {
    let group = view.did.as_str();
    let own = space.authority == group;
    let memberships = if own { view.memberships().await? } else { Default::default() };
    let mut stored = Vec::with_capacity(writes.len());
    for w in &writes {
        let path = format!("{}/{}", w.collection, w.rkey);
        stored.push(view.record_in(space, &path).await?.map(|(_, v)| v));
    }
    // the batch (which isn't Send) lives between awaits only
    let effects = {
        let mut batch = Batch::new(group, space, actor, view.roles.clone(), memberships, &Bundled, now_ms());
        for (w, stored) in writes.iter().zip(&stored) {
            batch.write(w.action, &w.collection, &w.rkey, stored.as_ref(), w.value.as_ref()).map_err(check_err)?;
        }
        batch.finish().map_err(check_err)?
    };
    let mut out = Vec::with_capacity(writes.len());
    for w in writes {
        out.push(match (w.action, w.value) {
            (Action::Delete, _) | (_, None) => {
                SpaceWrite::Delete { collection: w.collection, rkey: w.rkey, must_exist: true }
            }
            (Action::Create, Some(v)) => {
                let (cid, bytes) = encode(&w.collection, &w.rkey, v)?;
                SpaceWrite::Create { collection: w.collection, rkey: w.rkey, cid, bytes, blobs: Vec::new() }
            }
            (Action::Update, Some(v)) => {
                let (cid, bytes) = encode(&w.collection, &w.rkey, v)?;
                SpaceWrite::Update {
                    collection: w.collection,
                    rkey: w.rkey,
                    cid,
                    bytes,
                    blobs: Vec::new(),
                    must_exist: true,
                    put: None,
                }
            }
        });
    }
    let target = Space::parse(&space.uri())?;
    let guard = GroupGuard { expect: view.gen, bump: true };
    let results = match submit_space_guarded(app, group, &target, SpaceOp::Write { writes: out }, guard).await? {
        SpaceAck::Write { results, .. } => results,
        _ => return Err(XrpcError::internal("unexpected space ack")),
    };
    Ok((results, effects))
}

/// After a batch as the group committed: each member whose membership was
/// written has their join request answered, and the group's invites to
/// whoever joined or was put out are spent (vivarium `follow`). Failures
/// are logged: the write stands, and a later membership change or
/// `cleanup_invites` tidies up.
pub async fn follow_up(app: &App, group: &str, effects: &Effects) {
    for did in &effects.admitted {
        if let Err(e) = delete_request(app, group, did).await {
            tracing::warn!(group, member = %did, "a join request outlived its membership: {}", e.message);
        }
    }
    for did in effects.joined.iter().chain(&effects.removed) {
        if let Err(e) = cleanup_invites(app, group, did).await {
            tracing::warn!(group, member = %did, "the group's invites outlived a membership change: {}", e.message);
        }
    }
}

/// `did`'s inbox space.
pub fn inbox(did: &str) -> SpaceRef {
    SpaceRef::new(did, INBOX_SPACE, "self")
}

/// The URI of the group's invite `rkey` in `invitee`'s inbox.
pub fn invite_uri(group: &str, invitee: &str, rkey: &str) -> String {
    format!("{}/{group}/{INVITE}/{rkey}", inbox(invitee).uri())
}

fn live(v: &Value, now_ms: i64) -> bool {
    match v.get("expiresAt") {
        None => true,
        Some(e) => e
            .as_str()
            .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
            .is_some_and(|t| t.timestamp_millis() > now_ms),
    }
}

/// vivarium `liveInvites`: the URIs of the group's unexpired invites in
/// `member`'s inbox, as `view` holds them.
pub async fn live_invites(view: &GroupView, member: &str, now_ms: i64) -> XResult<Vec<String>> {
    Ok(view
        .records_in(&inbox(member), INVITE)
        .await?
        .into_iter()
        .filter(|(_, v)| live(v, now_ms))
        .map(|(rkey, _)| invite_uri(&view.did, member, &rkey))
        .collect())
}

/// vivarium `revokeInvites`: deletes every invite the group wrote in
/// `did`'s inbox, as the host. The inbox half of `groups::follow`: run
/// after `did` joins or is put out. Ok(how many).
pub async fn cleanup_invites(app: &App, group: &str, did: &str) -> XResult<usize> {
    let space = inbox(did);
    with_group_retry(|| {
        let space = &space;
        async move {
            let view = GroupView::load(app, group).await?;
            let writes: Vec<GroupWrite> = view
                .records_in(space, INVITE)
                .await?
                .into_iter()
                .map(|(rkey, _)| GroupWrite { action: Action::Delete, collection: INVITE.into(), rkey, value: None })
                .collect();
            if writes.is_empty() {
                return Ok(0);
            }
            let n = writes.len();
            write_checked(app, &view, space, None, writes).await?;
            Ok(n)
        }
    })
    .await
}

/// Writes an invite to `invitee` as the group: by `member` (held to their
/// roles: `authManageMembers` gives it) or, with None, by the host. The
/// record is `org.atgrp.invite` (`createdAt` filled in when absent;
/// `expiresAt` must be in the future). Ok((uri, cid)). A group session
/// writing in an inbox through `com.atproto.space.*` reaches the
/// same checks.
pub async fn invite(
    app: &App,
    group: &str,
    member: Option<&str>,
    invitee: &str,
    mut record: Value,
) -> XResult<(String, String)> {
    require(app, group).await?;
    if !vlatproto::syntax::valid_did(invitee) {
        return Err(bad("InvalidRequest", format!("Invalid DID: {invitee}")));
    }
    if record.get("createdAt").is_none() {
        record["createdAt"] = json!(vlatproto::events::now_rfc3339());
    }
    let rkey = app.tids.next().to_string();
    let space = inbox(invitee);
    let results = with_group_retry(|| {
        let (space, record, rkey) = (&space, record.clone(), rkey.clone());
        async move {
            let view = GroupView::load(app, group).await?;
            let held = match member {
                Some(m) => Some(view.held(m).await?.ok_or_else(not_a_member_forbidden)?),
                None => None,
            };
            let w = GroupWrite { action: Action::Create, collection: INVITE.into(), rkey, value: Some(record) };
            Ok(write_checked(app, &view, space, held.as_ref(), vec![w]).await?.0)
        }
    })
    .await?;
    let cid = match results.first() {
        Some(SpaceOutcome::Create { cid, .. }) => cid.to_string(),
        _ => return Err(XrpcError::internal("unexpected write result")),
    };
    // so the invitee's account page finds it
    crate::xrpc::groups_account::note_invite(app, group, invitee).await;
    Ok((invite_uri(group, invitee, &rkey), cid))
}

/// Deletes the group's invite `rkey` in `invitee`'s inbox (revoking it), as
/// `member` or the host.
pub async fn revoke_invite(app: &App, group: &str, member: Option<&str>, invitee: &str, rkey: &str) -> XResult<()> {
    require(app, group).await?;
    let space = inbox(invitee);
    with_group_retry(|| {
        let space = &space;
        async move {
            let view = GroupView::load(app, group).await?;
            let held = match member {
                Some(m) => Some(view.held(m).await?.ok_or_else(not_a_member_forbidden)?),
                None => None,
            };
            let w = GroupWrite { action: Action::Delete, collection: INVITE.into(), rkey: rkey.into(), value: None };
            write_checked(app, &view, space, held.as_ref(), vec![w]).await.map(|_| ())
        }
    })
    .await
}

fn not_a_member_forbidden() -> XrpcError {
    forbidden("Your roles in the group do not allow this operation")
}

fn forbidden(message: &str) -> XrpcError {
    XrpcError { status: StatusCode::FORBIDDEN, error: "Forbidden".into(), message: message.into() }
}

/// The group's join policy, as `view` holds its config.
pub async fn join_policy(view: &GroupView) -> XResult<String> {
    let meta = SpaceRef::new(&view.did, META_SPACE, "self");
    let config = view.record_in(&meta, &format!("{CONFIG}/self")).await?;
    Ok(config
        .and_then(|(_, v)| v.get("joinPolicy").and_then(Value::as_str).map(String::from))
        .unwrap_or_else(|| DEFAULT_JOIN_POLICY.into()))
}

/// vivarium `defaultRoles`: the roles joining gives.
pub fn default_roles(view: &GroupView) -> Vec<String> {
    view.roles.iter().filter(|(_, r)| r.default).map(|(id, _)| id.clone()).collect()
}

/// The URI of `member`'s membership in `group`.
pub fn membership_uri(group: &str, member: &str) -> String {
    format!("{}/{group}/{MEMBERSHIP}/{}", members_space(group).uri(), did_to_record_key(member))
}

async fn current_membership(view: &GroupView, member: &str) -> XResult<Option<String>> {
    let path = format!("{MEMBERSHIP}/{}", did_to_record_key(member));
    Ok(view.record_in(&members_space(&view.did), &path).await?.map(|(cid, _)| cid.to_string()))
}

/// Writes `did`'s membership with `roles` as the host (vivarium `admit`),
/// keeping its `createdAt` when it has one, under `view`'s generation.
/// Ok((cid, effects)).
async fn admit_with(app: &App, view: &GroupView, did: &str, roles: Vec<String>) -> XResult<(String, Effects)> {
    let members = members_space(&view.did);
    let rkey = did_to_record_key(did);
    let existing = view.record_in(&members, &format!("{MEMBERSHIP}/{rkey}")).await?;
    let mut uniq: Vec<String> = Vec::with_capacity(roles.len());
    for r in roles {
        if !uniq.contains(&r) {
            uniq.push(r);
        }
    }
    let created_at = existing
        .as_ref()
        .and_then(|(_, v)| v.get("createdAt").and_then(Value::as_str).map(String::from))
        .unwrap_or_else(vlatproto::events::now_rfc3339);
    let action = if existing.is_some() { Action::Update } else { Action::Create };
    let value = json!({"roles": uniq, "createdAt": created_at});
    let w = GroupWrite { action, collection: MEMBERSHIP.into(), rkey, value: Some(value) };
    let (results, effects) = write_checked(app, view, &members, None, vec![w]).await?;
    match results.first() {
        Some(SpaceOutcome::Create { cid, .. } | SpaceOutcome::Update { cid, .. }) => Ok((cid.to_string(), effects)),
        _ => Err(XrpcError::internal("unexpected write result")),
    }
}

/// Writes `did`'s membership in `group` as the host, with `roles` (None:
/// the default roles). Ok((uri, cid)). What an approval by the host comes
/// to; a member approving writes the same record as the group.
pub async fn admit(app: &App, group: &str, did: &str, roles: Option<Vec<String>>) -> XResult<(String, String)> {
    require(app, group).await?;
    let (cid, effects) = with_group_retry(|| {
        let roles = roles.clone();
        async move {
            let view = GroupView::load(app, group).await?;
            let roles = roles.unwrap_or_else(|| default_roles(&view));
            admit_with(app, &view, did, roles).await
        }
    })
    .await?;
    follow_up(app, group, &effects).await;
    super::moderation::record_effects(app, group, None, &effects).await;
    Ok((membership_uri(group, did), cid))
}

/// `org.atgrp.requestJoin` input.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RequestJoinIn {
    pub group: String,
    pub invite: Option<String>,
    pub message: Option<String>,
}

/// What `requestJoin` answers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Joined {
    Admitted { uri: String, cid: String },
    Pending(JoinRequest),
}

impl Joined {
    pub fn to_json(&self) -> Value {
        match self {
            Joined::Admitted { uri, cid } => json!({"status": "admitted", "membership": {"uri": uri, "cid": cid}}),
            Joined::Pending(r) => json!({"status": "pending", "request": r.to_json()}),
        }
    }
}

enum Step {
    Member(String),
    Wrote(String, Effects),
    Queue(String),
}

/// An invite URI as the inbox names it: the space URI form, canonical.
fn canonical_invite(uri: &str) -> String {
    match vlatproto::syntax::parse_space_uri(&state::current_space_uri(uri)) {
        Some(u) => u.to_string(),
        None => uri.to_string(),
    }
}

/// vivarium `requestJoin`, for `member` (authenticated by service auth):
/// their membership if they have one; admitted at once with the default
/// roles when the group is `open` or the group has a live invite in their
/// inbox (`invite`, when given, must be one: `InvalidInvite`); otherwise
/// their pending request (made now, with `message`, unless they have one),
/// or `JoinClosed` for an `invite` group.
pub async fn request_join(app: &App, member: &str, input: &RequestJoinIn) -> XResult<Joined> {
    let group = input.group.as_str();
    require(app, group).await?;
    let invite = input.invite.as_deref().map(canonical_invite);
    let step = with_group_retry(|| {
        let invite = invite.clone();
        async move {
            let view = GroupView::load(app, group).await?;
            if let Some(cid) = current_membership(&view, member).await? {
                return Ok(Step::Member(cid));
            }
            if member == group {
                return Err(bad("InvalidRequest", "The group is implicitly a member of itself"));
            }
            let invites = live_invites(&view, member, now_ms()).await?;
            if invite.as_ref().is_some_and(|i| !invites.contains(i)) {
                return Err(bad("InvalidInvite", "Not a live invite of yours to this group"));
            }
            let policy = join_policy(&view).await?;
            if !invites.is_empty() || policy == "open" {
                return match admit_with(app, &view, member, default_roles(&view)).await {
                    Ok((cid, effects)) => Ok(Step::Wrote(cid, effects)),
                    // asked twice at once: the other one got in
                    Err(e) if e.error == "RecordAlreadyExists" => {
                        let view = GroupView::load(app, group).await?;
                        match current_membership(&view, member).await? {
                            Some(cid) => Ok(Step::Member(cid)),
                            None => Err(e),
                        }
                    }
                    Err(e) => Err(e),
                };
            }
            Ok(Step::Queue(policy))
        }
    })
    .await?;
    let uri = membership_uri(group, member);
    let policy = match step {
        Step::Member(cid) => return Ok(Joined::Admitted { uri, cid }),
        Step::Wrote(cid, effects) => {
            follow_up(app, group, &effects).await;
            super::moderation::record_effects(app, group, None, &effects).await;
            return Ok(Joined::Admitted { uri, cid });
        }
        Step::Queue(policy) => policy,
    };
    if let Some(waiting) = request(app, group, member).await? {
        return Ok(Joined::Pending(waiting));
    }
    if policy == "invite" {
        return Err(bad("JoinClosed", "The group is invite-only"));
    }
    let message = input.message.clone().filter(|m| !m.is_empty());
    let (made, new) = match insert_request(app, group, member, message).await? {
        Ok(r) => (r, true),
        Err(r) => (r, false),
    };
    // approved while this request was being made: the membership's
    // follow-up may have run before the row existed
    let view = GroupView::load(app, group).await?;
    if let Some(cid) = current_membership(&view, member).await? {
        delete_request(app, group, member).await?;
        return Ok(Joined::Admitted { uri, cid });
    }
    if new {
        // mails the members who answer requests, if they want it
        crate::xrpc::groups_links::notify_join_request(app, group, member).await;
    }
    Ok(Joined::Pending(made))
}

/// `org.atgrp.cancelJoinRequest` for `member`.
pub async fn cancel_join_request(app: &App, member: &str, group: &str) -> XResult<()> {
    require(app, group).await?;
    match delete_request(app, group, member).await? {
        true => Ok(()),
        false => Err(bad("JoinRequestNotFound", "You have no pending request to join")),
    }
}

/// vivarium `leave`: deletes `member`'s membership as the host
/// (`NotAMember`; `LastConfigurer` if they are the last admin).
pub async fn leave_group(app: &App, member: &str, group: &str) -> XResult<()> {
    require(app, group).await?;
    let effects = with_group_retry(|| async move {
        let view = GroupView::load(app, group).await?;
        if current_membership(&view, member).await?.is_none() {
            return Err(bad("NotAMember", "You are not in this group"));
        }
        let w = GroupWrite {
            action: Action::Delete,
            collection: MEMBERSHIP.into(),
            rkey: did_to_record_key(member),
            value: None,
        };
        Ok(write_checked(app, &view, &members_space(group), None, vec![w]).await?.1)
    })
    .await?;
    follow_up(app, group, &effects).await;
    // by the host: leaving is no ejection
    super::moderation::record_effects(app, group, None, &effects).await;
    Ok(())
}

/// The group-side methods' role check: the acting member's roles allow
/// calling `lxm` on this host (`authManageMembers` holds
/// `listJoinRequests` and `denyJoinRequest`).
pub fn allows_rpc(app: &App, actor: &Held, lxm: &str) -> XResult<()> {
    match perms::allows(&actor.atoms, &Atom::rpc(lxm, &app.jwt.service_did)) {
        true => Ok(()),
        false => Err(forbidden("Your roles in the group do not allow this operation")),
    }
}

/// `org.atgrp.listJoinRequests` as `group`, for a member holding `actor`.
pub async fn list_join_requests(
    app: &App,
    group: &str,
    actor: &Held,
    limit: usize,
    cursor: Option<&str>,
) -> XResult<Value> {
    require(app, group).await?;
    allows_rpc(app, actor, LIST_JOIN_REQUESTS)?;
    let (requests, cursor) = list_requests(app, group, limit, cursor).await?;
    let mut out = json!({"requests": requests.iter().map(JoinRequest::to_json).collect::<Vec<_>>()});
    if let Some(c) = cursor {
        out["cursor"] = json!(c);
    }
    Ok(out)
}

/// `org.atgrp.denyJoinRequest` as `group`, for a member holding `actor`.
pub async fn deny_join_request(app: &App, group: &str, actor: &Held, member: &str) -> XResult<()> {
    require(app, group).await?;
    allows_rpc(app, actor, DENY_JOIN_REQUEST)?;
    match delete_request(app, group, member).await? {
        true => Ok(()),
        false => Err(bad("JoinRequestNotFound", format!("No pending request from {member}"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_rows_round_trip() {
        let r = RequestRow { seq: 7, created_at: "2026-10-01T00:00:00.000Z".into(), message: Some("hi".into()) };
        assert_eq!(RequestRow::decode(&r.encode()).unwrap(), r);
        assert_eq!(
            String::from_utf8(r.encode()).unwrap(),
            r#"{"seq":7,"createdAt":"2026-10-01T00:00:00.000Z","message":"hi"}"#
        );
        let bare = RequestRow { message: None, ..r };
        assert!(!String::from_utf8(bare.encode()).unwrap().contains("message"));
        let req = bare.request("did:plc:a");
        assert_eq!(req.to_json(), json!({"member": "did:plc:a", "createdAt": "2026-10-01T00:00:00.000Z"}));
    }

    #[test]
    fn order_keys_sort_newest_first() {
        let g = "did:plc:g";
        let (old, new) = (state::group_join_order_key(g, 10), state::group_join_order_key(g, 11));
        assert!(new < old);
        let prefix = state::group_join_order_prefix(g);
        assert!(old.starts_with(&prefix) && new.starts_with(&prefix));
        assert!(!state::group_join_request_key(g, "did:plc:a").starts_with(&prefix));
        assert!(state::is_space_key(&old) && state::is_space_key(&state::group_join_request_key(g, "did:plc:a")));
        assert!(old.starts_with(&state::space_did_prefix(state::SPACE_JOIN_FAMILY, g)));
    }

    #[test]
    fn invites_expire() {
        assert!(live(&json!({"createdAt": "x"}), 1_000));
        assert!(live(&json!({"expiresAt": "2026-10-01T00:00:01.000Z"}), 1_790_000_000_000));
        assert!(!live(&json!({"expiresAt": "2025-10-01T00:00:00.000Z"}), 1_790_000_000_000));
        assert!(!live(&json!({"expiresAt": "soon"}), 0));
        assert_eq!(
            invite_uri("did:plc:g", "did:plc:b", "3jzfcijpj2z2a"),
            "at:space/did:plc:b/org.atgrp.inbox/self/did:plc:g/org.atgrp.invite/3jzfcijpj2z2a"
        );
        assert_eq!(
            canonical_invite(&invite_uri("did:plc:g", "did:plc:b", "x")),
            invite_uri("did:plc:g", "did:plc:b", "x")
        );
    }
}
