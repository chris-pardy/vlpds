//! A group's moderation (spec "Moderation"; vivarium `groups/moderation.ts`
//! `GroupModeration`): the private queue of reported subjects and the
//! history of what happened to them (reports, appeals, status changes,
//! notes, tags, label writes, ejections). Labels themselves are
//! `com.atproto.label.record` records in the group's spaces; this only logs
//! their writes. The XRPC side is `crate::xrpc::groups_mod`; this is the
//! logic, callable with the caller already authenticated: a person by their
//! DID, the group's side by the acting member's [`Held`].
//!
//! Subjects and events are private host rows in the group's shard (`sY/`,
//! [`crate::state::group_mod_key`]), never records:
//!
//! - `s{subject}`: the subject ([`SubjectRow`]), with three orders of the
//!   queue, `c{seq}` (oldest first), `n{!seq}` (newest first) and
//!   `u{!updatedSeq}` (latest update first), each naming the subject;
//! - `e{seq}`: an event ([`EventRow`]), indexed by subject
//!   (`h{subject}\0{seq}`) and by owner (`o{owner}\0{seq}`: the account a
//!   DID subject is, or a record's author), for the self history.
//!
//! A subject is an account (a DID) or a record in one of the group's live
//! spaces (`at:space/{group}/...`). Reports and appeals open or reopen it;
//! label writes and ejections only log. The rows a report, an appeal or an
//! update changes go in one log entry, under a lock per group, at the
//! group's owner node, where every moderation method runs.

use std::sync::LazyLock;

use axum::http::StatusCode;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use vlatproto::xrpc::XrpcError;
use vlsync_store::segment::Mutation;

use super::check::Effects;
use super::join::{allows_rpc, require};
use super::model::{SpaceRef, LABEL, LABELER, RULE};
use super::perms::{Access, Held};
use super::view::{members_space, GroupView};
use crate::state;
use crate::xrpc::App;

type XResult<T> = Result<T, XrpcError>;

pub const SUBMIT_REPORT: &str = "org.atgrp.mod.submitReport";
pub const SUBMIT_APPEAL: &str = "org.atgrp.mod.submitAppeal";
pub const QUERY_SELF_HISTORY: &str = "org.atgrp.mod.querySelfHistory";
pub const QUERY_SUBJECTS: &str = "org.atgrp.mod.querySubjects";
pub const QUERY_SUBJECT_HISTORY: &str = "org.atgrp.mod.querySubjectHistory";
pub const UPDATE_SUBJECT: &str = "org.atgrp.mod.updateSubject";

/// The person methods: service auth from the caller's own PDS, routed by
/// their `group` input (the body of a procedure, the query of a query).
pub const PERSON_METHODS: [&str; 3] = [SUBMIT_REPORT, SUBMIT_APPEAL, QUERY_SELF_HISTORY];

/// The group's methods: a group session whose member's roles allow the
/// `rpc:` call (`org.atgrp.authModerate` holds them).
pub const GROUP_METHODS: [&str; 3] = [QUERY_SUBJECTS, QUERY_SUBJECT_HISTORY, UPDATE_SUBJECT];

const DEFS: &str = "org.atgrp.mod.defs";

fn bad(error: &str, message: impl Into<String>) -> XrpcError {
    XrpcError::bad(error, message)
}

fn not_in_group() -> XrpcError {
    bad("InvalidSubject", "The subject isn't in this group")
}

fn not_yours() -> XrpcError {
    bad("InvalidSubject", "The subject isn't your account or record")
}

/// A subject's place in the queue.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    Open,
    Resolved,
}

impl Status {
    pub fn as_str(self) -> &'static str {
        match self {
            Status::Open => "open",
            Status::Resolved => "resolved",
        }
    }

    pub fn parse(s: &str) -> XResult<Status> {
        match s {
            "open" => Ok(Status::Open),
            "resolved" => Ok(Status::Resolved),
            _ => Err(bad("InvalidRequest", format!("status must be one of open, resolved: {s}"))),
        }
    }
}

/// What an event records. A note is a status event that leaves the status
/// as it was: the moderators' own, never told to the subject.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Report,
    Appeal,
    Status,
    Note,
    Tag,
    Label,
    Eject,
}

impl Kind {
    /// Its `org.atgrp.mod.defs` event type.
    fn view_type(self) -> &'static str {
        match self {
            Kind::Report => "reportEvent",
            Kind::Appeal => "appealEvent",
            Kind::Status | Kind::Note => "statusEvent",
            Kind::Tag => "tagEvent",
            Kind::Label => "labelEvent",
            Kind::Eject => "ejectEvent",
        }
    }

    /// Whether the subject sees it in their own history (vivarium
    /// `selfHistory`): not reports, notes or tags.
    pub fn told_to_subject(self) -> bool {
        matches!(self, Kind::Appeal | Kind::Status | Kind::Label | Kind::Eject)
    }
}

/// The value of a `sY/{group}\0s{subject}` row (JSON): a subject in the
/// queue. `seq` (its first event's) places it in the creation orders;
/// `updated_seq` (its latest event's) in the update order.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SubjectRow {
    pub seq: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cid: Option<String>,
    pub status: Status,
    #[serde(default)]
    pub tags: Vec<String>,
    pub report_count: u64,
    pub created_at: String,
    pub updated_at: String,
    pub updated_seq: u64,
}

impl SubjectRow {
    pub fn encode(&self) -> Vec<u8> {
        serde_json::to_vec(self).expect("a subject row serializes")
    }
    pub fn decode(v: &[u8]) -> anyhow::Result<SubjectRow> {
        Ok(serde_json::from_slice(v)?)
    }

    /// `org.atgrp.mod.defs#subjectView`.
    pub fn view(&self, subject: &str) -> Value {
        let mut v = json!({
            "subject": subject,
            "status": self.status.as_str(),
            "createdAt": self.created_at,
            "updatedAt": self.updated_at,
            "reportCount": self.report_count,
            "tags": self.tags,
        });
        if let Some(cid) = &self.cid {
            v["cid"] = json!(cid);
        }
        v
    }
}

/// The value of a `sY/{group}\0e{seq}` row (JSON): one event. `event` is
/// the event's own fields (`org.atgrp.mod.defs#…Event` without `$type`);
/// `owner` is the account the subject is, or the record's author.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EventRow {
    pub seq: u64,
    pub event_id: String,
    pub subject: String,
    pub owner: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cid: Option<String>,
    pub kind: Kind,
    pub actor: String,
    pub event: Value,
    pub created_at: String,
}

impl EventRow {
    pub fn encode(&self) -> Vec<u8> {
        serde_json::to_vec(self).expect("an event row serializes")
    }
    pub fn decode(v: &[u8]) -> anyhow::Result<EventRow> {
        Ok(serde_json::from_slice(v)?)
    }

    /// `org.atgrp.mod.defs#eventView`. `own`: as the subject sees it, with
    /// nobody named and a status change's note left out.
    pub fn view(&self, own: bool) -> Value {
        let mut event = json!({"$type": format!("{DEFS}#{}", self.kind.view_type())});
        if let Some(fields) = self.event.as_object() {
            for (k, v) in fields {
                if own && k == "note" && matches!(self.kind, Kind::Status | Kind::Note) {
                    continue;
                }
                event[k] = v.clone();
            }
        }
        let mut v = json!({
            "eventId": self.event_id,
            "createdAt": self.created_at,
            "subject": self.subject,
            "event": event,
        });
        if let Some(cid) = &self.cid {
            v["cid"] = json!(cid);
        }
        if !own {
            v["createdBy"] = json!(self.actor);
        }
        v
    }
}

// ---- keys ----------------------------------------------------------------------

/// `sY/{group}\0s{subject}` -> [`SubjectRow`].
pub fn subject_key(group: &str, subject: &str) -> Vec<u8> {
    state::group_mod_key(group, b's', &[subject.as_bytes()])
}

/// The queue's orders: `c` oldest first (by `seq`), `n` newest first (by
/// `seq`, inverted), `u` latest update first (by `updatedSeq`, inverted).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Order {
    Oldest,
    Newest,
    Updated,
}

impl Order {
    fn tag(self) -> u8 {
        match self {
            Order::Oldest => b'c',
            Order::Newest => b'n',
            Order::Updated => b'u',
        }
    }
    fn inverted(self) -> bool {
        self != Order::Oldest
    }
}

/// `sY/{group}\0{c|n|u}{seq}` -> the subject: its place in one order.
pub fn queue_key(group: &str, order: Order, seq: u64) -> Vec<u8> {
    let n = if order.inverted() { u64::MAX - seq } else { seq };
    state::group_mod_key(group, order.tag(), &[&n.to_be_bytes()])
}

/// `sY/{group}\0e{seq}` -> [`EventRow`].
pub fn event_key(group: &str, seq: u64) -> Vec<u8> {
    state::group_mod_key(group, b'e', &[&seq.to_be_bytes()])
}

/// `sY/{group}\0h{subject}\0{seq}` -> empty: the subject's events.
pub fn subject_event_key(group: &str, subject: &str, seq: u64) -> Vec<u8> {
    state::group_mod_key(group, b'h', &[subject.as_bytes(), b"\0", &seq.to_be_bytes()])
}

/// `sY/{group}\0o{owner}\0{seq}` -> empty: the events on `owner` or their
/// records.
pub fn owner_event_key(group: &str, owner: &str, seq: u64) -> Vec<u8> {
    state::group_mod_key(group, b'o', &[owner.as_bytes(), b"\0", &seq.to_be_bytes()])
}

fn put(key: Vec<u8>, val: Vec<u8>) -> Mutation {
    Mutation { key: key.into(), val: Some(val.into()) }
}
fn del(key: Vec<u8>) -> Mutation {
    Mutation { key: key.into(), val: None }
}

/// Subject rows change under a lock per group (a read, then the rows in
/// one log entry), held at the group's owner node.
static LOCKS: LazyLock<Vec<tokio::sync::Mutex<()>>> =
    LazyLock::new(|| (0..64).map(|_| tokio::sync::Mutex::new(())).collect());

fn lock_of(group: &str) -> &'static tokio::sync::Mutex<()> {
    let h = group.bytes().fold(0xcbf2_9ce4_8422_2325u64, |h, b| (h ^ b as u64).wrapping_mul(0x100_0000_01b3));
    &LOCKS[(h % LOCKS.len() as u64) as usize]
}

async fn write(app: &App, group: &str, muts: Vec<Mutation>) -> XResult<()> {
    if muts.is_empty() {
        return Ok(());
    }
    let p = app.partition(group)?;
    crate::xrpc::write_private_local(&p, muts).await
}

async fn subject_row(app: &App, group: &str, subject: &str) -> XResult<Option<SubjectRow>> {
    let p = app.partition(group)?;
    match p.db.get(subject_key(group, subject)).await.map_err(XrpcError::from_err)? {
        Some(v) => Ok(Some(SubjectRow::decode(&v).map_err(XrpcError::from_err)?)),
        None => Ok(None),
    }
}

async fn event_row(app: &App, group: &str, seq: u64) -> XResult<Option<EventRow>> {
    let p = app.partition(group)?;
    match p.db.get(event_key(group, seq)).await.map_err(XrpcError::from_err)? {
        Some(v) => Ok(Some(EventRow::decode(&v).map_err(XrpcError::from_err)?)),
        None => Ok(None),
    }
}

/// The seqs under an index prefix (`h{subject}\0` or `o{owner}\0`), in order.
async fn indexed(app: &App, group: &str, prefix: Vec<u8>) -> XResult<Vec<u64>> {
    let p = app.partition(group)?;
    let end = vlsync_store::keys::prefix_end(&prefix);
    let mut iter = p.db.scan(prefix.clone()..end).await.map_err(XrpcError::from_err)?;
    let mut out = Vec::new();
    while let Some(kv) = iter.next().await.map_err(XrpcError::from_err)? {
        let tail: [u8; 8] = kv.key[prefix.len()..].try_into().map_err(XrpcError::from_err)?;
        out.push(u64::from_be_bytes(tail));
    }
    Ok(out)
}

fn subject_prefix(group: &str, subject: &str) -> Vec<u8> {
    state::group_mod_key(group, b'h', &[subject.as_bytes(), b"\0"])
}

fn owner_prefix(group: &str, owner: &str) -> Vec<u8> {
    state::group_mod_key(group, b'o', &[owner.as_bytes(), b"\0"])
}

/// The account a subject is, or the author of the record it is.
pub fn owner_of(subject: &str) -> String {
    if subject.starts_with("did:") {
        return subject.to_string();
    }
    match vlatproto::syntax::parse_space_uri(subject).and_then(|u| u.record) {
        Some((author, _, _)) => author.to_string(),
        None => subject.to_string(),
    }
}

/// A new event on `subject` by `actor`: its row and its index entries.
fn log(app: &App, kind: Kind, subject: &str, cid: Option<&str>, actor: &str, event: Value) -> EventRow {
    let tid = app.tids.next();
    EventRow {
        seq: tid.0,
        event_id: tid.to_string(),
        subject: subject.into(),
        owner: owner_of(subject),
        cid: cid.map(String::from),
        kind,
        actor: actor.into(),
        event,
        created_at: vlatproto::events::now_rfc3339(),
    }
}

fn log_muts(group: &str, e: &EventRow) -> [Mutation; 3] {
    [
        put(event_key(group, e.seq), e.encode()),
        put(subject_event_key(group, &e.subject, e.seq), Vec::new()),
        put(owner_event_key(group, &e.owner, e.seq), Vec::new()),
    ]
}

/// vivarium `open`: a report or an appeal puts its subject in the queue, or
/// reopens it there (a report counts; a `cid` given replaces the one held).
fn open(group: &str, existing: Option<SubjectRow>, e: &EventRow, reports: u64) -> (SubjectRow, Vec<Mutation>) {
    let mut muts = Vec::new();
    let row = match existing {
        None => {
            muts.push(put(queue_key(group, Order::Oldest, e.seq), e.subject.as_bytes().to_vec()));
            muts.push(put(queue_key(group, Order::Newest, e.seq), e.subject.as_bytes().to_vec()));
            SubjectRow {
                seq: e.seq,
                cid: e.cid.clone(),
                status: Status::Open,
                tags: Vec::new(),
                report_count: reports,
                created_at: e.created_at.clone(),
                updated_at: e.created_at.clone(),
                updated_seq: e.seq,
            }
        }
        Some(mut r) => {
            muts.push(del(queue_key(group, Order::Updated, r.updated_seq)));
            r.status = Status::Open;
            if e.cid.is_some() {
                r.cid = e.cid.clone();
            }
            r.report_count += reports;
            r.updated_at = e.created_at.clone();
            r.updated_seq = e.seq;
            r
        }
    };
    muts.push(put(queue_key(group, Order::Updated, row.updated_seq), e.subject.as_bytes().to_vec()));
    muts.push(put(subject_key(group, &e.subject), row.encode()));
    (row, muts)
}

// ---- subjects ------------------------------------------------------------------

/// A subject: an account, or a record in one of the group's live spaces.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Subject {
    uri: String,
    /// The record's space, author and collection.
    record: Option<(SpaceRef, String, String)>,
}

impl Subject {
    /// The space whose readers see the subject, and where its labels go.
    fn space(&self, group: &str) -> SpaceRef {
        match &self.record {
            Some((space, _, _)) => space.clone(),
            None => members_space(group),
        }
    }
}

/// vivarium `parse`: an account DID, or the URI of a record in one of the
/// group's live spaces.
fn parse(view: &GroupView, subject: &str) -> Option<Subject> {
    if subject.starts_with("did:") {
        return vlatproto::syntax::valid_did(subject).then(|| Subject { uri: subject.into(), record: None });
    }
    let u = vlatproto::syntax::parse_space_uri(subject)?;
    let (author, collection, _) = u.record?;
    let space = SpaceRef::new(u.authority, u.space_type, u.skey);
    if u.authority != view.did || view.policy(&space).is_none() {
        return None;
    }
    Some(Subject { uri: u.to_string(), record: Some((space, author.into(), collection.into())) })
}

/// vivarium `inGroup`: is the subject the group's to moderate? A record in
/// its spaces is; an account is while it's a member, and after if it has
/// a history here or ever wrote in the members space.
async fn in_group(app: &App, view: &GroupView, subject: &str) -> XResult<Subject> {
    let s = parse(view, subject).ok_or_else(not_in_group)?;
    if s.record.is_some() || subject == view.did || view.membership(subject).await?.is_some() {
        return Ok(s);
    }
    if !indexed(app, &view.did, subject_prefix(&view.did, subject)).await?.is_empty() {
        return Ok(s);
    }
    let p = app.partition(&view.did)?;
    let sid = state::space_id(&members_space(&view.did).uri());
    for k in [state::space_writer_key(&view.did, &sid, subject), state::space_removed_key(&view.did, &sid, subject)] {
        if p.db.get(k).await.map_err(XrpcError::from_err)?.is_some() {
            return Ok(s);
        }
    }
    Err(not_in_group())
}

/// vivarium `assertOwn`: the caller's own account, or their record in one
/// of the group's spaces.
fn own(view: &GroupView, caller: &str, uri: &str) -> XResult<Subject> {
    let s = parse(view, uri).ok_or_else(not_yours)?;
    let theirs = match &s.record {
        Some((_, author, _)) => author == caller,
        None => uri == caller,
    };
    if !theirs {
        return Err(not_yours());
    }
    Ok(s)
}

/// The labeler record's list `key` takes `value` (no list: everything).
fn accepts(labeler: &Value, key: &str, value: &str) -> bool {
    match labeler.get(key).and_then(Value::as_array) {
        None => true,
        Some(listed) => listed.iter().any(|v| v.as_str() == Some(value)),
    }
}

// ---- reports and appeals -------------------------------------------------------

/// `org.atgrp.mod.submitReport` input.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReportIn {
    pub group: String,
    pub subject: String,
    pub cid: Option<String>,
    pub reason_type: String,
    pub reason: Option<String>,
    pub rule: Option<String>,
}

/// vivarium `report`, by `reporter` (authenticated by service auth): the
/// subject must be the group's and in a space the reporter reads
/// (`InvalidSubject`), the report one the group's labeler takes (its
/// `reasonTypes`, `subjectTypes`, `subjectCollections`: each, when
/// listed), and a cited `rule` one of the group's. Opens or reopens the
/// subject. Ok(`{eventId, createdAt}`).
pub async fn submit_report(app: &App, reporter: &str, input: &ReportIn) -> XResult<Value> {
    let group = input.group.as_str();
    require(app, group).await?;
    let view = GroupView::load(app, group).await?;
    let subject = in_group(app, &view, &input.subject).await?;
    let space = subject.space(group);
    let readable = match view.policy(&space) {
        Some(policy) => view.space_access(policy, Some(reporter), Access::Read).await?,
        None => false,
    };
    if !readable {
        return Err(not_in_group());
    }
    if let Some(labeler) = view.members_record(&format!("{LABELER}/self")).await? {
        if !accepts(&labeler, "reasonTypes", &input.reason_type) {
            return Err(bad("InvalidRequest", format!("The group does not take reports for {}", input.reason_type)));
        }
        let kind = if subject.record.is_some() { "record" } else { "account" };
        if !accepts(&labeler, "subjectTypes", kind) {
            return Err(bad("InvalidRequest", format!("The group does not take reports of {kind}s")));
        }
        if let Some((_, _, collection)) = &subject.record {
            if !accepts(&labeler, "subjectCollections", collection) {
                return Err(bad("InvalidRequest", format!("The group does not take reports of {collection} records")));
            }
        }
    }
    if let Some(rule) = &input.rule {
        let rkey = rule.rsplit('/').next().unwrap_or_default();
        let want = format!("{}/{group}/{RULE}/{rkey}", members_space(group).uri());
        if *rule != want || view.members_record(&format!("{RULE}/{rkey}")).await?.is_none() {
            return Err(bad("InvalidRequest", format!("Not a rule of this group: {rule}")));
        }
    }
    let cid = subject.record.as_ref().and(input.cid.as_deref());
    let mut event = json!({"reasonType": input.reason_type});
    if let Some(r) = &input.reason {
        event["reason"] = json!(r);
    }
    if let Some(r) = &input.rule {
        event["rule"] = json!(r);
    }
    let _g = lock_of(group).lock().await;
    let e = log(app, Kind::Report, &subject.uri, cid, reporter, event);
    let mut muts = log_muts(group, &e).to_vec();
    muts.extend(open(group, subject_row(app, group, &subject.uri).await?, &e, 1).1);
    write(app, group, muts).await?;
    drop(_g);
    // mails the members who work the queue, if they want it
    crate::xrpc::groups_links::notify_report(app, group, &input.reason_type, subject.record.is_some()).await;
    Ok(json!({"eventId": e.event_id, "createdAt": e.created_at}))
}

/// `org.atgrp.mod.submitAppeal` input.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppealIn {
    pub group: String,
    pub subject: String,
    pub note: Option<String>,
}

fn expired(label: &Value, now: &chrono::DateTime<chrono::Utc>, now_s: &str) -> bool {
    let Some(exp) = label.get("exp").and_then(Value::as_str) else { return false };
    match chrono::DateTime::parse_from_rfc3339(exp) {
        Ok(t) => t <= *now,
        // as vivarium compares them
        Err(_) => exp <= now_s,
    }
}

/// Whether `did` was ever ejected from the group.
async fn ejected(app: &App, group: &str, did: &str) -> XResult<bool> {
    for seq in indexed(app, group, subject_prefix(group, did)).await? {
        if event_row(app, group, seq).await?.is_some_and(|e| e.kind == Kind::Eject) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// vivarium `appeal`, by `caller` (authenticated by service auth): the
/// subject is their account or their record in the group's spaces
/// (`InvalidSubject`), with an unexpired label on it, or (their account)
/// an ejection while they're not a member (`NotAppealable` otherwise).
/// Reopens the subject. Works for former members.
pub async fn submit_appeal(app: &App, caller: &str, input: &AppealIn) -> XResult<Value> {
    let group = input.group.as_str();
    require(app, group).await?;
    let view = GroupView::load(app, group).await?;
    let subject = own(&view, caller, &input.subject)?;
    let now = chrono::Utc::now();
    let now_s = vlatproto::events::now_rfc3339();
    let labeled = view
        .records_in(&subject.space(group), LABEL)
        .await?
        .iter()
        .any(|(_, l)| l.get("uri").and_then(Value::as_str) == Some(&subject.uri) && !expired(l, &now, &now_s));
    let is_ejected = !labeled
        && subject.record.is_none()
        && view.membership(caller).await?.is_none()
        && ejected(app, group, caller).await?;
    if !labeled && !is_ejected {
        return Err(bad("NotAppealable", "The subject has no label or ejection"));
    }
    let event = match &input.note {
        Some(n) => json!({"note": n}),
        None => json!({}),
    };
    let _g = lock_of(group).lock().await;
    let e = log(app, Kind::Appeal, &subject.uri, None, caller, event);
    let mut muts = log_muts(group, &e).to_vec();
    muts.extend(open(group, subject_row(app, group, &subject.uri).await?, &e, 0).1);
    write(app, group, muts).await?;
    Ok(json!({"eventId": e.event_id, "createdAt": e.created_at}))
}

// ---- histories and the queue ----------------------------------------------------

/// A page of a listing: `sort` as the method's lexicon names them (None:
/// its default), `limit` (1 to 100, checked by the caller), `cursor` the
/// last row's seq, in decimal, from the page before.
#[derive(Clone, Debug, Default)]
pub struct Page {
    pub sort: Option<String>,
    pub limit: usize,
    pub cursor: Option<String>,
}

fn sort_of<'a>(page: &'a Page, known: &[&str], default: &'a str) -> XResult<&'a str> {
    let sort = page.sort.as_deref().unwrap_or(default);
    if !known.contains(&sort) {
        return Err(bad("InvalidRequest", format!("sort must be one of {}", known.join(", "))));
    }
    Ok(sort)
}

fn parse_cursor(cursor: Option<&str>) -> XResult<Option<u64>> {
    match cursor {
        None => Ok(None),
        Some(c) => match c.bytes().all(|b| b.is_ascii_digit()).then(|| c.parse::<u64>().ok()).flatten() {
            Some(n) => Ok(Some(n)),
            None => Err(bad("InvalidCursor", "Malformed cursor")),
        },
    }
}

/// A page of the events under an index prefix that `keep` keeps, newest
/// or oldest first, and the next page's cursor (only on a full page, as
/// vivarium).
async fn events(
    app: &App,
    group: &str,
    prefix: Vec<u8>,
    page: &Page,
    keep: impl Fn(&EventRow) -> bool,
) -> XResult<(Vec<EventRow>, Option<String>)> {
    let asc = sort_of(page, &["newest", "oldest"], "newest")? == "oldest";
    let cursor = parse_cursor(page.cursor.as_deref())?;
    let mut seqs = indexed(app, group, prefix).await?;
    if !asc {
        seqs.reverse();
    }
    let mut out = Vec::new();
    for seq in seqs {
        if out.len() >= page.limit {
            break;
        }
        if cursor.is_some_and(|c| if asc { seq <= c } else { seq >= c }) {
            continue;
        }
        if let Some(e) = event_row(app, group, seq).await?.filter(|e| keep(e)) {
            out.push(e);
        }
    }
    let cursor = (out.len() == page.limit && page.limit > 0).then(|| out[out.len() - 1].seq.to_string());
    Ok((out, cursor))
}

fn listing(key: &str, items: Vec<Value>, cursor: Option<String>) -> Value {
    let mut out = json!({ key: items });
    if let Some(c) = cursor {
        out["cursor"] = json!(c);
    }
    out
}

/// vivarium `selfHistory`, for `caller` (authenticated by service auth):
/// the events on their account and records (or on `subject`, one of
/// them: `InvalidSubject` otherwise), without reports, notes, tags or who
/// acted. Works for former members.
pub async fn query_self_history(
    app: &App,
    caller: &str,
    group: &str,
    subject: Option<&str>,
    page: &Page,
) -> XResult<Value> {
    require(app, group).await?;
    if let Some(s) = subject {
        own(&GroupView::load(app, group).await?, caller, s)?;
    }
    let keep = |e: &EventRow| e.kind.told_to_subject() && subject.is_none_or(|s| e.subject == s);
    let (events, cursor) = events(app, group, owner_prefix(group, caller), page, keep).await?;
    Ok(listing("events", events.iter().map(|e| e.view(true)).collect(), cursor))
}

/// `org.atgrp.mod.querySubjects` filters.
#[derive(Clone, Debug, Default)]
pub struct SubjectsQ {
    pub status: Option<String>,
    /// Subjects with any of these tags.
    pub tags: Vec<String>,
    pub page: Page,
}

/// vivarium `querySubjects`, as `group` for a member holding `actor`
/// (`authModerate`): the queue, `oldest` (default), `newest` or `updated`
/// first, filtered by status and tags.
pub async fn query_subjects(app: &App, group: &str, actor: &Held, q: &SubjectsQ) -> XResult<Value> {
    require(app, group).await?;
    allows_rpc(app, actor, QUERY_SUBJECTS)?;
    let order = match sort_of(&q.page, &["oldest", "newest", "updated"], "oldest")? {
        "oldest" => Order::Oldest,
        "newest" => Order::Newest,
        _ => Order::Updated,
    };
    let cursor = parse_cursor(q.page.cursor.as_deref())?;
    let status = q.status.as_deref().map(Status::parse).transpose()?;
    let prefix = state::group_mod_key(group, order.tag(), &[]);
    let start = match (cursor, order.inverted()) {
        (None, _) => prefix.clone(),
        // past the cursor's own entry
        (Some(c), false) => match c.checked_add(1) {
            Some(n) => queue_key(group, order, n),
            None => return Ok(listing("subjects", Vec::new(), None)),
        },
        (Some(0), true) => return Ok(listing("subjects", Vec::new(), None)),
        (Some(c), true) => queue_key(group, order, c - 1),
    };
    let p = app.partition(group)?;
    let end = vlsync_store::keys::prefix_end(&prefix);
    let mut iter = p.db.scan(start..end).await.map_err(XrpcError::from_err)?;
    let mut out = Vec::new();
    let mut last = 0;
    while out.len() < q.page.limit {
        let Some(kv) = iter.next().await.map_err(XrpcError::from_err)? else { break };
        let tail: [u8; 8] = kv.key[prefix.len()..].try_into().map_err(XrpcError::from_err)?;
        let n = u64::from_be_bytes(tail);
        let seq = if order.inverted() { u64::MAX - n } else { n };
        let subject = String::from_utf8(kv.value.to_vec()).map_err(XrpcError::from_err)?;
        let Some(row) = subject_row(app, group, &subject).await? else { continue };
        // an entry the subject moved on from (updated since)
        let current = if order == Order::Updated { row.updated_seq } else { row.seq };
        if seq != current {
            continue;
        }
        if status.is_some_and(|s| s != row.status)
            || (!q.tags.is_empty() && !row.tags.iter().any(|t| q.tags.contains(t)))
        {
            continue;
        }
        last = seq;
        out.push(row.view(&subject));
    }
    let cursor = (out.len() == q.page.limit && q.page.limit > 0).then(|| last.to_string());
    Ok(listing("subjects", out, cursor))
}

/// vivarium `subjectHistory`, as `group` for a member holding `actor`:
/// every event on `subject` (`cid`: only those about that version),
/// naming who acted.
pub async fn query_subject_history(
    app: &App,
    group: &str,
    actor: &Held,
    subject: &str,
    cid: Option<&str>,
    page: &Page,
) -> XResult<Value> {
    require(app, group).await?;
    allows_rpc(app, actor, QUERY_SUBJECT_HISTORY)?;
    let view = GroupView::load(app, group).await?;
    let s = in_group(app, &view, subject).await?;
    let keep = |e: &EventRow| cid.is_none_or(|c| e.cid.as_deref() == Some(c));
    let (events, cursor) = events(app, group, subject_prefix(group, &s.uri), page, keep).await?;
    Ok(listing("events", events.iter().map(|e| e.view(false)).collect(), cursor))
}

/// The group's whole moderation history, oldest first, as JSON lines: each
/// event's `org.atgrp.mod.defs#eventView`, naming who acted, for a member
/// holding `actor` whose roles may query the queue (`authModerate`). Not
/// in the spec (it leaves exports to hosts); vlpds's own.
pub async fn export_history(app: &App, group: &str, actor: &Held) -> XResult<Vec<u8>> {
    require(app, group).await?;
    allows_rpc(app, actor, QUERY_SUBJECTS)?;
    let p = app.partition(group)?;
    let prefix = state::group_mod_key(group, b'e', &[]);
    let end = vlsync_store::keys::prefix_end(&prefix);
    let mut iter = p.db.scan(prefix..end).await.map_err(XrpcError::from_err)?;
    let mut out = Vec::new();
    while let Some(kv) = iter.next().await.map_err(XrpcError::from_err)? {
        let e = EventRow::decode(&kv.value).map_err(XrpcError::from_err)?;
        serde_json::to_writer(&mut out, &e.view(false)).map_err(XrpcError::from_err)?;
        out.push(b'\n');
    }
    Ok(out)
}

/// `org.atgrp.mod.updateSubject` input.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateIn {
    pub subject: String,
    pub cid: Option<String>,
    pub status: Option<String>,
    pub note: Option<String>,
    #[serde(default)]
    pub add_tags: Vec<String>,
    #[serde(default)]
    pub remove_tags: Vec<String>,
}

/// A tag: label value syntax, `[a-z-]+`.
pub fn valid_tag(t: &str) -> bool {
    !t.is_empty() && t.bytes().all(|b| b.is_ascii_lowercase() || b == b'-')
}

fn dedup(v: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::with_capacity(v.len());
    for s in v {
        if !out.contains(s) {
            out.push(s.clone());
        }
    }
    out
}

/// vivarium `updateSubject`, as `group` by `member` holding `actor`: a
/// status change or a note (a note alone is a `note`, the moderators'
/// own; a changed status a `status` event, told to the subject), then tags
/// added and removed (a `tag` event). The subject must have been reported
/// or appealed (`SubjectNotFound`). Ok(its `subjectView`).
pub async fn update_subject(app: &App, group: &str, member: &str, actor: &Held, input: &UpdateIn) -> XResult<Value> {
    require(app, group).await?;
    allows_rpc(app, actor, UPDATE_SUBJECT)?;
    let view = GroupView::load(app, group).await?;
    let uri = in_group(app, &view, &input.subject).await?.uri;
    for tag in &input.add_tags {
        if !valid_tag(tag) {
            return Err(bad("InvalidRequest", format!("Invalid tag: {tag} (lowercase letters and \"-\")")));
        }
    }
    let wanted = input.status.as_deref().map(Status::parse).transpose()?;
    let _g = lock_of(group).lock().await;
    let Some(mut row) = subject_row(app, group, &uri).await? else {
        return Err(bad("SubjectNotFound", "The subject has never been reported"));
    };
    let status = wanted.unwrap_or(row.status);
    let cid = input.cid.as_deref();
    let mut muts = Vec::new();
    let mut last = None;
    if status != row.status || input.note.is_some() {
        let kind = if status == row.status { Kind::Note } else { Kind::Status };
        let mut event = json!({"status": status.as_str()});
        if let Some(n) = &input.note {
            event["note"] = json!(n);
        }
        let e = log(app, kind, &uri, cid, member, event);
        muts.extend(log_muts(group, &e));
        last = Some(e);
    }
    let add: Vec<String> = dedup(&input.add_tags).into_iter().filter(|t| !row.tags.contains(t)).collect();
    let remove: Vec<String> =
        dedup(&input.remove_tags).into_iter().filter(|t| row.tags.contains(t) && !add.contains(t)).collect();
    if !add.is_empty() || !remove.is_empty() {
        let mut event = json!({});
        if !add.is_empty() {
            event["add"] = json!(add);
        }
        if !remove.is_empty() {
            event["remove"] = json!(remove);
        }
        let e = log(app, Kind::Tag, &uri, cid, member, event);
        muts.extend(log_muts(group, &e));
        last = Some(e);
    }
    if let Some(e) = last {
        muts.push(del(queue_key(group, Order::Updated, row.updated_seq)));
        row.status = status;
        row.tags.retain(|t| !remove.contains(t));
        row.tags.extend(add);
        row.updated_at = e.created_at;
        row.updated_seq = e.seq;
        muts.push(put(queue_key(group, Order::Updated, row.updated_seq), uri.as_bytes().to_vec()));
        muts.push(put(subject_key(group, &uri), row.encode()));
        write(app, group, muts).await?;
    }
    Ok(row.view(&uri))
}

// ---- events from writes ----------------------------------------------------------

/// After a batch as the group committed: each label written or deleted
/// (`Effects.labels`) is logged on its subject, and each membership a
/// member deleted (`Effects.removed` with an `actor`) is an ejection
/// (vivarium `labeled`, `ejected`). `actor`: the member acting, or None for
/// the host (whose label writes are the group's; a host's membership delete,
/// such as leaving, is no ejection). Neither opens a subject. Failures are
/// logged: the write stands.
pub async fn record_effects(app: &App, group: &str, actor: Option<&str>, effects: &Effects) {
    let by = actor.unwrap_or(group);
    let mut muts = Vec::new();
    for l in &effects.labels {
        let mut event = json!({"uri": l.label, "val": l.val});
        if l.deleted {
            event["deleted"] = json!(true);
        }
        let e = log(app, Kind::Label, &l.uri, l.cid.as_deref(), by, event);
        muts.extend(log_muts(group, &e));
    }
    if let Some(member) = actor {
        for did in &effects.removed {
            let e = log(app, Kind::Eject, did, None, member, json!({}));
            muts.extend(log_muts(group, &e));
        }
    }
    if let Err(e) = write(app, group, muts).await {
        tracing::warn!(group, "the moderation history missed a batch's labels or ejections: {}", e.message);
    }
}

/// Test hook: one batch in `space` as `group`, by `member` with what their
/// roles hold now (None: the host), without a session, checked and
/// guarded as [`super::join::write_checked`] does, then the follow-ups a
/// write as the group gets ([`super::join::follow_up`],
/// [`record_effects`]), as `xrpc::group_acting` runs them. A non-member
/// holds nothing (403 `Forbidden`).
#[doc(hidden)]
pub async fn write_as_for_test(
    app: &App,
    group: &str,
    member: Option<&str>,
    space: &SpaceRef,
    writes: Vec<super::join::GroupWrite>,
) -> XResult<Effects> {
    require(app, group).await?;
    let writes = std::sync::Arc::new(writes);
    let effects = crate::xrpc::space::with_group_retry(|| {
        let writes = writes.clone();
        async move {
            let view = GroupView::load(app, group).await?;
            let held = match member {
                Some(m) => Some(view.held(m).await?.ok_or_else(|| XrpcError {
                    status: StatusCode::FORBIDDEN,
                    error: "Forbidden".into(),
                    message: "Your roles in the group do not allow this operation".into(),
                })?),
                None => None,
            };
            let batch = writes
                .iter()
                .map(|w| super::join::GroupWrite {
                    action: w.action,
                    collection: w.collection.clone(),
                    rkey: w.rkey.clone(),
                    value: w.value.clone(),
                })
                .collect();
            Ok(super::join::write_checked(app, &view, space, held.as_ref(), batch).await?.1)
        }
    })
    .await?;
    super::join::follow_up(app, group, &effects).await;
    record_effects(app, group, member, &effects).await;
    Ok(effects)
}

#[cfg(test)]
mod tests {
    use super::*;

    const G: &str = "did:plc:g";

    #[test]
    fn rows_round_trip() {
        let s = SubjectRow {
            seq: 7,
            cid: None,
            status: Status::Open,
            tags: vec!["escalated".into()],
            report_count: 1,
            created_at: "2026-10-01T00:00:00.000Z".into(),
            updated_at: "2026-10-01T00:00:00.000Z".into(),
            updated_seq: 9,
        };
        assert_eq!(SubjectRow::decode(&s.encode()).unwrap(), s);
        assert_eq!(
            String::from_utf8(s.encode()).unwrap(),
            r#"{"seq":7,"status":"open","tags":["escalated"],"reportCount":1,"createdAt":"2026-10-01T00:00:00.000Z","updatedAt":"2026-10-01T00:00:00.000Z","updatedSeq":9}"#
        );
        assert_eq!(
            s.view("did:plc:a"),
            json!({"subject": "did:plc:a", "status": "open", "createdAt": "2026-10-01T00:00:00.000Z",
                   "updatedAt": "2026-10-01T00:00:00.000Z", "reportCount": 1, "tags": ["escalated"]})
        );
        let e = EventRow {
            seq: 7,
            event_id: "3jzfcijpj2z2a".into(),
            subject: "did:plc:a".into(),
            owner: "did:plc:a".into(),
            cid: None,
            kind: Kind::Note,
            actor: "did:plc:m".into(),
            event: json!({"status": "open", "note": "between us"}),
            created_at: "2026-10-01T00:00:00.000Z".into(),
        };
        assert_eq!(EventRow::decode(&e.encode()).unwrap(), e);
        assert!(String::from_utf8(e.encode()).unwrap().contains(r#""kind":"note""#));
        let v = e.view(false);
        assert_eq!(
            v["event"],
            json!({"$type": "org.atgrp.mod.defs#statusEvent", "status": "open", "note": "between us"})
        );
        assert_eq!(v["createdBy"], "did:plc:m");
        let own = e.view(true);
        assert_eq!(own["event"], json!({"$type": "org.atgrp.mod.defs#statusEvent", "status": "open"}));
        assert!(own.get("createdBy").is_none());
    }

    #[test]
    fn keys_order_and_sweep_with_the_group() {
        let (a, b) = (queue_key(G, Order::Oldest, 10), queue_key(G, Order::Oldest, 11));
        assert!(a < b);
        let (a, b) = (queue_key(G, Order::Newest, 10), queue_key(G, Order::Newest, 11));
        assert!(b < a);
        let (a, b) = (queue_key(G, Order::Updated, 10), queue_key(G, Order::Updated, 11));
        assert!(b < a);
        let all = [
            subject_key(G, "did:plc:a"),
            queue_key(G, Order::Oldest, 1),
            event_key(G, 1),
            subject_event_key(G, "did:plc:a", 1),
            owner_event_key(G, "did:plc:a", 1),
        ];
        for k in &all {
            assert!(state::is_space_key(k));
            assert!(k.starts_with(&state::space_did_prefix(state::SPACE_MOD_FAMILY, G)));
        }
        // one subject's index entries are not another's
        assert!(!subject_event_key(G, "did:plc:ab", 1).starts_with(&subject_prefix(G, "did:plc:a")));
        assert!(subject_event_key(G, "did:plc:a", 1).starts_with(&subject_prefix(G, "did:plc:a")));
    }

    #[test]
    fn kinds_and_tags() {
        let told: Vec<Kind> =
            [Kind::Report, Kind::Appeal, Kind::Status, Kind::Note, Kind::Tag, Kind::Label, Kind::Eject]
                .into_iter()
                .filter(|k| k.told_to_subject())
                .collect();
        assert_eq!(told, [Kind::Appeal, Kind::Status, Kind::Label, Kind::Eject]);
        assert!(valid_tag("escalated") && valid_tag("needs-review"));
        assert!(!valid_tag("Not OK") && !valid_tag("") && !valid_tag("a1"));
        assert_eq!(owner_of("did:plc:a"), "did:plc:a");
        assert_eq!(
            owner_of("at:space/did:plc:g/com.example.forum/general/did:plc:b/com.example.thread/one"),
            "did:plc:b"
        );
        assert!(matches!(parse_cursor(Some("12")), Ok(Some(12))));
        for bad in ["x", "-1", "1.5", "99999999999999999999999"] {
            assert!(matches!(parse_cursor(Some(bad)), Err(e) if e.error == "InvalidCursor"));
        }
    }
}
