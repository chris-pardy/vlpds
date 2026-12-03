//! Accounts here as members of groups anywhere (`--groups`): the member's
//! side of Atmosphere Groups, for groups hosted on this server and on any
//! other group host alike.
//!
//! - **Where a group is.** A group on this node is served in process. Any
//!   other is found from its DID document: its `#atgrp` service if it lists
//!   one, else its `#atproto_pds` (the group's host), whose
//!   `describeServer` names the host's service DID, whose own document must
//!   list `#atgrp` at the same origin ([`remote_host`], cached). The same
//!   lookup lets `atproto-proxy: <group DID>#atgrp` reach the group's host
//!   (`crate::xrpc::proxy`).
//! - **Person methods** (`requestJoin`, `cancelJoinRequest`, `leaveGroup`,
//!   `mod.submitAppeal`, `mod.querySelfHistory`) go to the host with the
//!   member's service auth: `aud` `<host service DID>#atgrp`, `lxm` the
//!   method, a fresh `jti` each call (a group host claims each once).
//! - **Confirmations.** `org.atgrp.confirmation/self` is the member's own
//!   record, in their repo for the group's members space. The account page
//!   writes it once the member is admitted (at once, when a pending
//!   request turns out answered, or by a join link) and deletes it when
//!   they leave; a group made here gets its founder's. The
//!   member's PDS tells the group's host as it tells any space authority.
//! - **Reading a group elsewhere.** The member reads the group's records
//!   (`about`, `config`, their own `membership`) from the group's host as a
//!   syncer does: a delegation token minted here, a space credential from
//!   the host bound to a key made for it, a signed `getRecord` whose MAC is
//!   checked against the group's KEM key. Invites in the member's inbox are
//!   read from each writing group's host with a credential the member (the
//!   inbox's authority) issues itself.
//! - **The inbox's guard** ([`inbox_admits`]): a group the member blocked
//!   can't write in their `org.atgrp.inbox/self` again, and a new group is
//!   refused once [`INBOX_MAX_GROUPS`] groups write there.
//!
//! Storage (private, routed by the member's DID, so deleting the account
//! deletes them): `grpjoin/{group}` a pending request to a group hosted
//! elsewhere (JSON: createdAt, message?); `grpblock/{group}` a blocked
//! group (JSON: at); `grpignore/{group}` invites the member ignored (JSON:
//! uris).
//!
//! These methods route by the caller (their session's DID) on a cluster:
//! writing the confirmation, the hints and the inbox's writer set are the
//! member's. A group on another node of the cluster is reached over HTTP,
//! as any other host.

use std::collections::{BTreeSet, HashMap};
use std::sync::LazyLock;
use std::time::{Duration, Instant};

use super::authn::Auth;
use super::space::Space;
use super::*;
use crate::groups::join::{self, RequestJoinIn};
use crate::groups::model::{
    did_to_record_key, SpaceRef, ABOUT, CONFIG, CONFIRMATION, INBOX_SPACE, INVITE, MEMBERSHIP, MEMBERS_SPACE,
    META_SPACE,
};
use crate::groups::moderation as m;
use crate::groups::view::members_space;
use crate::space::repo::{SpaceOp, SpaceWrite};
use crate::space::token::{self, TokenType};

pub fn routes() -> Router<Arc<App>> {
    Router::new()
        .route("/xrpc/vlpds.groups.getRemoteGroup", get(get_remote_group))
        .route("/xrpc/vlpds.groups.ignoreInvite", post(ignore_invite))
        .route("/xrpc/vlpds.groups.blockGroup", post(block_group))
        .route("/xrpc/vlpds.groups.unblockGroup", post(unblock_group))
        .route("/xrpc/vlpds.groups.querySelfHistory", get(query_self_history))
        .route("/xrpc/vlpds.groups.submitAppeal", post(submit_appeal))
}

/// Most groups that may write in one inbox: a new one past this is refused.
pub const INBOX_MAX_GROUPS: usize = 200;
/// Most invites from one group the account page shows (the newest).
pub const INVITES_PER_GROUP: usize = 3;
/// Most groups elsewhere one listing reads.
const REMOTE_MAX: usize = 200;
/// Most invite URIs remembered as ignored, per group.
const IGNORED_MAX: usize = 50;

const PENDING: &str = "grpjoin/";
const BLOCKED: &str = "grpblock/";
const IGNORED: &str = "grpignore/";

const CALL_TIMEOUT: Duration = Duration::from_secs(10);
/// One group's part of a listing.
const LISTING_TIMEOUT: Duration = Duration::from_secs(8);
const MAX_BODY: usize = 1 << 20;

fn group_not_found(group: &str) -> XrpcError {
    XrpcError::bad("GroupNotFound", format!("No group host answers for {group}"))
}

fn upstream(message: impl Into<String>) -> XrpcError {
    XrpcError { status: StatusCode::BAD_GATEWAY, error: "UpstreamFailure".into(), message: message.into() }
}

fn valid_group(group: &str) -> XResult<()> {
    match vlatproto::syntax::valid_did(group) {
        true => Ok(()),
        false => Err(XrpcError::bad("InvalidRequest", format!("Invalid DID: {group}"))),
    }
}

// --- where a group is ---

/// Whether `group` is a group whose shard this node holds: its methods
/// run in process.
pub(super) async fn here(app: &App, group: &str) -> bool {
    app.partition(group).is_ok()
        && matches!(super::server::account_if_exists(app, group).await, Ok(Some(a)) if crate::groups::is_group(&a))
}

/// A group's host, as the member side reaches it.
#[derive(Clone, Debug)]
pub struct Host {
    /// The host's service DID: person methods' `aud` is `<it>#atgrp`.
    pub service: String,
    /// Its `#atgrp` endpoint.
    pub endpoint: String,
    /// The group's `#atproto_pds`: where its repo and spaces are read.
    pub pds: String,
}

const HOST_TTL: Duration = Duration::from_secs(600);
const HOSTS_MAX: usize = 4096;

static HOSTS: LazyLock<parking_lot::Mutex<HashMap<String, (Arc<Host>, Instant)>>> =
    LazyLock::new(|| parking_lot::Mutex::new(HashMap::new()));

/// `group`'s host, from its DID document (cached 10 min): its `#atgrp`
/// service, else its `#atproto_pds` when that host's service DID lists
/// `#atgrp` at the same origin. `GroupNotFound` when neither.
pub async fn remote_host(app: &App, group: &str) -> XResult<Arc<Host>> {
    valid_group(group)?;
    if let Some((h, at)) = HOSTS.lock().get(group) {
        if at.elapsed() < HOST_TTL {
            return Ok(h.clone());
        }
    }
    let h = Arc::new(discover(app, group).await?);
    let mut hosts = HOSTS.lock();
    if hosts.len() >= HOSTS_MAX {
        hosts.retain(|_, (_, at)| at.elapsed() < HOST_TTL);
        if hosts.len() >= HOSTS_MAX {
            hosts.clear();
        }
    }
    hosts.insert(group.to_string(), (h.clone(), Instant::now()));
    Ok(h)
}

fn origin(url: &str) -> Option<String> {
    reqwest::Url::parse(url).ok().map(|u| u.origin().ascii_serialization())
}

async fn discover(app: &App, group: &str) -> XResult<Host> {
    let doc = super::proxy::resolve_did(app, group).await.map_err(|_| group_not_found(group))?;
    let pds = vlatproto::did_resolver::service_endpoint(&doc, "atproto_pds").ok_or_else(|| group_not_found(group))?;
    if let Some(endpoint) = vlatproto::did_resolver::service_endpoint(&doc, "atgrp") {
        return Ok(Host { service: group.to_string(), endpoint, pds });
    }
    let url = format!("{}/xrpc/com.atproto.server.describeServer", pds.trim_end_matches('/'));
    let rb = request(app, reqwest::Method::GET, &url)?;
    let (status, _, v) = send(rb).await?;
    let service = v["did"]
        .as_str()
        .filter(|d| status.is_success() && vlatproto::syntax::valid_did(d))
        .ok_or_else(|| group_not_found(group))?
        .to_string();
    let sdoc = super::proxy::resolve_did(app, &service).await.map_err(|_| group_not_found(group))?;
    let endpoint = vlatproto::did_resolver::service_endpoint(&sdoc, "atgrp").ok_or_else(|| group_not_found(group))?;
    if origin(&endpoint).is_none() || origin(&endpoint) != origin(&pds) {
        return Err(group_not_found(group));
    }
    Ok(Host { service, endpoint, pds })
}

/// The handle a DID document claims (unverified: shown, never trusted).
fn handle_in(doc: &J) -> Option<String> {
    doc["alsoKnownAs"].as_array()?.iter().filter_map(|a| a.as_str()?.strip_prefix("at://")).next().map(String::from)
}

async fn handle_of(app: &App, did: &str) -> Option<String> {
    let doc = super::proxy::resolve_did(app, did).await.ok()?;
    handle_in(&doc)
}

// --- HTTP ---

fn request(app: &App, method: reqwest::Method, url: &str) -> XResult<reqwest::RequestBuilder> {
    let rb = vlatproto::http::guarded(app.config.dev_mode).request(method, url).map_err(upstream)?;
    Ok(rb.timeout(CALL_TIMEOUT))
}

/// The answer, its body read to [`MAX_BODY`] as JSON (`{}` if it isn't).
async fn send(rb: reqwest::RequestBuilder) -> XResult<(StatusCode, reqwest::header::HeaderMap, J)> {
    let mut r =
        rb.send().await.map_err(|e| upstream(format!("the group's host is unreachable: {}", e.without_url())))?;
    let status = StatusCode::from_u16(r.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
    let headers = r.headers().clone();
    let mut buf = Vec::new();
    while let Some(c) = r.chunk().await.map_err(|e| upstream(format!("reading the answer: {}", e.without_url())))? {
        if buf.len() + c.len() > MAX_BODY {
            return Err(upstream("the group's host answered too much"));
        }
        buf.extend_from_slice(&c);
    }
    Ok((status, headers, serde_json::from_slice(&buf).unwrap_or_else(|_| json!({}))))
}

/// A refusal from the group's host as the account page shows it: its
/// error name and message for a 4xx (an auth failure there is an upstream
/// failure here, never a signed-out page), else an upstream failure.
fn refusal(status: StatusCode, v: &J) -> XrpcError {
    let message = v["message"].as_str().unwrap_or_default().to_string();
    match status.as_u16() {
        401 => upstream(format!("the group's host refused this server's service auth: {message}")),
        400..=499 => XrpcError {
            status,
            error: v["error"].as_str().unwrap_or("InvalidRequest").to_string(),
            message: if message.is_empty() { format!("the group's host answered {status}") } else { message },
        },
        _ => upstream(format!("the group's host answered {status}")),
    }
}

/// `lxm` at the group's host, as `me` by service auth: a GET with `query`,
/// else a POST of `body`.
pub(super) async fn call_host(
    app: &App,
    me: &str,
    host: &Host,
    lxm: &str,
    query: &[(&str, String)],
    body: Option<&J>,
) -> XResult<J> {
    let (key, status) = super::proxy::account_key_status(app, me).await?;
    if status.is_some() {
        return Err(XrpcError::bad("AccountInactive", "this account is not active"));
    }
    let aud = format!("{}#atgrp", host.service);
    let jwt = crate::auth::service_auth_jwt(&key, me, &aud, Some(lxm), 60)
        .map_err(|e| XrpcError::internal(format!("service auth: {e:?}")))?;
    let url = format!("{}/xrpc/{lxm}", host.endpoint.trim_end_matches('/'));
    let method = if body.is_some() { reqwest::Method::POST } else { reqwest::Method::GET };
    let mut rb = request(app, method, &url)?.bearer_auth(jwt);
    if !query.is_empty() {
        rb = rb.query(query);
    }
    if let Some(b) = body {
        rb = rb.json(b);
    }
    let (status, _, v) = send(rb).await?;
    match status.is_success() {
        true => Ok(v),
        false => Err(refusal(status, &v)),
    }
}

// --- reading a group's spaces at its host ---

struct Cred {
    token: String,
    holder: Arc<p256::ecdsa::SigningKey>,
    at: Instant,
}

/// A credential's life as minted here or asked for (the default, 10 min);
/// reused for most of it.
const CRED_SECS: i64 = 600;
const CRED_REUSE: Duration = Duration::from_secs(480);
const CREDS_MAX: usize = 4096;

static CREDS: LazyLock<parking_lot::Mutex<HashMap<(String, String), Cred>>> =
    LazyLock::new(|| parking_lot::Mutex::new(HashMap::new()));

fn holder_did(k: &p256::ecdsa::SigningKey) -> String {
    let mut mk = vec![0x80, 0x24];
    mk.extend_from_slice(k.verifying_key().to_sec1_point(true).as_bytes());
    format!("did:key:z{}", bs58::encode(mk).into_string())
}

/// A space credential for `reader` in `space`, bound to a key made for it:
/// minted here when `reader` is the space's authority (an inbox), else
/// asked of the authority's host with a delegation token minted here.
async fn credential(app: &App, reader: &str, space: &SpaceRef) -> XResult<(String, Arc<p256::ecdsa::SigningKey>)> {
    let uri = space.uri();
    let k = (reader.to_string(), uri.clone());
    if let Some(c) = CREDS.lock().get(&k).filter(|c| c.at.elapsed() < CRED_REUSE) {
        return Ok((c.token.clone(), c.holder.clone()));
    }
    let holder = Arc::new(<p256::ecdsa::SigningKey as p256::elliptic_curve::Generate>::generate());
    let holder_key = holder_did(&holder);
    let (key, status) = super::proxy::account_key_status(app, reader).await?;
    if status.is_some() {
        return Err(XrpcError::bad("AccountInactive", "this account is not active"));
    }
    let now = vlatproto::tid::now_micros() as i64 / 1_000_000;
    let sign = |b: &[u8]| Ok::<_, std::convert::Infallible>(key.sign(b));
    let token = if reader == space.authority {
        let mint = token::Mint {
            iss: reader,
            sub: &uri,
            key_id: Some(&holder_key),
            expires_in_secs: Some(CRED_SECS),
            ..Default::default()
        };
        token::encode(TokenType::Credential, &mint, "ES256K", now, &token::new_jti(), sign)
            .map_err(|e| XrpcError::internal(format!("space credential: {e:?}")))?
    } else {
        let aud = token::space_host_aud(&space.authority);
        let mint = token::Mint { iss: reader, sub: &uri, aud: Some(&aud), ..Default::default() };
        let delegation = token::encode(TokenType::Delegation, &mint, "ES256K", now, &token::new_jti(), sign)
            .map_err(|e| XrpcError::internal(format!("delegation token: {e:?}")))?;
        let pds = pds_of(app, &space.authority).await?;
        let url = format!("{}/xrpc/com.atproto.space.authorizeSpaceSync", pds.trim_end_matches('/'));
        let body = json!({"space": uri, "credentialKey": holder_key, "delegationToken": delegation});
        let (status, _, v) = send(request(app, reqwest::Method::POST, &url)?.json(&body)).await?;
        if !status.is_success() {
            return Err(refusal(status, &v));
        }
        v["credential"].as_str().ok_or_else(|| upstream("the group's host gave no credential"))?.to_string()
    };
    let mut creds = CREDS.lock();
    if creds.len() >= CREDS_MAX {
        creds.retain(|_, c| c.at.elapsed() < CRED_REUSE);
        if creds.len() >= CREDS_MAX {
            creds.clear();
        }
    }
    creds.insert(k, Cred { token: token.clone(), holder: holder.clone(), at: Instant::now() });
    Ok((token, holder))
}

fn forget_credential(reader: &str, space: &SpaceRef) {
    CREDS.lock().remove(&(reader.to_string(), space.uri()));
}

async fn pds_of(app: &App, did: &str) -> XResult<String> {
    let doc = super::proxy::resolve_did(app, did).await.map_err(|_| group_not_found(did))?;
    vlatproto::did_resolver::service_endpoint(&doc, "atproto_pds").ok_or_else(|| group_not_found(did))
}

fn signed(
    rb: reqwest::RequestBuilder,
    credential: &str,
    holder: &p256::ecdsa::SigningKey,
    audience: &str,
) -> reqwest::RequestBuilder {
    use p256::ecdsa::signature::Signer;
    let headers = crate::space::httpsig::headers(credential, audience, |b| {
        let sig: p256::ecdsa::Signature = holder.sign(b);
        sig.to_bytes().into()
    });
    headers.into_iter().fold(rb, |rb, (k, v)| rb.header(k, v))
}

/// `repo`'s record `collection/rkey` in `space`, read by `reader` at
/// `repo`'s host, its MAC checked against `repo`'s KEM key. Ok(None): not
/// there. Err: unreadable (the host refused `reader` a credential, say).
async fn get_record(
    app: &App,
    reader: &str,
    space: &SpaceRef,
    repo: &str,
    collection: &str,
    rkey: &str,
) -> XResult<Option<J>> {
    let (cred, holder) = credential(app, reader, space).await?;
    let doc = super::proxy::resolve_did(app, repo).await.map_err(|_| group_not_found(repo))?;
    let pds = vlatproto::did_resolver::service_endpoint(&doc, "atproto_pds").ok_or_else(|| group_not_found(repo))?;
    let kem = crate::space::mac::kem_key_of(&doc).ok_or_else(|| upstream("the group publishes no KEM key"))?;
    let (share, secret) = crate::space::mac::encapsulate(&kem).map_err(|e| upstream(e.0))?;
    let url = format!("{}/xrpc/com.atproto.space.getRecord", pds.trim_end_matches('/'));
    let uri = space.uri();
    let rb = request(app, reqwest::Method::GET, &url)?
        .query(&[("space", uri.as_str()), ("repo", repo), ("collection", collection), ("rkey", rkey)])
        .header(
            crate::space::mac::ACCEPT_SIGNATURE,
            crate::space::mac::format_request(crate::space::mac::Profile::Record, &share),
        );
    let (status, headers, v) = send(signed(rb, &cred, &holder, repo)).await?;
    if !status.is_success() {
        if v["error"] == "RecordNotFound" {
            return Ok(None);
        }
        forget_credential(reader, space);
        return Err(refusal(status, &v));
    }
    let want = format!("{uri}/{repo}/{collection}/{rkey}");
    let (got, cid) = (v["uri"].as_str().unwrap_or_default(), v["cid"].as_str().unwrap_or_default());
    let header = |name: &str| {
        let lines: Vec<&str> = headers.get_all(name).iter().filter_map(|v| v.to_str().ok()).collect();
        (!lines.is_empty()).then(|| lines.join(", "))
    };
    if crate::state::current_space_uri(got) != want
        || crate::space::mac::verify_record(got, cid, &share, &secret, &header).is_err()
    {
        return Err(upstream("the group's record doesn't verify"));
    }
    Ok(Some(v["value"].clone()))
}

/// Up to 100 of `repo`'s records in `collection` in `space`, newest path
/// first, read by `reader` at `repo`'s host: (rkey, value).
async fn list_records(
    app: &App,
    reader: &str,
    space: &SpaceRef,
    repo: &str,
    collection: &str,
) -> XResult<Vec<(String, J)>> {
    let (cred, holder) = credential(app, reader, space).await?;
    let pds = pds_of(app, repo).await?;
    let url = format!("{}/xrpc/com.atproto.space.listRecords", pds.trim_end_matches('/'));
    let uri = space.uri();
    let rb = request(app, reqwest::Method::GET, &url)?.query(&[
        ("space", uri.as_str()),
        ("repo", repo),
        ("collection", collection),
        ("limit", "100"),
    ]);
    let (status, _, v) = send(signed(rb, &cred, &holder, repo)).await?;
    if !status.is_success() {
        forget_credential(reader, space);
        return Err(refusal(status, &v));
    }
    // each names its `collection` and `rkey` (the reference's form; a
    // `uri` instead, as a repo listing has it, is taken too)
    let prefix = format!("{uri}/{repo}/{collection}/");
    Ok(v["records"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|r| {
            let rkey = match (r["collection"].as_str(), r["rkey"].as_str(), r["uri"].as_str()) {
                (Some(c), Some(k), _) if c == collection => k.to_string(),
                (None, None, Some(u)) => crate::state::current_space_uri(u).strip_prefix(&prefix)?.to_string(),
                _ => return None,
            };
            vlatproto::syntax::valid_rkey(&rkey).then(|| (rkey, r["value"].clone()))
        })
        .collect())
}

// --- confirmations ---

fn confirmation_path() -> String {
    format!("{CONFIRMATION}/self")
}

/// Whether `member` (on this node) holds a confirmation for `group`.
async fn has_confirmation(app: &App, member: &str, group: &str) -> XResult<bool> {
    let p = app.partition(member)?;
    let sid = crate::state::space_id(&members_space(group).uri());
    let k = crate::state::space_record_key(member, &sid, &confirmation_path());
    Ok(p.db.get(k).await.map_err(XrpcError::from_err)?.is_some())
}

/// Writes `member`'s `org.atgrp.confirmation/self` in `group`'s members
/// space, unless it's there: the member's side of their membership. The
/// group's host hears of it as any space authority does.
pub(crate) async fn confirm(app: &App, member: &str, group: &str) -> XResult<()> {
    if has_confirmation(app, member, group).await? {
        return Ok(());
    }
    let v = json!({"$type": CONFIRMATION, "createdAt": vlatproto::events::now_rfc3339()});
    let cbor = Value::from_json(&v).map_err(XrpcError::from_err)?;
    crate::lexicon::validate_record(CONFIRMATION, "self", &cbor, Some(true), None)
        .map_err(|e| XrpcError::internal(format!("{CONFIRMATION}: {e}")))?;
    let bytes: Bytes = cbor.to_cbor().into();
    let w = SpaceWrite::Update {
        collection: CONFIRMATION.into(),
        rkey: "self".into(),
        cid: Cid::dag_cbor(&bytes),
        bytes,
        blobs: Vec::new(),
        must_exist: false,
        put: None,
    };
    let space = Space::parse(&members_space(group).uri())?;
    super::space::submit_space(app, member, &space, SpaceOp::Write { writes: vec![w] }).await?;
    Ok(())
}

/// Deletes `member`'s confirmation for `group`, if they have one.
pub(crate) async fn unconfirm(app: &App, member: &str, group: &str) -> XResult<()> {
    if !has_confirmation(app, member, group).await? {
        return Ok(());
    }
    let w = SpaceWrite::Delete { collection: CONFIRMATION.into(), rkey: "self".into(), must_exist: false };
    let space = Space::parse(&members_space(group).uri())?;
    super::space::submit_space(app, member, &space, SpaceOp::Write { writes: vec![w] }).await?;
    Ok(())
}

/// [`confirm`] for a member admitted where the group is, when their
/// account is on this node: a group's founder (a group made here, by
/// `prompt=create`, the account page or the operator), or a member who
/// joined by link. Logged, never failed: they're in.
pub(crate) async fn confirm_if_here(app: &App, member: &str, group: &str) {
    if app.partition(member).is_err() || !matches!(super::server::account_if_exists(app, member).await, Ok(Some(_))) {
        return;
    }
    if let Err(e) = confirm(app, member, group).await {
        tracing::warn!(group, "writing a member's confirmation: {}", e.message);
    }
}

/// The groups `member` holds a confirmation for, from their space repos.
async fn confirmed(app: &App, member: &str) -> XResult<Vec<String>> {
    let p = app.partition(member)?;
    let prefix = crate::state::space_did_prefix(crate::state::SPACE_HEAD_FAMILY, member);
    let mut it =
        p.db.scan(prefix.clone()..vlsync_store::keys::prefix_end(&prefix)).await.map_err(XrpcError::from_err)?;
    let mut spaces = Vec::new();
    while let Some(kv) = it.next().await.map_err(XrpcError::from_err)? {
        let head = crate::space::rows::HeadRow::decode(&kv.value).map_err(XrpcError::from_err)?;
        let uri = crate::state::current_space_uri(&head.uri).into_owned();
        let Some(u) = vlatproto::syntax::parse_space_uri(&uri) else { continue };
        if u.space_type == MEMBERS_SPACE && u.skey == "self" && u.authority != member {
            spaces.push(u.authority.to_string());
        }
    }
    let mut out = Vec::new();
    for g in spaces {
        if out.len() >= REMOTE_MAX {
            break;
        }
        if has_confirmation(app, member, &g).await? {
            out.push(g);
        }
    }
    Ok(out)
}

// --- the member's private hints ---

async fn hint(app: &App, me: &str, kind: &str, group: &str) -> XResult<Option<J>> {
    let v = app.get_private(me, &format!("{kind}{group}")).await?;
    Ok(v.and_then(|b| serde_json::from_slice(&b).ok()))
}

async fn set_hint(app: &App, me: &str, kind: &str, group: &str, v: Option<&J>) -> XResult<()> {
    let val = v.map(super::server::to_json_bytes);
    app.put_private(me, vec![super::server::pmut(me, &format!("{kind}{group}"), val)]).await
}

async fn hints(app: &App, me: &str, kind: &str) -> XResult<Vec<(String, J)>> {
    let rows = super::server::scan_private(app, me, kind).await?;
    Ok(rows
        .into_iter()
        .filter_map(|(n, b)| Some((n.strip_prefix(kind)?.to_string(), serde_json::from_slice(&b).ok()?)))
        .collect())
}

async fn forget_hint(app: &App, me: &str, kind: &str, group: &str) {
    if let Err(e) = set_hint(app, me, kind, group, None).await {
        tracing::warn!(group, "dropping a groups hint: {}", e.message);
    }
}

pub(super) async fn blocked(app: &App, me: &str) -> BTreeSet<String> {
    hints(app, me, BLOCKED).await.unwrap_or_default().into_iter().map(|(g, _)| g).collect()
}

/// The invite URIs `me` ignored from `group`.
pub(super) async fn ignored(app: &App, me: &str, group: &str) -> BTreeSet<String> {
    let v = hint(app, me, IGNORED, group).await.ok().flatten().unwrap_or_default();
    v["uris"].as_array().into_iter().flatten().filter_map(|u| u.as_str().map(String::from)).collect()
}

// --- the person methods, for groups anywhere ---

/// `org.atgrp.requestJoin` for `me`, at the group's host. Admitted: their
/// confirmation is written. Pending at a host elsewhere: remembered
/// (`grpjoin/`), so the account page lists it and confirms once it's
/// answered.
pub(super) async fn join(app: &Arc<App>, me: &str, inp: &RequestJoinIn) -> XResult<J> {
    valid_group(&inp.group)?;
    let local = here(app, &inp.group).await;
    let out = match local {
        true => {
            let joined = join::request_join(app, me, inp).await?;
            super::group_acting::follow_now(app, &inp.group).await;
            joined.to_json()
        }
        false => {
            let host = remote_host(app, &inp.group).await?;
            let mut body = json!({"group": inp.group});
            if let Some(i) = &inp.invite {
                body["invite"] = json!(i);
            }
            if let Some(m) = &inp.message {
                body["message"] = json!(m);
            }
            call_host(app, me, &host, join::REQUEST_JOIN, &[], Some(&body)).await?
        }
    };
    match out["status"].as_str() {
        Some("admitted") => {
            confirm(app, me, &inp.group).await?;
            forget_hint(app, me, PENDING, &inp.group).await;
        }
        Some("pending") if !local => {
            let mut v = json!({"createdAt": vlatproto::events::now_rfc3339()});
            if let Some(m) = &inp.message {
                v["message"] = json!(m);
            }
            set_hint(app, me, PENDING, &inp.group, Some(&v)).await?;
        }
        _ => {}
    }
    Ok(out)
}

/// `org.atgrp.cancelJoinRequest` for `me`, at the group's host.
pub(super) async fn cancel_join_request(app: &App, me: &str, group: &str) -> XResult<()> {
    valid_group(group)?;
    let r = match here(app, group).await {
        true => join::cancel_join_request(app, me, group).await,
        false => {
            let host = remote_host(app, group).await?;
            call_host(app, me, &host, join::CANCEL_JOIN_REQUEST, &[], Some(&json!({"group": group}))).await.map(|_| ())
        }
    };
    if r.is_ok() || r.as_ref().is_err_and(|e| e.error == "JoinRequestNotFound") {
        forget_hint(app, me, PENDING, group).await;
    }
    r
}

/// `org.atgrp.leaveGroup` for `me`, at the group's host; their
/// confirmation goes too, also when they were no longer a member.
pub(super) async fn leave(app: &Arc<App>, me: &str, group: &str) -> XResult<()> {
    valid_group(group)?;
    let r = match here(app, group).await {
        true => {
            let r = join::leave_group(app, me, group).await;
            if r.is_ok() {
                super::group_acting::follow_now(app, group).await;
            }
            r
        }
        false => {
            let host = remote_host(app, group).await?;
            call_host(app, me, &host, join::LEAVE_GROUP, &[], Some(&json!({"group": group}))).await.map(|_| ())
        }
    };
    if r.is_ok() || r.as_ref().is_err_and(|e| e.error == "NotAMember") {
        unconfirm(app, me, group).await?;
        forget_hint(app, me, PENDING, group).await;
    }
    r
}

#[derive(Deserialize)]
struct HistoryQ {
    group: String,
    limit: Option<i64>,
    cursor: Option<String>,
}

/// vlpds.groups.querySelfHistory: `org.atgrp.mod.querySelfHistory` for
/// the caller, at the group's host (here or elsewhere).
async fn query_self_history(State(app): AppState, Auth(creds): Auth, Query(q): Query<HistoryQ>) -> XResult<Json<J>> {
    let me = super::groups_account::me(&app, &creds)?;
    valid_group(&q.group)?;
    let limit = super::extract::limit_param(q.limit, 50, 1, 100)?;
    if here(&app, &q.group).await {
        let page = m::Page { sort: None, limit, cursor: q.cursor };
        return Ok(Json(m::query_self_history(&app, &me, &q.group, None, &page).await?));
    }
    let host = remote_host(&app, &q.group).await?;
    let mut query = vec![("group", q.group.clone()), ("limit", limit.to_string())];
    if let Some(c) = q.cursor {
        query.push(("cursor", c));
    }
    Ok(Json(call_host(&app, &me, &host, m::QUERY_SELF_HISTORY, &query, None).await?))
}

/// vlpds.groups.submitAppeal: `org.atgrp.mod.submitAppeal` for the caller,
/// at the group's host (here or elsewhere).
async fn submit_appeal(State(app): AppState, Auth(creds): Auth, Json(inp): Json<m::AppealIn>) -> XResult<Json<J>> {
    let me = super::groups_account::me(&app, &creds)?;
    valid_group(&inp.group)?;
    crate::ratelimit::check_space_write(Some(&me), crate::ratelimit::CREATE_POINTS)?;
    if let Some(n) = &inp.note {
        if n.chars().count() > 2000 {
            return Err(XrpcError::bad("InvalidRequest", "A note is 2000 characters at most"));
        }
    }
    if here(&app, &inp.group).await {
        return Ok(Json(m::submit_appeal(&app, &me, &inp).await?));
    }
    let host = remote_host(&app, &inp.group).await?;
    let mut body = json!({"group": inp.group, "subject": inp.subject});
    if let Some(n) = &inp.note {
        body["note"] = json!(n);
    }
    Ok(Json(call_host(&app, &me, &host, m::SUBMIT_APPEAL, &[], Some(&body)).await?))
}

// --- groups elsewhere on the account page ---

#[derive(Deserialize)]
struct GroupQ {
    group: String,
}

fn meta_space(group: &str) -> SpaceRef {
    SpaceRef::new(group, META_SPACE, "self")
}

/// What `me` reads of a group elsewhere: (about, config, membership),
/// each None when it isn't there or `me` can't read it.
async fn read_group(app: &App, me: &str, group: &str) -> (Option<J>, Option<J>, Result<Option<J>, ()>) {
    let meta = meta_space(group);
    let about = get_record(app, me, &meta, group, ABOUT, "self").await.ok().flatten();
    let config = match about {
        Some(_) => get_record(app, me, &meta, group, CONFIG, "self").await.ok().flatten(),
        None => None,
    };
    let membership =
        get_record(app, me, &members_space(group), group, MEMBERSHIP, &did_to_record_key(me)).await.map_err(|_| ());
    (about, config, membership)
}

/// A pending request at a host elsewhere that turns out answered: the
/// confirmation is written, the hint dropped.
async fn settle(app: &App, me: &str, group: &str, member: bool, confirmed: bool) {
    if member && !confirmed {
        if let Err(e) = confirm(app, me, group).await {
            tracing::warn!(group, "confirming a membership: {}", e.message);
        }
        forget_hint(app, me, PENDING, group).await;
    }
}

/// vlpds.groups.getRemoteGroup: a group hosted elsewhere as the caller
/// sees it from there: its name and how to join when they may read its
/// meta space, their roles when they're a member, their pending request
/// and the invites from it in their inbox. Nothing here manages it: that
/// is a session at its own host.
async fn get_remote_group(State(app): AppState, Auth(creds): Auth, Query(q): Query<GroupQ>) -> XResult<Json<J>> {
    let me = super::groups_account::me(&app, &creds)?;
    valid_group(&q.group)?;
    if here(&app, &q.group).await {
        return Err(XrpcError::bad("InvalidRequest", "This group is hosted here (vlpds.groups.getGroup)"));
    }
    let host = remote_host(&app, &q.group).await?;
    let handle = handle_of(&app, &q.group).await.unwrap_or_else(|| q.group.clone());
    let (about, config, membership) = read_group(&app, &me, &q.group).await;
    let membership = membership.ok().flatten();
    let confirmed = has_confirmation(&app, &me, &q.group).await?;
    settle(&app, &me, &q.group, membership.is_some(), confirmed).await;
    let pending = hint(&app, &me, PENDING, &q.group).await?.filter(|_| membership.is_none());
    let now = chrono::Utc::now().timestamp_millis();
    let invites: Vec<J> = match membership {
        Some(_) => Vec::new(),
        None => invites_from(&app, &me, &q.group, now).await.unwrap_or_default(),
    };
    let mut out = json!({
        "did": q.group,
        "handle": handle,
        "remote": true,
        "host": host.service,
        "public": false,
        "member": membership.as_ref().map(|m| json!({"roles": m["roles"], "createdAt": m["createdAt"]})),
        "confirmed": confirmed || membership.is_some(),
        "request": pending.map(|p| json!({"member": me, "createdAt": p["createdAt"], "message": p["message"]})),
        "invites": invites.iter().map(|i| i["uri"].clone()).collect::<Vec<_>>(),
        "blocked": blocked(&app, &me).await.contains(&q.group),
        "can": {"members": false, "removeMembers": false, "roles": false, "about": false, "config": false,
                "invite": false, "requests": false, "moderate": false, "assign": []},
    });
    if let Some(a) = &about {
        out["displayName"] = json!(a["displayName"].as_str().unwrap_or(&handle));
        out["description"] = a["description"].clone();
    }
    if let Some(c) = &config {
        out["joinPolicy"] = c["joinPolicy"].clone();
    }
    Ok(Json(out))
}

/// The caller's groups hosted elsewhere, for `listMyGroups`: those they
/// hold a confirmation for and those they asked to join, each read from
/// its host (one that can't be reached is listed as such).
pub(super) async fn remote_groups(app: &App, me: &str) -> Vec<J> {
    let mut dids: BTreeSet<String> = confirmed(app, me).await.unwrap_or_default().into_iter().collect();
    dids.extend(hints(app, me, PENDING).await.unwrap_or_default().into_iter().map(|(g, _)| g));
    let mut todo = Vec::new();
    for g in dids.into_iter().take(REMOTE_MAX) {
        if !here(app, &g).await {
            todo.push(g);
        }
    }
    let rows = futures::future::join_all(todo.iter().map(|g| async move {
        let unreachable = || {
            json!({"did": g, "handle": g, "displayName": g, "roles": [], "admin": false, "canManage": false,
                   "public": false, "remote": true, "unreachable": true, "status": "unknown"})
        };
        tokio::time::timeout(LISTING_TIMEOUT, remote_summary(app, me, g))
            .await
            .ok()
            .and_then(Result::ok)
            .unwrap_or_else(unreachable)
    }))
    .await;
    rows
}

async fn remote_summary(app: &App, me: &str, group: &str) -> XResult<J> {
    let host = remote_host(app, group).await?;
    let handle = handle_of(app, group).await.unwrap_or_else(|| group.to_string());
    let (about, config, membership) = read_group(app, me, group).await;
    let confirmed = has_confirmation(app, me, group).await?;
    let member = membership.as_ref().is_ok_and(|m| m.is_some());
    settle(app, me, group, member, confirmed).await;
    let pending = !member && hint(app, me, PENDING, group).await?.is_some();
    let roles = match &membership {
        Ok(Some(m)) => m["roles"].clone(),
        _ => json!([]),
    };
    let status = match (member, pending) {
        (true, _) => "member",
        (false, true) => "pending",
        // a confirmation without a membership: they left or were put out
        (false, false) => "former",
    };
    let about = about.unwrap_or_default();
    Ok(json!({
        "did": group,
        "handle": handle,
        "displayName": about["displayName"].as_str().unwrap_or(&handle),
        "description": about["description"],
        "joinPolicy": config.map(|c| c["joinPolicy"].clone()),
        "public": false,
        "roles": roles,
        "admin": false,
        "canManage": false,
        "remote": true,
        "host": host.service,
        "status": status,
    }))
}

/// The live invites `group` (hosted elsewhere) has in `me`'s inbox, read
/// at its host, those `me` ignored left out, newest first, at most
/// [`INVITES_PER_GROUP`].
async fn invites_from(app: &App, me: &str, group: &str, now_ms: i64) -> XResult<Vec<J>> {
    let records = list_records(app, me, &join::inbox(me), group, INVITE).await?;
    let ignored = ignored(app, me, group).await;
    let mut out: Vec<J> = records
        .iter()
        .map(|(rkey, v)| super::groups_account::invite_json(group, me, rkey, v, now_ms))
        .filter(|i| i["live"] == json!(true) && !ignored.contains(i["uri"].as_str().unwrap_or_default()))
        .collect();
    out.sort_by(|a, b| b["createdAt"].as_str().cmp(&a["createdAt"].as_str()));
    out.truncate(INVITES_PER_GROUP);
    Ok(out)
}

/// For `listMyInvites`: the invites in `me`'s inbox from `groups` (the
/// inbox's writers hosted elsewhere), each with the group as `me` may see
/// it. Blocked groups and groups `me` is in are left out.
pub(super) async fn remote_invites(app: &App, me: &str, groups: Vec<String>, now_ms: i64) -> Vec<J> {
    let blocked = blocked(app, me).await;
    let mut todo = Vec::new();
    for g in groups.into_iter().take(REMOTE_MAX) {
        if blocked.contains(&g) || here(app, &g).await || has_confirmation(app, me, &g).await.unwrap_or(false) {
            continue;
        }
        todo.push(g);
    }
    let per_group = futures::future::join_all(todo.iter().map(|g| async move {
        let read = async {
            let invites = invites_from(app, me, g, now_ms).await?;
            if invites.is_empty() {
                return Ok::<_, XrpcError>(invites);
            }
            let handle = handle_of(app, g).await.unwrap_or_else(|| g.clone());
            let about = get_record(app, me, &meta_space(g), g, ABOUT, "self").await.ok().flatten().unwrap_or_default();
            let group = json!({
                "did": g,
                "handle": handle,
                "displayName": about["displayName"].as_str().unwrap_or(&handle),
                "description": about["description"],
                "remote": true,
            });
            Ok(invites
                .into_iter()
                .map(|mut i| {
                    i["group"] = group.clone();
                    i
                })
                .collect())
        };
        match tokio::time::timeout(LISTING_TIMEOUT, read).await {
            Ok(Ok(v)) => v,
            Ok(Err(e)) => {
                tracing::info!(group = g, "reading invites from a group elsewhere: {} {}", e.error, e.message);
                Vec::new()
            }
            Err(_) => {
                tracing::info!(group = g, "reading invites from a group elsewhere: timed out");
                Vec::new()
            }
        }
    }))
    .await;
    per_group.into_iter().flatten().collect()
}

/// The groups `me` blocked, for `listMyInvites`.
pub(super) async fn blocked_list(app: &App, me: &str) -> Vec<J> {
    let mut out = Vec::new();
    for (g, v) in hints(app, me, BLOCKED).await.unwrap_or_default() {
        let handle = match super::server::account_if_exists(app, &g).await {
            Ok(Some(a)) => Some(a.handle),
            _ => handle_of(app, &g).await,
        };
        out.push(json!({"did": g, "handle": handle, "blockedAt": v["at"]}));
    }
    out
}

#[derive(Deserialize)]
struct UriIn {
    uri: String,
}

/// vlpds.groups.ignoreInvite: hides one invite in the caller's inbox from
/// their page. The group's record stays where it is (it's the group's);
/// a later invite from the group shows.
async fn ignore_invite(State(app): AppState, Auth(creds): Auth, Json(inp): Json<UriIn>) -> XResult<Json<J>> {
    let me = super::groups_account::me(&app, &creds)?;
    let uri = crate::state::current_space_uri(&inp.uri).into_owned();
    let parsed = vlatproto::syntax::parse_space_uri(&uri)
        .filter(|u| u.space_type == INBOX_SPACE && u.skey == "self" && u.authority == me)
        .and_then(|u| u.record)
        .filter(|(_, c, _)| *c == INVITE);
    let Some((group, _, _)) = parsed else {
        return Err(XrpcError::bad("InvalidRequest", "Not an invite in your inbox"));
    };
    let group = group.to_string();
    let mut uris: Vec<String> = ignored(&app, &me, &group).await.into_iter().collect();
    if !uris.contains(&uri) {
        uris.push(uri);
    }
    // the oldest go first
    let skip = uris.len().saturating_sub(IGNORED_MAX);
    let v = json!({"uris": uris[skip..]});
    set_hint(&app, &me, IGNORED, &group, Some(&v)).await?;
    Ok(Json(json!({})))
}

#[derive(Deserialize)]
struct GroupIn {
    group: String,
}

/// vlpds.groups.blockGroup: the group can't write in the caller's inbox
/// again (`inbox_admits`), is taken out of its writer set now, and its
/// invites are hidden.
async fn block_group(State(app): AppState, Auth(creds): Auth, Json(inp): Json<GroupIn>) -> XResult<Json<J>> {
    let me = super::groups_account::me(&app, &creds)?;
    valid_group(&inp.group)?;
    if inp.group == me {
        return Err(XrpcError::bad("InvalidRequest", "You can't block yourself"));
    }
    set_hint(&app, &me, BLOCKED, &inp.group, Some(&json!({"at": vlatproto::events::now_rfc3339()}))).await?;
    let inbox = Space::parse(&join::inbox(&me).uri())?;
    if super::space_policy::space_row_opt(&app, &inbox).await?.is_some_and(|r| r.live()) {
        let op = SpaceOp::RemoveWriter { writer: inp.group.clone() };
        if let Err(e) = super::space::submit_space(&app, &me, &inbox, op).await {
            tracing::info!(group = inp.group, "taking a blocked group out of an inbox: {}", e.message);
        }
    }
    super::groups_account::forget_invite_hint(&app, &me, &inp.group).await;
    Ok(Json(json!({})))
}

/// vlpds.groups.unblockGroup: lets the group write in the caller's inbox
/// again.
async fn unblock_group(State(app): AppState, Auth(creds): Auth, Json(inp): Json<GroupIn>) -> XResult<Json<J>> {
    let me = super::groups_account::me(&app, &creds)?;
    valid_group(&inp.group)?;
    set_hint(&app, &me, BLOCKED, &inp.group, None).await?;
    Ok(Json(json!({})))
}

// --- the inbox's guard ---

/// At an inbox's authority (`com.atproto.space.notifyRepoUpdate`, from a
/// host anywhere or this one): whether `writer` may write in `space`. Only
/// an `org.atgrp.inbox/self` is guarded, and only with `--groups`: a group
/// its owner blocked is refused, and so is a new writer once
/// [`INBOX_MAX_GROUPS`] write there.
pub(crate) async fn inbox_admits(app: &App, space: &Space, writer: &str) -> XResult<bool> {
    if !app.config.groups || space.space_type != INBOX_SPACE || space.skey != "self" || writer == space.authority {
        return Ok(true);
    }
    if app.get_private(&space.authority, &format!("{BLOCKED}{writer}")).await?.is_some() {
        return Ok(false);
    }
    let p = app.partition(&space.authority)?;
    let prefix = crate::state::space_prefix(crate::state::SPACE_WRITER_FAMILY, &space.authority, &space.sid);
    let mine = [&prefix[..], writer.as_bytes()].concat();
    if p.db.get(mine).await.map_err(XrpcError::from_err)?.is_some() {
        return Ok(true);
    }
    let mut it =
        p.db.scan(prefix.clone()..vlsync_store::keys::prefix_end(&prefix)).await.map_err(XrpcError::from_err)?;
    let mut n = 0;
    while it.next().await.map_err(XrpcError::from_err)?.is_some() {
        n += 1;
        if n >= INBOX_MAX_GROUPS {
            return Ok(false);
        }
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_documents_handle_is_its_first_at_name() {
        let doc = json!({"alsoKnownAs": ["https://x.example", "at://garden.example.com", "at://other.example"]});
        assert_eq!(handle_in(&doc).as_deref(), Some("garden.example.com"));
        assert_eq!(handle_in(&json!({})), None);
    }

    #[test]
    fn origins_compare_scheme_host_and_port() {
        assert_eq!(origin("https://h.example/xrpc"), origin("https://h.example"));
        assert_ne!(origin("https://h.example"), origin("http://h.example"));
        assert_ne!(origin("http://127.0.0.1:1"), origin("http://127.0.0.1:2"));
        assert_eq!(origin("not a url"), None);
    }

    #[test]
    fn host_refusals_keep_their_names_but_never_sign_the_page_out() {
        let e = refusal(StatusCode::BAD_REQUEST, &json!({"error": "NotAMember", "message": "no"}));
        assert_eq!((e.status, e.error.as_str()), (StatusCode::BAD_REQUEST, "NotAMember"));
        let e = refusal(StatusCode::UNAUTHORIZED, &json!({"error": "BadJwt"}));
        assert_eq!(e.status, StatusCode::BAD_GATEWAY);
        let e = refusal(StatusCode::INTERNAL_SERVER_ERROR, &json!({}));
        assert_eq!(e.error, "UpstreamFailure");
    }
}
