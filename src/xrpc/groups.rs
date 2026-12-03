//! Atmosphere Groups' XRPC side (`--groups`, src/groups): making a group,
//! and (later patches) the `org.atgrp.*` methods.
//!
//! A group is made as the reference group host makes one (spec "Creating a
//! group"): an account with no credentials, its meta space (about, config;
//! public unless asked otherwise) and members space (an `admin` role holding
//! every permission and a default `member` role, the founder's membership
//! with both), each under `org.atgrp.policy`, and a public
//! `org.atgrp.declaration` when the meta space is public.

use super::admin::require_admin;
use super::moderation::{audit, ClientIp, SubjectRef, Who};
use super::space::{submit_space, Space};
use super::*;
use crate::groups::model::{
    self, did_to_record_key, GroupPolicy, Membership, ABOUT, CONFIG, DECLARATION, JOIN_POLICIES, MEMBERSHIP,
    MEMBERS_SPACE, META_SPACE, ROLE,
};
use crate::space::repo::{SpaceOp, SpaceWrite};
use crate::space::rows::{Policy, SpaceRow};
use vlatproto::cid::Cid;

pub fn routes() -> Router<Arc<App>> {
    Router::new().route("/xrpc/vlpds.admin.createGroup", post(admin_create_group))
}

fn enabled(app: &App) -> XResult<()> {
    match app.config.groups {
        true => Ok(()),
        false => Err(crate::groups::off()),
    }
}

/// What a new group is made with.
pub(crate) struct NewGroup {
    pub handle: String,
    /// The first admin. Need not be hosted here.
    pub founder: String,
    pub display_name: Option<String>,
    pub description: Option<String>,
    /// `open` | `approval` (default) | `invite`.
    pub join_policy: Option<String>,
    /// Whether anyone may read the meta space (default true).
    pub public_read: Option<bool>,
}

/// A record the group writes: `$type` set, checked against its lexicon.
fn record(collection: &str, rkey: &str, mut v: J) -> XResult<(Cid, bytes::Bytes)> {
    v["$type"] = json!(collection);
    let cbor = vlatproto::cbor::Value::from_json(&v).map_err(XrpcError::from_err)?;
    crate::lexicon::validate_record(collection, rkey, &cbor, Some(true), None)
        .map_err(|e| XrpcError::bad("InvalidRequest", format!("{collection}: {e}")))?;
    let bytes = cbor.to_cbor();
    Ok((Cid::dag_cbor(&bytes), bytes.into()))
}

fn create(collection: &str, rkey: &str, v: J) -> XResult<SpaceWrite> {
    let (cid, bytes) = record(collection, rkey, v)?;
    Ok(SpaceWrite::Create { collection: collection.into(), rkey: rkey.into(), cid, bytes, blobs: Vec::new() })
}

/// Makes the group: Ok((did, handle)). A failure after the account exists
/// leaves it (without some of its spaces) and says so; the operator deletes
/// it.
pub(crate) async fn create_group(app: &App, g: NewGroup) -> XResult<(String, String)> {
    enabled(app)?;
    let join_policy = g.join_policy.as_deref().unwrap_or("approval");
    if !JOIN_POLICIES.contains(&join_policy) {
        return Err(XrpcError::bad(
            "InvalidRequest",
            format!("joinPolicy must be one of {}", JOIN_POLICIES.join(", ")),
        ));
    }
    if !vlatproto::syntax::valid_did(&g.founder) {
        return Err(XrpcError::bad("InvalidRequest", format!("Invalid DID: {}", g.founder)));
    }
    let public_read = g.public_read.unwrap_or(true);
    let display_name = match g.display_name.as_deref().map(str::trim).filter(|d| !d.is_empty()) {
        Some(d) => d.to_string(),
        None => g.handle.split('.').next().unwrap_or_default().to_string(),
    };
    let mut about = json!({"displayName": display_name});
    if let Some(d) = g.description.as_deref().filter(|d| !d.is_empty()) {
        about["description"] = json!(d);
    }
    let now = vlatproto::events::now_rfc3339();
    // every record is encoded (and checked) before the account exists
    let meta_writes = vec![create(ABOUT, "self", about)?, create(CONFIG, "self", json!({"joinPolicy": join_policy}))?];
    let mut members_writes = Vec::new();
    for (id, role) in model::default_roles() {
        members_writes.push(create(ROLE, &id, role.to_record())?);
    }
    let founder = Membership { roles: vec!["admin".into(), "member".into()], created_at: now.clone() };
    members_writes.push(create(MEMBERSHIP, &did_to_record_key(&g.founder), founder.to_record())?);
    let mut genesis = Vec::new();
    if public_read {
        // discovery only: a private group stays undeclared
        let (cid, bytes) = record(DECLARATION, "self", json!({}))?;
        genesis.push((format!("{DECLARATION}/self"), cid, bytes));
    }
    let acct = super::server::create_account_by_operator(
        app,
        super::server::CreateAccountIn {
            handle: g.handle,
            group: Some(g.founder.clone()),
            genesis,
            ..Default::default()
        },
    )
    .await?;
    let did = acct.did.clone();
    let open = |space_type: &'static str, policy: GroupPolicy, writes: Vec<SpaceWrite>| {
        let did = did.clone();
        let now = now.clone();
        async move {
            let space = Space::parse(&format!("{}{did}/{space_type}/self", vlatproto::syntax::SPACE_URI_PREFIX))?;
            let row =
                SpaceRow { uri: space.uri.clone(), policy: Policy::Group(policy), created_at: now, deleted_at: None };
            submit_space(app, &did, &space, SpaceOp::CreateSpace { row }).await?;
            submit_space(app, &did, &space, SpaceOp::Write { writes }).await?;
            Ok::<_, XrpcError>(())
        }
    };
    let made = async {
        open(META_SPACE, GroupPolicy::meta_default(public_read), meta_writes).await?;
        open(MEMBERS_SPACE, GroupPolicy::members_default(), members_writes).await
    };
    if let Err(e) = made.await {
        tracing::warn!(did = %did, "a group's account was made, then its spaces failed: {}", e.message);
        return Err(XrpcError::internal(format!(
            "the group's account {did} was made, but not all of its spaces: {}",
            e.message
        )));
    }
    // the founder's side of their membership, when their account is here
    super::groups_member::confirm_if_here(app, &g.founder, &did).await;
    Ok((did, acct.handle))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreateGroupIn {
    handle: String,
    founder: String,
    display_name: Option<String>,
    description: Option<String>,
    join_policy: Option<String>,
    public_read: Option<bool>,
    reason: Option<String>,
    actor: Option<String>,
}

/// vlpds.admin.createGroup: the operator makes a group for `founder`.
async fn admin_create_group(
    State(app): AppState,
    Auth(creds): Auth,
    ClientIp(ip): ClientIp,
    Json(inp): Json<CreateGroupIn>,
) -> XResult<Json<J>> {
    require_admin(&creds)?;
    enabled(&app)?;
    let reason = super::admin_audit::bounded_note(inp.reason.as_deref());
    let founder = inp.founder.clone();
    let (did, handle) = create_group(
        &app,
        NewGroup {
            handle: inp.handle,
            founder: inp.founder,
            display_name: inp.display_name,
            description: inp.description,
            join_policy: inp.join_policy,
            public_read: inp.public_read,
        },
    )
    .await?;
    super::group_acting::follow_now(&app, &did).await;
    let who = Who::of(&creds, inp.actor.as_deref(), ip);
    let detail = json!({"handle": handle, "founder": founder});
    audit(&app, &who, "group.create", Some(&SubjectRef::account(&did)), reason.as_deref(), None, Some(detail)).await?;
    Ok(Json(json!({"did": did, "handle": handle})))
}
