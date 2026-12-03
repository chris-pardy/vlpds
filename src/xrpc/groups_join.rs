//! Joining, leaving and join requests over XRPC (`--groups`; the logic is
//! `crate::groups::join`).
//!
//! The person methods (`requestJoin`, `cancelJoinRequest`, `leaveGroup`)
//! name the caller by service auth from their own PDS: `aud` this
//! service's DID or `<did>#atgrp`, `lxm` the method (required: vivarium
//! accepts a token without one), each token's `jti` claimed once. From a
//! session here they come with `atproto-proxy: <this service>#atgrp` and
//! are served in process, as the session's account, held to its `rpc:`
//! scope for that audience; an `atproto-proxy` naming another host passes
//! them on as any proxied call.
//!
//! The group's methods (`listJoinRequests`, `denyJoinRequest`) take a
//! group session acting for a member whose roles allow the `rpc:` call
//! (`authManageMembers`, `Credentials.group`); [`call_as_member_for_test`]
//! runs them as a named member.

use axum::extract::{FromRequest, FromRequestParts, Request};
use base64::Engine;

use super::authn::Auth;
use super::*;
use crate::groups::join::{self, RequestJoinIn};
use crate::groups::perms::Held;
use crate::groups::view::GroupView;

pub fn routes() -> Router<Arc<App>> {
    Router::new()
        .route("/xrpc/org.atgrp.requestJoin", post(request_join))
        .route("/xrpc/org.atgrp.cancelJoinRequest", post(cancel_join_request))
        .route("/xrpc/org.atgrp.leaveGroup", post(leave_group))
        .route("/xrpc/org.atgrp.listJoinRequests", get(list_join_requests))
        .route("/xrpc/org.atgrp.denyJoinRequest", post(deny_join_request))
}

fn unauthorized(error: &str, message: &str) -> XrpcError {
    XrpcError { status: StatusCode::UNAUTHORIZED, error: error.into(), message: message.into() }
}

fn forbidden(message: &str) -> XrpcError {
    XrpcError { status: StatusCode::FORBIDDEN, error: "Forbidden".into(), message: message.into() }
}

/// Longest `jti` claimed (getServiceAuth's are 32 hex digits).
const MAX_JTI: usize = 128;

/// The service-auth caller of a person method: a verified service JWT for
/// `lxm` addressed to this service (or its `#atgrp`), issued by an
/// account (no `#service` issuer), its `jti` not seen before.
pub(super) async fn service_caller(app: &App, headers: &HeaderMap, lxm: &str) -> XResult<String> {
    let sa = super::authn::verify_space_service_jwt(app, headers, lxm).await?;
    let me = app.jwt.service_did.as_str();
    if sa.aud != me && sa.aud != format!("{me}#atgrp") {
        return Err(unauthorized("BadJwtAudience", "jwt audience does not match service did"));
    }
    if sa.iss.contains('#') {
        return Err(unauthorized("BadJwtIss", "jwt iss must be an account"));
    }
    let tok = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split_once(' ').map(|(_, t)| t.trim()))
        .unwrap_or("");
    let claims: J = tok
        .split('.')
        .nth(1)
        .and_then(|p| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(p).ok())
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default();
    let Some(jti) = claims["jti"].as_str().filter(|j| !j.is_empty() && j.len() <= MAX_JTI) else {
        return Err(unauthorized("BadJwt", "jwt has no jti to check for replay"));
    };
    let exp = claims["exp"].as_f64().unwrap_or(0.0).ceil() as i64;
    let claim = format!("atgrp-service:{}:{jti}", sa.iss);
    if !super::internal::claim_replay_anywhere(app, &sa.iss, &claim, exp).await? {
        return Err(unauthorized("BadJwt", "jwt has already been used"));
    }
    Ok(sa.iss)
}

/// Who calls a person method.
pub(super) enum Caller {
    /// The caller's DID, and the request to read the input from.
    Person(String, Request),
    /// `atproto-proxy` named another host: its answer.
    Passed(Response),
}

pub(super) async fn caller(app: &Arc<App>, lxm: &str, req: Request) -> XResult<Caller> {
    let proxy = match req.headers().get("atproto-proxy") {
        None => None,
        Some(v) => {
            Some(v.to_str().map_err(|_| XrpcError::bad("InvalidRequest", "invalid proxy header format"))?.to_string())
        }
    };
    let Some(proxy) = proxy else {
        let did = service_caller(app, req.headers(), lxm).await?;
        return Ok(Caller::Person(did, req));
    };
    let named = proxy.split('#').next().unwrap_or_default();
    // this service, or (the member side, `groups_member`) a group on this
    // node by its own DID
    let ours =
        named == app.jwt.service_did || (proxy.ends_with("#atgrp") && super::groups_member::here(app, named).await);
    if !ours {
        return Ok(Caller::Passed(super::proxy::fallback(State(app.clone()), req).await));
    }
    // addressed to this host from a session here: served in process
    let (mut parts, body) = req.into_parts();
    let Auth(creds) = Auth::from_request_parts(&mut parts, app).await?;
    let did = creds.user_did()?.to_string();
    creds.need_rpc(lxm, &proxy)?;
    Ok(Caller::Person(did, Request::from_parts(parts, body)))
}

/// A person method's caller and input, or the passed-on answer.
pub(super) async fn person<T: serde::de::DeserializeOwned>(
    app: &Arc<App>,
    lxm: &str,
    req: Request,
) -> XResult<Result<(String, T), Response>> {
    let (did, req) = match caller(app, lxm, req).await? {
        Caller::Person(did, req) => (did, req),
        Caller::Passed(r) => return Ok(Err(r)),
    };
    let Json(input) = Json::<T>::from_request(req, &()).await?;
    crate::ratelimit::check_space_write(Some(&did), crate::ratelimit::CREATE_POINTS)?;
    Ok(Ok((did, input)))
}

#[derive(Deserialize)]
struct GroupIn {
    group: String,
}

async fn request_join(State(app): AppState, req: Request) -> XResult<Response> {
    let (did, input) = match person::<RequestJoinIn>(&app, join::REQUEST_JOIN, req).await? {
        Ok(p) => p,
        Err(r) => return Ok(r),
    };
    let joined = join::request_join(&app, &did, &input).await?;
    // a membership moved: writer sets, credentials and the groups index follow
    super::group_acting::follow_now(&app, &input.group).await;
    Ok(Json(joined.to_json()).into_response())
}

async fn cancel_join_request(State(app): AppState, req: Request) -> XResult<Response> {
    let (did, input) = match person::<GroupIn>(&app, join::CANCEL_JOIN_REQUEST, req).await? {
        Ok(p) => p,
        Err(r) => return Ok(r),
    };
    join::cancel_join_request(&app, &did, &input.group).await?;
    Ok(Json(json!({})).into_response())
}

async fn leave_group(State(app): AppState, req: Request) -> XResult<Response> {
    let (did, input) = match person::<GroupIn>(&app, join::LEAVE_GROUP, req).await? {
        Ok(p) => p,
        Err(r) => return Ok(r),
    };
    join::leave_group(&app, &did, &input.group).await?;
    super::group_acting::follow_now(&app, &input.group).await;
    Ok(Json(json!({})).into_response())
}

/// The group a session acts as and what its member holds there: a group
/// session (`Credentials.group`) whose scope holds `lxm` for this
/// service's `#atgrp`. The member's roles are checked by the method.
fn group_actor(app: &App, creds: &super::authn::Credentials, lxm: &str) -> XResult<(String, Held)> {
    let Some(actor) = creds.group() else {
        return Err(forbidden("This method requires auth as the group"));
    };
    creds.need_rpc(lxm, &format!("{}#atgrp", app.jwt.service_did))?;
    Ok((creds.user_did()?.to_string(), actor.held.clone()))
}

#[derive(Deserialize)]
struct ListQ {
    limit: Option<i64>,
    cursor: Option<String>,
}

async fn list_join_requests(State(app): AppState, Auth(creds): Auth, Query(q): Query<ListQ>) -> XResult<Json<J>> {
    let (group, held) = group_actor(&app, &creds, join::LIST_JOIN_REQUESTS)?;
    let limit = super::extract::limit_param(q.limit, 50, 1, 100)?;
    Ok(Json(join::list_join_requests(&app, &group, &held, limit, q.cursor.as_deref()).await?))
}

#[derive(Deserialize)]
struct DenyIn {
    member: String,
}

async fn deny_join_request(State(app): AppState, Auth(creds): Auth, Json(inp): Json<DenyIn>) -> XResult<Json<J>> {
    let (group, held) = group_actor(&app, &creds, join::DENY_JOIN_REQUEST)?;
    join::deny_join_request(&app, &group, &held, &inp.member).await?;
    Ok(Json(json!({})))
}

/// Test hook for the group's methods without a group session: `nsid`
/// (`org.atgrp.listJoinRequests` with `{limit?, cursor?}`, or
/// `org.atgrp.denyJoinRequest` with `{member}`) as `group`, acting for
/// `member`, with what their roles hold now; input held to the lexicon as
/// over XRPC. A non-member holds nothing (403 `Forbidden`).
#[doc(hidden)]
pub async fn call_as_member_for_test(app: &App, group: &str, member: &str, nsid: &str, input: J) -> XResult<J> {
    join::require(app, group).await?;
    let view = GroupView::load(app, group).await?;
    let held = view.held(member).await?.unwrap_or_default();
    match nsid {
        join::LIST_JOIN_REQUESTS => {
            let pairs: Vec<(String, String)> = input
                .as_object()
                .into_iter()
                .flatten()
                .map(|(k, v)| (k.clone(), v.as_str().map(String::from).unwrap_or_else(|| v.to_string())))
                .collect();
            crate::lexicon::validate_params(nsid, &pairs).map_err(|e| XrpcError::bad("InvalidRequest", e))?;
            let limit = input["limit"].as_i64().or_else(|| input["limit"].as_str()?.parse().ok());
            let limit = super::extract::limit_param(limit, 50, 1, 100)?;
            join::list_join_requests(app, group, &held, limit, input["cursor"].as_str()).await
        }
        join::DENY_JOIN_REQUEST => {
            crate::lexicon::validate_input(nsid, &input).map_err(|e| XrpcError::bad("InvalidRequest", e))?;
            let member = input["member"].as_str().unwrap_or_default();
            join::deny_join_request(app, group, &held, member).await?;
            Ok(json!({}))
        }
        _ => Err(XrpcError::bad("InvalidRequest", format!("not a group method: {nsid}"))),
    }
}
