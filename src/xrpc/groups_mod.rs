//! A group's moderation over XRPC (`--groups`; the logic is
//! `crate::groups::moderation`).
//!
//! The person methods (`mod.submitReport`, `mod.submitAppeal`,
//! `mod.querySelfHistory`) name the caller as `groups_join`'s do: service
//! auth from their own PDS (`aud` this service's DID or `<did>#atgrp`,
//! `lxm` the method, each `jti` claimed once), or a session here through
//! `atproto-proxy: <this service>#atgrp`, served in process; a proxy header
//! naming another host passes them on.
//!
//! The group's methods (`mod.querySubjects`, `mod.querySubjectHistory`,
//! `mod.updateSubject`) take a group session acting for a member whose
//! roles allow the `rpc:` call (`authModerate`), and whose scope holds it
//! for this service's `#atgrp`. [`call_as_member_for_test`] runs them as a
//! named member without a session.

use axum::extract::Request;
use axum::http::Uri;

use super::authn::Auth;
use super::groups_join::{caller, person, Caller};
use super::*;
use crate::groups::moderation::{self as m, AppealIn, Page, ReportIn, SubjectsQ, UpdateIn};
use crate::groups::perms::Held;
use crate::groups::view::GroupView;

pub fn routes() -> Router<Arc<App>> {
    Router::new()
        .route("/xrpc/org.atgrp.mod.submitReport", post(submit_report))
        .route("/xrpc/org.atgrp.mod.submitAppeal", post(submit_appeal))
        .route("/xrpc/org.atgrp.mod.querySelfHistory", get(query_self_history))
        .route("/xrpc/org.atgrp.mod.querySubjects", get(query_subjects))
        .route("/xrpc/org.atgrp.mod.querySubjectHistory", get(query_subject_history))
        .route("/xrpc/org.atgrp.mod.updateSubject", post(update_subject))
}

fn forbidden(message: &str) -> XrpcError {
    XrpcError { status: StatusCode::FORBIDDEN, error: "Forbidden".into(), message: message.into() }
}

type Pairs = Vec<(String, String)>;

/// A query's parameters, held to `nsid`'s lexicon.
fn params(nsid: &str, uri: &Uri) -> XResult<Pairs> {
    let pairs: Pairs = match uri.query() {
        None => Vec::new(),
        Some(_) => axum::extract::Query::<Pairs>::try_from_uri(uri)
            .map(|q| q.0)
            .map_err(|e| XrpcError::bad("InvalidRequest", e.body_text()))?,
    };
    crate::lexicon::validate_params(nsid, &pairs).map_err(|e| XrpcError::bad("InvalidRequest", e))?;
    Ok(pairs)
}

fn one(pairs: &Pairs, k: &str) -> Option<String> {
    pairs.iter().find(|(pk, v)| pk == k && !v.is_empty()).map(|(_, v)| v.clone())
}

fn page(pairs: &Pairs) -> XResult<Page> {
    let limit = one(pairs, "limit")
        .map(|l| l.parse::<i64>())
        .transpose()
        .map_err(|_| XrpcError::bad("InvalidRequest", "limit must be an integer"))?;
    Ok(Page {
        sort: one(pairs, "sort"),
        limit: super::extract::limit_param(limit, 50, 1, 100)?,
        cursor: one(pairs, "cursor"),
    })
}

fn subjects_q(pairs: &Pairs) -> XResult<SubjectsQ> {
    let tags = pairs.iter().filter(|(k, v)| k == "tags" && !v.is_empty()).map(|(_, v)| v.clone()).collect();
    Ok(SubjectsQ { status: one(pairs, "status"), tags, page: page(pairs)? })
}

async fn submit_report(State(app): AppState, req: Request) -> XResult<Response> {
    let (did, input) = match person::<ReportIn>(&app, m::SUBMIT_REPORT, req).await? {
        Ok(p) => p,
        Err(r) => return Ok(r),
    };
    Ok(Json(m::submit_report(&app, &did, &input).await?).into_response())
}

async fn submit_appeal(State(app): AppState, req: Request) -> XResult<Response> {
    let (did, input) = match person::<AppealIn>(&app, m::SUBMIT_APPEAL, req).await? {
        Ok(p) => p,
        Err(r) => return Ok(r),
    };
    Ok(Json(m::submit_appeal(&app, &did, &input).await?).into_response())
}

async fn query_self_history(State(app): AppState, req: Request) -> XResult<Response> {
    let (did, req) = match caller(&app, m::QUERY_SELF_HISTORY, req).await? {
        Caller::Person(did, req) => (did, req),
        Caller::Passed(r) => return Ok(r),
    };
    let pairs = params(m::QUERY_SELF_HISTORY, req.uri())?;
    let group = one(&pairs, "group").unwrap_or_default();
    let out = m::query_self_history(&app, &did, &group, one(&pairs, "subject").as_deref(), &page(&pairs)?).await?;
    Ok(Json(out).into_response())
}

/// The group a session acts as, the member it acts for and what they
/// hold there: a group session (`Credentials.group`) whose scope holds
/// `lxm` for this service's `#atgrp`. The member's roles are checked by
/// the method.
fn group_actor(app: &App, creds: &super::authn::Credentials, lxm: &str) -> XResult<(String, String, Held)> {
    let Some(actor) = creds.group() else {
        return Err(forbidden("This method requires auth as the group"));
    };
    creds.need_rpc(lxm, &format!("{}#atgrp", app.jwt.service_did))?;
    Ok((creds.user_did()?.to_string(), actor.member.clone(), actor.held.clone()))
}

async fn query_subjects(State(app): AppState, Auth(creds): Auth, uri: Uri) -> XResult<Json<J>> {
    let (group, _, held) = group_actor(&app, &creds, m::QUERY_SUBJECTS)?;
    let q = subjects_q(&params(m::QUERY_SUBJECTS, &uri)?)?;
    Ok(Json(m::query_subjects(&app, &group, &held, &q).await?))
}

async fn query_subject_history(State(app): AppState, Auth(creds): Auth, uri: Uri) -> XResult<Json<J>> {
    let (group, _, held) = group_actor(&app, &creds, m::QUERY_SUBJECT_HISTORY)?;
    let pairs = params(m::QUERY_SUBJECT_HISTORY, &uri)?;
    let subject = one(&pairs, "subject").unwrap_or_default();
    let cid = one(&pairs, "cid");
    Ok(Json(m::query_subject_history(&app, &group, &held, &subject, cid.as_deref(), &page(&pairs)?).await?))
}

async fn update_subject(State(app): AppState, Auth(creds): Auth, Json(input): Json<UpdateIn>) -> XResult<Json<J>> {
    let (group, member, held) = group_actor(&app, &creds, m::UPDATE_SUBJECT)?;
    Ok(Json(m::update_subject(&app, &group, &member, &held, &input).await?))
}

/// Test hook: `nsid` (one of
/// [`m::GROUP_METHODS`]) as `group`, acting for `member`, with what their
/// roles hold now; input held to the lexicon as over XRPC (a query's
/// parameters as a JSON object, an array for a repeated one). A non-member
/// holds nothing (403 `Forbidden`). No session scope is checked.
#[doc(hidden)]
pub async fn call_as_member_for_test(app: &App, group: &str, member: &str, nsid: &str, input: J) -> XResult<J> {
    crate::groups::join::require(app, group).await?;
    let view = GroupView::load(app, group).await?;
    let held = view.held(member).await?.unwrap_or_default();
    let text = |v: &J| v.as_str().map(String::from).unwrap_or_else(|| v.to_string());
    let mut pairs: Pairs = Vec::new();
    for (k, v) in input.as_object().into_iter().flatten() {
        match v.as_array() {
            Some(items) => pairs.extend(items.iter().map(|i| (k.clone(), text(i)))),
            None => pairs.push((k.clone(), text(v))),
        }
    }
    let valid_params =
        |pairs: &Pairs| crate::lexicon::validate_params(nsid, pairs).map_err(|e| XrpcError::bad("InvalidRequest", e));
    match nsid {
        m::QUERY_SUBJECTS => {
            valid_params(&pairs)?;
            m::query_subjects(app, group, &held, &subjects_q(&pairs)?).await
        }
        m::QUERY_SUBJECT_HISTORY => {
            valid_params(&pairs)?;
            let subject = one(&pairs, "subject").unwrap_or_default();
            let cid = one(&pairs, "cid");
            m::query_subject_history(app, group, &held, &subject, cid.as_deref(), &page(&pairs)?).await
        }
        m::UPDATE_SUBJECT => {
            crate::lexicon::validate_input(nsid, &input).map_err(|e| XrpcError::bad("InvalidRequest", e))?;
            let input: UpdateIn =
                serde_json::from_value(input).map_err(|e| XrpcError::bad("InvalidRequest", e.to_string()))?;
            m::update_subject(app, group, member, &held, &input).await
        }
        _ => Err(XrpcError::bad("InvalidRequest", format!("not a group method: {nsid}"))),
    }
}
