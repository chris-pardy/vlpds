//! Atmosphere Groups (`--groups`, <https://atmospheregroups.org/spec>).
//!
//! A group is an account with no credentials of its own: its members act as
//! it, through OAuth limited by their roles. Its records live in its own
//! spaces (`org.atgrp.meta/self`, `org.atgrp.members/self`, and the spaces
//! it creates under the `org.atgrp.policy` space policy), so this module
//! reads them from there rather than keeping derived tables. Behaviour
//! follows the reference group host (bluesky-social/group-host) where the
//! spec leaves a choice; docs/groups/ has the operator's view.

pub mod check;
pub mod gen;
pub mod join;
pub mod links;
pub mod model;
pub mod moderation;
pub mod perms;
pub mod view;

use crate::state::Account;
use serde_json::json;
use vlatproto::xrpc::XrpcError;

/// `Account.extra` key marking a group: `{"createdAt", "founder"}`.
pub const GROUP: &str = "group";

pub fn is_group(a: &Account) -> bool {
    a.extra.get(GROUP).is_some_and(|v| v.is_object())
}

/// The `Account.extra[GROUP]` value of a new group.
pub fn marker(founder: &str, created_at: &str) -> serde_json::Value {
    json!({"createdAt": created_at, "founder": founder})
}

/// The account a group was created by, if recorded.
pub fn founder(a: &Account) -> Option<&str> {
    a.extra.get(GROUP)?.get("founder")?.as_str()
}

/// The refusal of a password, email, second factor, app password, sign-in
/// provider or controller for a group: only members act as it.
pub fn no_credentials() -> XrpcError {
    XrpcError::bad("InvalidRequest", "A group has no credentials of its own")
}

/// [`no_credentials`] when `a` is a group.
pub fn refuse_credentials(a: &Account) -> Result<(), XrpcError> {
    match is_group(a) {
        true => Err(no_credentials()),
        false => Ok(()),
    }
}

/// Who acts in a group's OAuth session, and what their roles let them do
/// as the group, from one snapshot of the group's records at the request
/// (`xrpc::authn::Credentials::OAuth::group`). Losing a role takes effect
/// at the next request; a write re-reads them under the generation guard.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupActor {
    /// The member the session acts for.
    pub member: String,
    /// Their roles' permissions now (empty once they are no longer a member).
    pub held: perms::Held,
    /// The group's generation at the snapshot.
    pub gen: u64,
}

/// The refusal of what a member's roles don't allow as the group.
pub fn roles_refused() -> XrpcError {
    XrpcError {
        status: axum::http::StatusCode::FORBIDDEN,
        error: "Forbidden".into(),
        message: "Your roles in the group do not allow this operation".into(),
    }
}

/// A [`check::CheckErr`] as the XRPC error it is.
pub fn check_error(e: check::CheckErr) -> XrpcError {
    XrpcError {
        status: axum::http::StatusCode::from_u16(e.status).unwrap_or(axum::http::StatusCode::BAD_REQUEST),
        error: e.error.into(),
        message: e.message,
    }
}

/// A [`model::PolicyErr`] (always 400) as an XRPC error.
pub fn policy_error(e: model::PolicyErr) -> XrpcError {
    XrpcError::bad(e.error, e.message)
}

/// A method a group's session may not use: its records change one checked
/// write at a time, and its spaces have no member lists of their own.
pub fn not_as_group(method: &str) -> XrpcError {
    XrpcError::bad("InvalidRequest", format!("{method} is not available acting as a group"))
}

/// The refusal of an `org.atgrp.*` method without `--groups`.
pub fn off() -> XrpcError {
    XrpcError {
        status: axum::http::StatusCode::NOT_IMPLEMENTED,
        error: "MethodNotImplemented".into(),
        message: "Atmosphere Groups are off on this PDS (--groups)".into(),
    }
}
