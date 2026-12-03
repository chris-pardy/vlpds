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
pub mod model;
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

/// The refusal of an `org.atgrp.*` method without `--groups`.
pub fn off() -> XrpcError {
    XrpcError {
        status: axum::http::StatusCode::NOT_IMPLEMENTED,
        error: "MethodNotImplemented".into(),
        message: "Atmosphere Groups are off on this PDS (--groups)".into(),
    }
}
