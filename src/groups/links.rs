//! Join links (vlpds's own; the spec and the reference group host have
//! none): a code a member whose roles may invite makes, with an optional
//! expiry, a cap on its uses and roles it grants. Whoever holds it joins the
//! group whatever its `joinPolicy`, as an invite admits its recipient. An
//! invite by email is a link with one use, mailed to the address (the XRPC
//! side, `crate::xrpc::groups_links`, mails it).
//!
//! Storage: private rows of the group's, `grplink/{digest}` -> [`LinkRow`]
//! (JSON), where `digest` is a keyed hash of the group and the code
//! ([`digest`]): the code itself is never stored, so whoever reads the
//! bucket can't use a live one, and a link is shown in full only when it is
//! made. Swept with the group's other private rows when it is deleted.
//!
//! A link works while its maker could still make it: they're a member whose
//! roles may write an invite, and may assign each role it grants. Taking a
//! member's role away takes their links with it. Uses are counted under a
//! lock per group, at the group's owner node, where every link method runs.

use std::sync::LazyLock;

use axum::http::StatusCode;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use vlatproto::xrpc::XrpcError;
use vlsync_store::segment::Mutation;

use super::join::{self, Joined};
use super::model::{SpaceRef, INVITE};
use super::perms::{self, Atom, Held};
use super::view::GroupView;
use crate::state;
use crate::xrpc::App;

type XResult<T> = Result<T, XrpcError>;

/// The private rows' name prefix (on the group).
pub const ROW: &str = "grplink/";

/// Most links a group keeps (live or not) at once.
pub const MAX_LINKS: usize = 200;

/// Most uses one link may allow.
pub const MAX_USES: u32 = 10_000;

/// Code length in base32 letters: 80 bits.
const CODE_LEN: usize = 16;

fn bad(error: &str, message: impl Into<String>) -> XrpcError {
    XrpcError::bad(error, message)
}

fn not_found() -> XrpcError {
    bad("JoinLinkNotFound", "No such join link: it may have been revoked")
}

fn forbidden() -> XrpcError {
    super::roles_refused()
}

/// The value of a `grplink/{digest}` row.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LinkRow {
    /// A TID: how the group's pages name the link (the code is secret).
    pub id: String,
    pub created_by: String,
    pub created_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_uses: Option<u32>,
    #[serde(default)]
    pub uses: u32,
    /// Granted on top of the group's default roles.
    #[serde(default)]
    pub roles: Vec<String>,
    /// The address an invite by email went to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    /// The code's last four letters, so people can tell links apart.
    pub hint: String,
}

impl LinkRow {
    pub fn encode(&self) -> Vec<u8> {
        serde_json::to_vec(self).expect("a link row serializes")
    }
    pub fn decode(v: &[u8]) -> anyhow::Result<LinkRow> {
        Ok(serde_json::from_slice(v)?)
    }

    /// Whether the link has run out of time (`now_ms`) or uses.
    pub fn state(&self, now_ms: i64) -> LinkState {
        if self.max_uses.is_some_and(|m| self.uses >= m) {
            return LinkState::UsedUp;
        }
        let expired = self
            .expires_at
            .as_deref()
            .is_some_and(|e| chrono::DateTime::parse_from_rfc3339(e).map_or(true, |t| t.timestamp_millis() <= now_ms));
        if expired {
            return LinkState::Expired;
        }
        LinkState::Live
    }

    /// As the group's pages list it.
    pub fn view(&self, now_ms: i64) -> Value {
        json!({
            "id": self.id,
            "createdBy": self.created_by,
            "createdAt": self.created_at,
            "expiresAt": self.expires_at,
            "maxUses": self.max_uses,
            "uses": self.uses,
            "roles": self.roles,
            "email": self.email,
            "hint": self.hint,
            "state": self.state(now_ms).as_str(),
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinkState {
    Live,
    Expired,
    UsedUp,
}

impl LinkState {
    pub fn as_str(self) -> &'static str {
        match self {
            LinkState::Live => "live",
            LinkState::Expired => "expired",
            LinkState::UsedUp => "usedUp",
        }
    }

    fn refusal(self) -> Option<XrpcError> {
        match self {
            LinkState::Live => None,
            LinkState::Expired => Some(bad("JoinLinkExpired", "This join link has expired")),
            LinkState::UsedUp => Some(bad("JoinLinkUsedUp", "This join link has been used as many times as it may be")),
        }
    }
}

/// A new code: 16 base32 letters (80 bits), in groups of four.
pub fn new_code() -> String {
    let s = vlatproto::cid::base32_encode(&rand::random::<[u8; 10]>());
    let s = &s[..CODE_LEN];
    format!("{}-{}-{}-{}", &s[..4], &s[4..8], &s[8..12], &s[12..])
}

/// A code as typed or pasted, without dashes and spaces, lowercase; None if
/// it can't be one.
pub fn normalize_code(code: &str) -> Option<String> {
    let c: String = code.chars().filter(|c| !matches!(c, '-' | ' ')).collect::<String>().to_ascii_lowercase();
    (c.len() == CODE_LEN && c.bytes().all(|b| b.is_ascii_lowercase() || (b'2'..=b'7').contains(&b))).then_some(c)
}

/// The row name's keyed hash of `group` and a normalized `code`.
pub fn digest(app: &App, group: &str, code: &str) -> String {
    let key = crate::oauth::util::derive_secret(&app.config.jwt_secret, "group-join-link");
    hex::encode(crate::oauth::util::hmac_sha256(&key, &[group.as_bytes(), b"\0", code.as_bytes()]))
}

fn row_name(digest: &str) -> String {
    format!("{ROW}{digest}")
}

fn row_mut(group: &str, name: &str, row: Option<&LinkRow>) -> Mutation {
    Mutation { key: state::private_key(group, name).into(), val: row.map(|r| r.encode().into()) }
}

/// Uses change under a lock per group (a read, then the row), held at the
/// group's owner node.
static LOCKS: LazyLock<Vec<tokio::sync::Mutex<()>>> =
    LazyLock::new(|| (0..64).map(|_| tokio::sync::Mutex::new(())).collect());

fn lock_of(group: &str) -> &'static tokio::sync::Mutex<()> {
    let h = group.bytes().fold(0xcbf2_9ce4_8422_2325u64, |h, b| (h ^ b as u64).wrapping_mul(0x100_0000_01b3));
    &LOCKS[(h % LOCKS.len() as u64) as usize]
}

/// Every link of `group`: (row name, row).
async fn rows(app: &App, group: &str) -> XResult<Vec<(String, LinkRow)>> {
    let mut out = Vec::new();
    for (name, v) in crate::xrpc::internal::scan_private_anywhere(app, group, ROW).await? {
        match LinkRow::decode(&v) {
            Ok(r) => out.push((name, r)),
            Err(e) => tracing::warn!(group, name, "an unreadable join link row: {e}"),
        }
    }
    Ok(out)
}

/// The link `code` names in `group`, with its row name.
async fn find(app: &App, group: &str, code: &str) -> XResult<Option<(String, LinkRow)>> {
    let Some(code) = normalize_code(code) else { return Ok(None) };
    let name = row_name(&digest(app, group, &code));
    match app.get_private(group, &name).await? {
        Some(v) => Ok(Some((name, LinkRow::decode(&v).map_err(XrpcError::from_err)?))),
        None => Ok(None),
    }
}

/// The atom a member's roles need to invite: writing an `org.atgrp.invite`
/// in someone's inbox (`authManageMembers` holds it), as the account page's
/// "invite" ability asks.
fn invite_atom(someone: &str) -> Atom {
    let inbox: SpaceRef = join::inbox(someone);
    Atom::Space {
        authority: inbox.authority,
        space_type: inbox.space_type,
        skey: inbox.skey,
        action: "create".into(),
        collection: INVITE.into(),
    }
}

/// Whether `held` may make links granting `roles` (each one the group has
/// and they may assign).
pub fn may_make(view: &GroupView, held: &Held, holder: &str, roles: &[String]) -> XResult<()> {
    if !perms::allows(&held.atoms, &invite_atom(holder)) {
        return Err(forbidden());
    }
    for r in roles {
        if !view.roles.contains_key(r) {
            return Err(bad("InvalidRequest", format!("The group has no role {r}")));
        }
        if !held.assignable.assigns(r) {
            return Err(XrpcError {
                status: StatusCode::FORBIDDEN,
                error: "NotAssignable".into(),
                message: format!("Your roles may not assign {r}"),
            });
        }
    }
    Ok(())
}

/// What a new link allows.
#[derive(Clone, Debug, Default)]
pub struct NewLink {
    pub expires_at: Option<String>,
    pub max_uses: Option<u32>,
    pub roles: Vec<String>,
    pub email: Option<String>,
}

/// A new link of `group`'s, made by `member` (held to their roles now).
/// Ok((code, row)): the code is shown once.
pub async fn create(app: &App, group: &str, member: &str, new: NewLink) -> XResult<(String, LinkRow)> {
    join::require(app, group).await?;
    let view = GroupView::load(app, group).await?;
    let held = view.held(member).await?.ok_or_else(forbidden)?;
    let mut roles: Vec<String> = Vec::new();
    for r in new.roles.iter().map(|r| r.trim()).filter(|r| !r.is_empty()) {
        if !roles.iter().any(|x| x == r) {
            roles.push(r.to_string());
        }
    }
    may_make(&view, &held, member, &roles)?;
    if let Some(e) = &new.expires_at {
        match chrono::DateTime::parse_from_rfc3339(e) {
            Ok(t) if t.timestamp_millis() > chrono::Utc::now().timestamp_millis() => {}
            Ok(_) => return Err(bad("InvalidRequest", "expiresAt must be in the future")),
            Err(_) => return Err(bad("InvalidRequest", "expiresAt must be an RFC 3339 time")),
        }
    }
    if new.max_uses.is_some_and(|m| m == 0 || m > MAX_USES) {
        return Err(bad("InvalidRequest", format!("maxUses must be 1 to {MAX_USES}")));
    }
    let _g = lock_of(group).lock().await;
    if rows(app, group).await?.len() >= MAX_LINKS {
        return Err(bad("InvalidRequest", format!("The group has {MAX_LINKS} links: revoke some first")));
    }
    let code = new_code();
    let norm = normalize_code(&code).expect("a new code is one");
    let row = LinkRow {
        id: app.tids.next().to_string(),
        created_by: member.into(),
        created_at: vlatproto::events::now_rfc3339(),
        expires_at: new.expires_at,
        max_uses: new.max_uses,
        uses: 0,
        roles,
        email: new.email,
        hint: norm[CODE_LEN - 4..].to_string(),
    };
    let name = row_name(&digest(app, group, &norm));
    app.put_private(group, vec![row_mut(group, &name, Some(&row))]).await?;
    Ok((code, row))
}

/// `group`'s links, newest first, for `member` if their roles may invite.
pub async fn list(app: &App, group: &str, member: &str) -> XResult<Vec<LinkRow>> {
    join::require(app, group).await?;
    let view = GroupView::load(app, group).await?;
    let held = view.held(member).await?.ok_or_else(forbidden)?;
    may_make(&view, &held, member, &[])?;
    let mut out: Vec<LinkRow> = rows(app, group).await?.into_iter().map(|(_, r)| r).collect();
    out.sort_by(|a, b| b.id.cmp(&a.id));
    Ok(out)
}

/// Deletes link `id`, for `member` if their roles may invite
/// (`JoinLinkNotFound` if there's none).
pub async fn revoke(app: &App, group: &str, member: &str, id: &str) -> XResult<()> {
    join::require(app, group).await?;
    let view = GroupView::load(app, group).await?;
    let held = view.held(member).await?.ok_or_else(forbidden)?;
    may_make(&view, &held, member, &[])?;
    let _g = lock_of(group).lock().await;
    let Some((name, _)) = rows(app, group).await?.into_iter().find(|(_, r)| r.id == id) else {
        return Err(not_found());
    };
    app.put_private(group, vec![row_mut(group, &name, None)]).await
}

/// Whether the link's maker could still make it (a member whose roles may
/// invite and assign its roles), on `view`.
async fn maker_may(view: &GroupView, row: &LinkRow) -> XResult<bool> {
    let Some(held) = view.held(&row.created_by).await? else { return Ok(false) };
    Ok(may_make(view, &held, &row.created_by, &row.roles).is_ok())
}

/// A link as someone holding its code sees it: whether it works (`live`,
/// `expired`, `usedUp`, or `notFound`, also when its maker may no longer
/// make it), and its row when there is one.
pub struct Peek {
    pub state: &'static str,
    pub row: Option<LinkRow>,
}

/// [`Peek`] for `code` in `group`.
pub async fn peek(app: &App, group: &str, code: &str) -> XResult<Peek> {
    join::require(app, group).await?;
    let Some((_, row)) = find(app, group, code).await? else { return Ok(Peek { state: "notFound", row: None }) };
    let view = GroupView::load(app, group).await?;
    if !maker_may(&view, &row).await? {
        return Ok(Peek { state: "notFound", row: None });
    }
    let state = row.state(chrono::Utc::now().timestamp_millis()).as_str();
    Ok(Peek { state, row: Some(row) })
}

/// Joins `who` to `group` with `code`: the group's default roles and the
/// link's, whatever the join policy. A member already in stays as they are
/// and spends no use. Refusals: `JoinLinkNotFound` (no such code, revoked,
/// or its maker may no longer make it), `JoinLinkExpired`, `JoinLinkUsedUp`,
/// and `requestJoin`'s own (`GroupNotFound`, `RepoDeactivated`, ...).
pub async fn redeem(app: &App, group: &str, who: &str, code: &str) -> XResult<Joined> {
    join::require(app, group).await?;
    if who == group {
        return Err(bad("InvalidRequest", "The group is implicitly a member of itself"));
    }
    let _g = lock_of(group).lock().await;
    let Some((name, mut row)) = find(app, group, code).await? else { return Err(not_found()) };
    let view = GroupView::load(app, group).await?;
    if view.membership(who).await?.is_some() {
        let path = format!("{}/{}", super::model::MEMBERSHIP, super::model::did_to_record_key(who));
        let cid = view.record_in(&super::view::members_space(group), &path).await?.map(|(c, _)| c.to_string());
        return Ok(Joined::Admitted { uri: join::membership_uri(group, who), cid: cid.unwrap_or_default() });
    }
    if let Some(e) = row.state(chrono::Utc::now().timestamp_millis()).refusal() {
        return Err(e);
    }
    if !maker_may(&view, &row).await? {
        return Err(bad("JoinLinkNotFound", "This join link no longer works: whoever made it may no longer invite"));
    }
    let mut roles = join::default_roles(&view);
    for r in &row.roles {
        if !roles.contains(r) {
            roles.push(r.clone());
        }
    }
    let (uri, cid) = join::admit(app, group, who, Some(roles)).await?;
    row.uses += 1;
    if let Err(e) = app.put_private(group, vec![row_mut(group, &name, Some(&row))]).await {
        tracing::warn!(group, id = %row.id, "a join link's use went uncounted: {}", e.message);
    }
    Ok(Joined::Admitted { uri, cid })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_normalize() {
        for _ in 0..20 {
            let c = new_code();
            assert_eq!(c.len(), CODE_LEN + 3, "{c}");
            let n = normalize_code(&c).unwrap();
            assert_eq!(n.len(), CODE_LEN);
            assert_eq!(normalize_code(&c.to_ascii_uppercase()), Some(n.clone()));
            assert_eq!(
                normalize_code(
                    &n.chars()
                        .collect::<Vec<_>>()
                        .chunks(4)
                        .map(|c| c.iter().collect::<String>())
                        .collect::<Vec<_>>()
                        .join(" ")
                ),
                Some(n)
            );
        }
        for bad in ["", "abcd", "abcd-efgh-ijkl-mno1", "abcd-efgh-ijkl-mnop-q", "abcd/efgh/ijkl/mnop"] {
            assert_eq!(normalize_code(bad), None, "{bad}");
        }
    }

    #[test]
    fn rows_round_trip_and_run_out() {
        let r = LinkRow {
            id: "3jzfcijpj2z2a".into(),
            created_by: "did:plc:a".into(),
            created_at: "2026-10-01T00:00:00.000Z".into(),
            expires_at: Some("2026-10-02T00:00:00.000Z".into()),
            max_uses: Some(2),
            uses: 1,
            roles: vec!["helper".into()],
            email: None,
            hint: "mnop".into(),
        };
        assert_eq!(LinkRow::decode(&r.encode()).unwrap(), r);
        assert_eq!(
            String::from_utf8(r.encode()).unwrap(),
            r#"{"id":"3jzfcijpj2z2a","createdBy":"did:plc:a","createdAt":"2026-10-01T00:00:00.000Z","expiresAt":"2026-10-02T00:00:00.000Z","maxUses":2,"uses":1,"roles":["helper"],"hint":"mnop"}"#
        );
        let before = chrono::DateTime::parse_from_rfc3339("2026-10-01T12:00:00Z").unwrap().timestamp_millis();
        assert_eq!(r.state(before), LinkState::Live);
        assert_eq!(r.state(before + 86_400_000), LinkState::Expired);
        let spent = LinkRow { uses: 2, ..r.clone() };
        assert_eq!(spent.state(before), LinkState::UsedUp);
        let open = LinkRow { expires_at: None, max_uses: None, uses: 99, ..r };
        assert_eq!(open.state(i64::MAX), LinkState::Live);
        assert_eq!(open.view(0)["state"], "live");
    }
}
