//! Write checks as the group, ported from vivarium `groups/host.ts`
//! (`checkWrites`, `assertPlacement`, `assertLabel`, `assertRoleChange`,
//! `assertPolicyChange`, `hasAdmin`, `assertRepoWrite`, the space
//! create/delete/clear guards): where each record type lives, its key and
//! content rules, and the escalation rules (`canAssign`, grants bounded by
//! what the writer holds, never without an admin). Pure: the caller reads
//! the records and commits the batch. Lexicon validation of the records is
//! the caller's (vivarium `mustValidate`, see [`must_validate`]).

use std::collections::BTreeMap;

use serde_json::Value;

use super::model::*;
use super::perms::{
    atoms_of, covers, has_admin, is_known_scope, policy_atoms, roles_of, Access, Assignable, Atom, Held, Lexicons,
};

/// A refused write, with vivarium's status and error name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckErr {
    pub status: u16,
    pub error: &'static str,
    pub message: String,
}

fn bad(message: impl Into<String>) -> CheckErr {
    CheckErr { status: 400, error: "InvalidRequest", message: message.into() }
}
fn forbidden(error: &'static str, message: impl Into<String>) -> CheckErr {
    CheckErr { status: 403, error, message: message.into() }
}

/// A write's action.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    Create,
    Update,
    Delete,
}

impl Action {
    pub fn as_str(self) -> &'static str {
        match self {
            Action::Create => "create",
            Action::Update => "update",
            Action::Delete => "delete",
        }
    }
}

/// Where the group writes: one of its own (or someone's inbox) space, or its public repo.
#[derive(Clone, Copy, Debug)]
pub enum Place<'a> {
    Space(&'a SpaceRef),
    Repo,
}

/// Where each record type lives. A collection absent here may be written in any group space.
fn home(collection: &str) -> Option<&'static str> {
    match collection {
        ABOUT | CONFIG => Some(META_SPACE),
        RULE | LABELER | SPACE_ENTRY | ROLE | MEMBERSHIP => Some(MEMBERS_SPACE),
        INVITE => Some(INBOX_SPACE),
        _ => None,
    }
}
const SELF_KEYED: [&str; 4] = [ABOUT, CONFIG, LABELER, DECLARATION];
const TID_KEYED: [&str; 3] = [RULE, INVITE, LABEL];

/// Records the host always holds to their lexicon, whatever `validate` says.
pub fn must_validate(collection: &str) -> bool {
    collection.starts_with("org.atgrp.") || collection == LABEL
}

fn assert_did(did: &str) -> Result<(), CheckErr> {
    if vlatproto::syntax::valid_did(did) {
        Ok(())
    } else {
        Err(bad(format!("Invalid DID: {did}")))
    }
}

/// `^!?[a-z-]+$`
fn valid_label_value(v: &str) -> bool {
    let v = v.strip_prefix('!').unwrap_or(v);
    !v.is_empty() && v.bytes().all(|b| b.is_ascii_lowercase() || b == b'-')
}

/// vivarium `assertJoinPolicy`.
pub fn check_join_policy(v: Option<&Value>) -> Result<(), CheckErr> {
    match v.and_then(Value::as_str) {
        Some(p) if JOIN_POLICIES.contains(&p) => Ok(()),
        _ => Err(bad(format!("joinPolicy must be one of {}", JOIN_POLICIES.join(", ")))),
    }
}

/// JS `String(v)` for the values a record field can hold.
fn js_string(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

/// vivarium `assertPlacement` and the per-collection content rules of
/// `checkWrites` (about, config, labels, invites; roles and memberships are
/// [`check_role_change`] and [`check_membership_change`]). For a public-repo
/// write it is vivarium `assertRepoWrite`. `record` is the value written
/// (None for a delete); `now_ms` is the clock invites' `expiresAt` is
/// compared to.
#[allow(clippy::too_many_arguments)]
pub fn check_placement(
    group: &str,
    place: Place,
    collection: &str,
    rkey: &str,
    action: Action,
    record: Option<&Value>,
    by_host: bool,
    now_ms: i64,
) -> Result<(), CheckErr> {
    let space = match place {
        Place::Repo => {
            // `org.atgrp.*` records belong in spaces, but the declaration.
            if !collection.starts_with("org.atgrp.") {
                return Ok(());
            }
            if collection != DECLARATION {
                return Err(bad(format!("{collection} records are written in a space")));
            }
            if rkey != "self" {
                return Err(bad(format!("{collection} is kept at \"self\"")));
            }
            return Ok(());
        }
        Place::Space(s) => s,
    };
    let own = space.authority == group;
    if collection == SPACE_ENTRY && !by_host {
        return Err(bad("The host maintains the space index; it cannot be written directly"));
    }
    if collection == CONFIRMATION && own {
        return Err(bad("A confirmation is written by the member"));
    }
    if collection == DECLARATION {
        return Err(bad("The declaration is written in the public repo"));
    }
    if let Some(home) = home(collection) {
        // An invite goes in someone else's inbox; the rest in the group's own space.
        if space.space_type != home || own != (home != INBOX_SPACE) {
            return Err(bad(if home == INBOX_SPACE {
                format!("{collection} is written in the invitee's {INBOX_SPACE} space")
            } else {
                format!("{collection} is written in the group's {home} space")
            }));
        }
    }
    if space.space_type == INBOX_SPACE && collection != INVITE {
        return Err(bad(format!("An inbox takes only {INVITE} records")));
    }
    if action == Action::Delete {
        if collection == ABOUT || collection == CONFIG {
            return Err(bad(format!("A group keeps its {collection} record")));
        }
        return Ok(());
    }
    if SELF_KEYED.contains(&collection) && rkey != "self" {
        return Err(bad(format!("{collection} is kept at \"self\"")));
    }
    if TID_KEYED.contains(&collection) && !vlatproto::syntax::valid_tid(rkey) {
        return Err(bad(format!("{collection} is keyed by a TID")));
    }
    let Some(after) = record else { return Ok(()) };
    match collection {
        ABOUT => {
            if after.get("displayName").and_then(Value::as_str).is_some_and(|d| d.trim().is_empty()) {
                return Err(bad("displayName is blank"));
            }
            if let Some(w) = after.get("website") {
                let w = js_string(w);
                let lower = w.get(..8).unwrap_or(&w).to_ascii_lowercase();
                if !(lower.starts_with("http://") || lower.starts_with("https://")) {
                    return Err(bad("website must be an http or https URL"));
                }
            }
        }
        CONFIG => check_join_policy(after.get("joinPolicy"))?,
        LABEL => {
            let s = |k: &str| after.get(k).map(js_string).unwrap_or_default();
            check_label(group, space, &s("uri"), &s("val"))?
        }
        INVITE => {
            if let Some(exp) = after.get("expiresAt") {
                let at = exp.as_str().and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok());
                if !at.is_some_and(|t| t.timestamp_millis() > now_ms) {
                    return Err(bad("expiresAt must be in the future"));
                }
            }
        }
        _ => {}
    }
    Ok(())
}

/// vivarium `assertLabel`: a label stays beside its subject; an account's
/// goes in the members space.
fn check_label(group: &str, space: &SpaceRef, uri: &str, val: &str) -> Result<(), CheckErr> {
    if !valid_label_value(val) {
        return Err(bad(format!("Invalid label value: {val}")));
    }
    if uri.starts_with("did:") {
        assert_did(uri)?;
        if space.authority == group && space.space_type != MEMBERS_SPACE {
            return Err(bad("An account is labeled in the members space"));
        }
        return Ok(());
    }
    let subject = vlatproto::syntax::parse_space_uri(uri)
        .filter(|u| u.record.is_some())
        .ok_or_else(|| bad("A label references an account or a record in its own space"))?;
    if subject.space() != space.uri() {
        return Err(bad("A label may not reference content in another space"));
    }
    Ok(())
}

fn same_list(a: &[String], b: &[String]) -> bool {
    let (mut a, mut b) = (a.to_vec(), b.to_vec());
    a.sort();
    b.sort();
    a == b
}

/// A membership write (`rkey` is the member's DID as a record key):
/// existing roles only, and every role given or taken away is one the
/// writer may assign (the host: [`Assignable::every`]).
pub fn check_membership_change(
    actor_assignable: &Assignable,
    group: &str,
    rkey: &str,
    before: Option<&Membership>,
    after: Option<&Membership>,
    roles_now: &BTreeMap<String, Role>,
) -> Result<(), CheckErr> {
    let did = record_key_to_did(rkey);
    assert_did(&did)?;
    if did == group {
        return Err(bad("The group is implicitly a member of itself"));
    }
    let was: &[String] = before.map(|m| m.roles.as_slice()).unwrap_or_default();
    let now = after.map(|m| dedup(&m.roles)).unwrap_or_default();
    let unknown: Vec<&str> = now.iter().filter(|r| !roles_now.contains_key(*r)).map(String::as_str).collect();
    if !unknown.is_empty() {
        return Err(bad(format!("The group has no role {}", unknown.join(", "))));
    }
    let changed: Vec<&String> = if after.is_some() {
        was.iter().filter(|r| !now.contains(r)).chain(now.iter().filter(|r| !was.contains(r))).collect()
    } else {
        was.iter().collect()
    };
    let blocked: Vec<&str> = changed.into_iter().filter(|r| !actor_assignable.assigns(r)).map(String::as_str).collect();
    if !blocked.is_empty() {
        return Err(forbidden("NotAssignable", format!("You may not grant or revoke {}", blocked.join(", "))));
    }
    Ok(())
}

fn dedup(v: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::with_capacity(v.len());
    for x in v {
        if !out.contains(x) {
            out.push(x.clone());
        }
    }
    out
}

/// A role write: the role ID and permissions must be well formed, and for
/// a member (`actor` Some; None is the host) vivarium `assertRoleChange`:
/// grants change only for roles the writer may assign, and grow only by
/// what the writer holds. Being the role joiners get is as good as a grant.
pub fn check_role_change(
    actor: Option<&Held>,
    group: &str,
    rkey: &str,
    before: Option<&Role>,
    after: Option<&Role>,
    lex: &dyn Lexicons,
) -> Result<(), CheckErr> {
    if let Some(now) = after {
        if !valid_role_id(rkey) {
            return Err(bad("A role ID is lowercase letters and \"-\", at least 3 of them"));
        }
        for p in &now.permissions {
            if !is_known_scope(p) || p == "atproto" || p.starts_with("transition:") {
                return Err(bad(format!("Not a permission: {p}")));
            }
        }
    }
    let Some(actor) = actor else { return Ok(()) };
    let none = Role::none(rkey);
    let (before, after) = (before.unwrap_or(&none), after.unwrap_or(&none));
    if before.default == after.default
        && same_list(&before.permissions, &after.permissions)
        && same_list(&before.can_assign, &after.can_assign)
    {
        return Ok(());
    }
    let assignable = &actor.assignable;
    if !assignable.assigns(rkey) {
        return Err(forbidden("NotAssignable", format!("You may not change the grants of role {rkey}")));
    }
    for p in &after.permissions {
        if before.permissions.contains(p) {
            continue;
        }
        let atoms = atoms_of(p, group, lex);
        if atoms.is_empty() || !atoms.iter().all(|a| covers(&actor.atoms, a)) {
            return Err(forbidden("ScopeNotHeld", format!("Your roles do not hold {p}, to grant it")));
        }
    }
    for r in &after.can_assign {
        if before.can_assign.contains(r) {
            continue;
        }
        let ok = if r == EVERY { assignable.has_every() } else { assignable.assigns(r) };
        if !ok {
            return Err(forbidden("NotAssignable", format!("You may not let a role assign {r}")));
        }
    }
    Ok(())
}

/// `spaceAccess` for a member (never the group itself).
fn member_access(
    policy: &GroupPolicy,
    member_roles: &[String],
    roles: &BTreeMap<String, Role>,
    access: Access,
) -> bool {
    if access == Access::Read && policy.public_read() {
        return true;
    }
    let mine = roles_of(member_roles, roles);
    policy.grants.iter().any(|g| {
        mine.iter().any(|r| r.id == g.role)
            && match access {
                Access::Read => g.read(),
                Access::Write => g.write(),
            }
    })
}

/// vivarium `assertPolicyChange`, for a member updating a group space's
/// policy (the host is not checked): a grant changes only for a role the
/// member may assign; read, write and opening the space to anyone take
/// having that access under the policy being replaced; a new grant
/// permission takes holding it in this space. 403 `NotAuthorized`.
#[allow(clippy::too_many_arguments)]
pub fn check_policy_change(
    actor: &Held,
    space: &SpaceRef,
    was: &GroupPolicy,
    now: &GroupPolicy,
    member_roles: &[String],
    roles: &BTreeMap<String, Role>,
    lex: &dyn Lexicons,
) -> Result<(), CheckErr> {
    let refuse = |m: String| Err(forbidden("NotAuthorized", m));
    let has = |access| member_access(was, member_roles, roles, access);
    if now.public_read() && !was.public_read() && !has(Access::Read) {
        return refuse("Your roles do not read this space, to open it to anyone".into());
    }
    let mut seen: Vec<&str> = Vec::new();
    for g in was.grants.iter().chain(&now.grants) {
        let role = g.role.as_str();
        if seen.contains(&role) {
            continue;
        }
        seen.push(role);
        let (before, after) = (was.grant_of(role), now.grant_of(role));
        if before.read() == after.read()
            && before.write() == after.write()
            && same_list(before.permissions(), after.permissions())
        {
            continue;
        }
        if !actor.assignable.assigns(role) {
            return refuse(format!("You may not change the grants of role {role}"));
        }
        for (access, name, given, had) in [
            (Access::Read, "read", after.read(), before.read()),
            (Access::Write, "write", after.write(), before.write()),
        ] {
            if given && !had && !has(access) {
                return refuse(format!("Your roles do not {name} this space, to grant it"));
            }
        }
        for p in after.permissions() {
            if !before.permissions().contains(p)
                && !policy_atoms(space, std::slice::from_ref(p), lex).iter().all(|a| covers(&actor.atoms, a))
            {
                return refuse(format!("Your roles do not hold {p}, to grant it"));
            }
        }
    }
    Ok(())
}

/// The `LastConfigurer` rule: a group that had an admin keeps one.
/// (Regaining control of a group nobody administers is beyond the spec.)
pub fn last_admin(
    had_admin_before: bool,
    memberships_after: &BTreeMap<String, Vec<String>>,
    roles_after: &BTreeMap<String, Role>,
    group: &str,
    lex: &dyn Lexicons,
) -> Result<(), CheckErr> {
    if had_admin_before && !has_admin(group, roles_after, memberships_after, lex) {
        return Err(CheckErr {
            status: 400,
            error: "LastConfigurer",
            message: "The group would be left without an admin".into(),
        });
    }
    Ok(())
}

/// Creating a space as a group: the meta and members spaces come with the
/// group, and inboxes are people's.
pub fn check_space_create(space: &SpaceRef, exists: bool) -> Result<(), CheckErr> {
    if space.is_fixed() {
        if exists {
            return Err(CheckErr {
                status: 400,
                error: "SpaceAlreadyExists",
                message: format!("Space already exists: {}", space.uri()),
            });
        }
        return Err(bad("The meta and members spaces come with the group"));
    }
    if space.space_type == INBOX_SPACE {
        return Err(bad("An inbox space is hosted by a user, not by a group"));
    }
    Ok(())
}

/// Deleting a group's space: never the meta or members space.
pub fn check_space_delete(space: &SpaceRef) -> Result<(), CheckErr> {
    if space.is_fixed() {
        return Err(CheckErr {
            status: 400,
            error: "NotAuthorized",
            message: "The meta and members spaces cannot be deleted".into(),
        });
    }
    Ok(())
}

/// `clearRecords` as the group: not in its meta or members space (the
/// deletes themselves go through a [`Batch`]).
pub fn check_clear(group: &str, space: &SpaceRef) -> Result<(), CheckErr> {
    if space.authority == group && space.is_fixed() {
        return Err(bad("A group's meta and members spaces cannot be cleared"));
    }
    Ok(())
}

/// A label written or deleted by the group, for the moderation history.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LabelEvent {
    /// The subject.
    pub uri: String,
    pub val: String,
    pub cid: Option<String>,
    /// The label record's own URI.
    pub label: String,
    pub deleted: bool,
}

/// What a batch changed, for the follow-up after it commits.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Effects {
    /// Memberships or roles changed: writer sets are re-evaluated.
    pub roles_changed: bool,
    /// New members.
    pub joined: Vec<String>,
    /// Members put out (or who left).
    pub removed: Vec<String>,
    /// Every member whose membership was written: their join request is answered.
    pub admitted: Vec<String>,
    pub labels: Vec<LabelEvent>,
}

/// One batch of writes as the group in one space (vivarium `checkWrites`,
/// applyWrites semantics): each write sees the ones before it, the
/// member's own power is as it was before the batch, and whether the
/// group still has an admin is asked once, at the end. A refusal refuses
/// the whole batch.
pub struct Batch<'a> {
    group: &'a str,
    space: &'a SpaceRef,
    actor: Option<&'a Held>,
    lex: &'a dyn Lexicons,
    now_ms: i64,
    roles: BTreeMap<String, Role>,
    memberships: BTreeMap<String, Vec<String>>,
    pending: BTreeMap<(String, String), Option<Value>>,
    had_admin: bool,
    effects: Effects,
}

impl<'a> Batch<'a> {
    /// `actor`: the member acting (their pre-batch `held`), or None for the
    /// host itself. `roles` and `memberships` (DID → role IDs) are the
    /// group's as they stand; they matter only in the group's own spaces.
    pub fn new(
        group: &'a str,
        space: &'a SpaceRef,
        actor: Option<&'a Held>,
        roles: BTreeMap<String, Role>,
        memberships: BTreeMap<String, Vec<String>>,
        lex: &'a dyn Lexicons,
        now_ms: i64,
    ) -> Batch<'a> {
        let own = space.authority == group;
        let (roles, memberships) = if own { (roles, memberships) } else { Default::default() };
        let had_admin = own && has_admin(group, &roles, &memberships, lex);
        Batch {
            group,
            space,
            actor,
            lex,
            now_ms,
            roles,
            memberships,
            pending: BTreeMap::new(),
            had_admin,
            effects: Effects::default(),
        }
    }

    /// Roles as the batch has left them so far.
    pub fn roles(&self) -> &BTreeMap<String, Role> {
        &self.roles
    }
    /// Memberships as the batch has left them so far.
    pub fn memberships(&self) -> &BTreeMap<String, Vec<String>> {
        &self.memberships
    }

    /// Check one write. `stored` is the record as committed before the
    /// batch (the batch remembers its own earlier writes); `value` is the
    /// record written (None for a delete).
    pub fn write(
        &mut self,
        action: Action,
        collection: &str,
        rkey: &str,
        stored: Option<&Value>,
        value: Option<&Value>,
    ) -> Result<(), CheckErr> {
        let key = (collection.to_string(), rkey.to_string());
        let before = match self.pending.get(&key) {
            Some(p) => p.clone(),
            None => stored.cloned(),
        };
        let after = if action == Action::Delete { None } else { value.cloned() };
        self.pending.insert(key, after.clone());
        if action == Action::Delete && before.is_none() {
            return Ok(());
        }
        let (group, space) = (self.group, self.space);
        if let Some(actor) = self.actor {
            let want = Atom::Space {
                authority: space.authority.clone(),
                space_type: space.space_type.clone(),
                skey: space.skey.clone(),
                action: action.as_str().into(),
                collection: collection.into(),
            };
            if !covers(&actor.atoms, &want) {
                return Err(forbidden(
                    "Forbidden",
                    format!("Your roles do not let you {} {collection} in {}", action.as_str(), space.uri()),
                ));
            }
        }
        let by_host = self.actor.is_none();
        check_placement(group, Place::Space(space), collection, rkey, action, after.as_ref(), by_host, self.now_ms)?;
        match collection {
            ROLE => {
                let was = before.as_ref().map(|v| Role::from_record(rkey, v));
                let now = after.as_ref().map(|v| Role::from_record(rkey, v));
                check_role_change(self.actor, group, rkey, was.as_ref(), now.as_ref(), self.lex)?;
                match now {
                    Some(r) => self.roles.insert(rkey.into(), r),
                    None => self.roles.remove(rkey),
                };
                self.effects.roles_changed = true;
            }
            MEMBERSHIP => {
                let did = record_key_to_did(rkey);
                let was =
                    self.memberships.get(&did).map(|roles| Membership { roles: roles.clone(), created_at: "".into() });
                let now = after.as_ref().map(Membership::from_record);
                let every = Assignable::every();
                let assignable = self.actor.map(|a| &a.assignable).unwrap_or(&every);
                check_membership_change(assignable, group, rkey, was.as_ref(), now.as_ref(), &self.roles)?;
                match now {
                    Some(m) => {
                        if self.memberships.insert(did.clone(), dedup(&m.roles)).is_none() {
                            self.effects.joined.push(did.clone());
                        }
                        self.effects.admitted.push(did);
                    }
                    None => {
                        self.memberships.remove(&did);
                        self.effects.removed.push(did);
                    }
                }
                self.effects.roles_changed = true;
            }
            LABEL => {
                let label = |v: &Value| {
                    let s = |k: &str| v.get(k).map(js_string).unwrap_or_default();
                    (s("uri"), s("val"), v.get("cid").and_then(Value::as_str).map(String::from))
                };
                let uri = format!("{}/{group}/{LABEL}/{rkey}", space.uri());
                let (b, a) = (before.as_ref().map(label), after.as_ref().map(label));
                if b != a {
                    for (l, deleted) in [(b, true), (a, false)] {
                        if let Some((subject, val, cid)) = l {
                            let label = uri.clone();
                            self.effects.labels.push(LabelEvent { uri: subject, val, cid, label, deleted });
                        }
                    }
                }
            }
            _ => {}
        }
        Ok(())
    }

    /// The end of the batch: the admin check, then what it changed.
    pub fn finish(self) -> Result<Effects, CheckErr> {
        if self.effects.roles_changed {
            last_admin(self.had_admin, &self.memberships, &self.roles, self.group, self.lex)?;
        }
        Ok(self.effects)
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::groups::perms::fixture::*;

    const TID: &str = "3jzfcijpj2z2a";
    const NOW: i64 = 1_790_000_000_000; // 2026-09-21

    /// Records besides roles and memberships the group is known to have.
    fn stored(fx: &Fx, space: &SpaceRef, collection: &str, rkey: &str) -> Option<Value> {
        let own = space.authority == G;
        match collection {
            ROLE if own => fx.roles.get(rkey).map(Role::to_record),
            MEMBERSHIP if own => fx
                .memberships
                .get(&record_key_to_did(rkey))
                .map(|r| Membership { roles: r.clone(), created_at: "t".into() }.to_record()),
            ABOUT | CONFIG if *space == Fx::meta() && rkey == "self" => Some(json!({})),
            _ => None,
        }
    }

    type W<'a> = (Action, &'a str, &'a str, Option<Value>);

    /// A batch as `who` (None: the host); committed to `fx` if it passes.
    fn batch(fx: &mut Fx, who: Option<&str>, space: &SpaceRef, writes: &[W]) -> Result<Effects, CheckErr> {
        let held = who.map(|w| fx.held(w));
        let mut b = Batch::new(G, space, held.as_ref(), fx.roles.clone(), fx.memberships.clone(), lex(), NOW);
        for (action, collection, rkey, value) in writes {
            let s = stored(fx, space, collection, rkey);
            b.write(*action, collection, rkey, s.as_ref(), value.as_ref())?;
        }
        let (roles, memberships) = (b.roles().clone(), b.memberships().clone());
        let effects = b.finish()?;
        if space.authority == G {
            fx.roles = roles;
            fx.memberships = memberships;
        }
        Ok(effects)
    }
    fn put(
        fx: &mut Fx,
        who: Option<&str>,
        space: &SpaceRef,
        c: &str,
        rkey: &str,
        v: Value,
    ) -> Result<Effects, CheckErr> {
        let action = if stored(fx, space, c, rkey).is_some() { Action::Update } else { Action::Create };
        batch(fx, who, space, &[(action, c, rkey, Some(v))])
    }
    fn del(fx: &mut Fx, who: Option<&str>, space: &SpaceRef, c: &str, rkey: &str) -> Result<Effects, CheckErr> {
        batch(fx, who, space, &[(Action::Delete, c, rkey, None)])
    }
    fn role(fx: &mut Fx, who: Option<&str>, id: &str, v: Value) -> Result<Effects, CheckErr> {
        put(fx, who, &Fx::members(), ROLE, id, v)
    }
    fn membership(fx: &mut Fx, who: Option<&str>, member: &str, roles: &[&str]) -> Result<Effects, CheckErr> {
        put(fx, who, &Fx::members(), MEMBERSHIP, member, json!({ "roles": roles, "createdAt": "t" }))
    }
    fn err(r: Result<Effects, CheckErr>) -> (u16, &'static str) {
        let e = r.unwrap_err();
        (e.status, e.error)
    }
    fn code(r: Result<Effects, CheckErr>) -> &'static str {
        r.map(|_| "").unwrap_or_else(|e| e.error)
    }

    /// T13: a member without permissions may write nothing as the group.
    #[test]
    fn member_without_permissions_writes_nothing() {
        let mut fx = Fx::new(&[BOB]);
        let refused = [
            put(&mut fx, Some(BOB), &Fx::meta(), ABOUT, "self", json!({ "displayName": "Mine" })),
            role(&mut fx, Some(BOB), "admin", json!({ "permissions": ["repo:*"], "canAssign": ["*"] })),
            membership(&mut fx, Some(BOB), BOB, &["admin", "member"]),
        ];
        for r in refused {
            assert_eq!(err(r), (403, "Forbidden"));
        }
        let e = put(&mut fx, Some(BOB), &Fx::meta(), ABOUT, "self", json!({ "displayName": "x" })).unwrap_err();
        assert_eq!(
            e.message,
            format!("Your roles do not let you update org.atgrp.about in at:space/{G}/org.atgrp.meta/self")
        );
    }

    /// T17: each record type has its place, key and shape.
    #[test]
    fn place_key_and_shape() {
        let mut fx = Fx::new(&[]);
        let a = Some(ALICE);
        let (meta, members) = (Fx::meta(), Fx::members());
        let refused = [
            put(&mut fx, a, &members, ABOUT, "self", json!({ "displayName": "x" })),
            put(&mut fx, a, &meta, ABOUT, "other", json!({ "displayName": "x" })),
            put(&mut fx, a, &meta, ABOUT, "self", json!({ "displayName": "  " })),
            put(&mut fx, a, &meta, ABOUT, "self", json!({ "displayName": "x", "website": "ftp://x.example" })),
            put(&mut fx, a, &meta, CONFIG, "self", json!({ "joinPolicy": "whenever" })),
            put(&mut fx, a, &meta, RULE, TID, json!({ "title": "a", "text": "b" })),
            put(&mut fx, a, &members, RULE, "not-a-tid", json!({ "title": "a", "text": "b" })),
            role(&mut fx, a, "ab", json!({})),
            role(&mut fx, a, "Mods", json!({})),
            role(&mut fx, a, "mods", json!({ "permissions": ["not a permission"] })),
            membership(&mut fx, a, DAVE, &["ghost"]),
            membership(&mut fx, a, G, &["member"]),
            membership(&mut fx, a, "dave", &[]),
            del(&mut fx, a, &meta, ABOUT, "self"),
            del(&mut fx, a, &meta, CONFIG, "self"),
        ];
        for (i, r) in refused.into_iter().enumerate() {
            assert_eq!(err(r), (400, "InvalidRequest"), "#{i}");
        }
        assert_eq!(check_clear(G, &members).unwrap_err().status, 400);
        assert_eq!(check_clear(G, &meta).unwrap_err().status, 400);
        assert!(check_clear(G, &SpaceRef::new(G, FORUM, "x")).is_ok());
        let repo = |c: &str, rkey: &str| check_placement(G, Place::Repo, c, rkey, Action::Create, None, false, NOW);
        assert_eq!(repo(ROLE, "mods").unwrap_err().message, "org.atgrp.role records are written in a space");
        assert_eq!(repo(DECLARATION, "x").unwrap_err().status, 400);
        assert!(repo(DECLARATION, "self").is_ok());
        assert!(repo("app.bsky.feed.post", TID).is_ok());
        assert!(must_validate(LABELER) && must_validate(LABEL) && !must_validate("com.example.theme"));
        // Apps may keep modality-specific info about the group in meta.
        assert!(put(&mut fx, a, &meta, "com.example.theme", "self", json!({ "color": "green" })).is_ok());
        assert!(put(&mut fx, a, &members, RULE, TID, json!({ "title": "a", "text": "b" })).is_ok());
        // More of the same rules.
        assert!(put(&mut fx, a, &meta, ABOUT, "self", json!({ "displayName": "x", "website": "HTTPS://x.example" }))
            .is_ok());
        assert!(put(&mut fx, a, &meta, CONFIG, "self", json!({ "joinPolicy": "open" })).is_ok());
        assert!(role(&mut fx, a, "mods", json!({ "permissions": ["rpc:org.atgrp.listJoinRequests"] })).is_ok());
        for p in ["atproto", "transition:generic", "include:not an nsid"] {
            assert_eq!(err(role(&mut fx, a, "mods", json!({ "permissions": [p] }))), (400, "InvalidRequest"), "{p}");
        }
        assert_eq!(err(put(&mut fx, a, &meta, DECLARATION, "self", json!({}))), (400, "InvalidRequest"));
        assert_eq!(err(put(&mut fx, a, &meta, LABELER, "self", json!({}))), (400, "InvalidRequest"));
        assert_eq!(err(put(&mut fx, a, &members, LABELER, "other", json!({}))), (400, "InvalidRequest"));
        assert!(put(&mut fx, a, &members, LABELER, "self", json!({})).is_ok());
        // Deleting something that isn't there is no write at all.
        assert!(del(&mut fx, a, &members, RULE, "3jzfcijpj2z2b").is_ok());
    }

    /// T8: the confirmation is the member's own record. T11: the host keeps
    /// the space index.
    #[test]
    fn host_only_and_member_only_records() {
        let mut fx = Fx::new(&[]);
        let members = Fx::members();
        let c = put(&mut fx, Some(ALICE), &members, CONFIRMATION, "self", json!({ "createdAt": "t" }));
        assert_eq!(err(c), (400, "InvalidRequest"));
        let entry = json!({ "space": format!("at:space/{G}/{FORUM}/x"), "createdAt": "t" });
        assert_eq!(err(put(&mut fx, Some(ALICE), &members, SPACE_ENTRY, TID, entry.clone())), (400, "InvalidRequest"));
        assert!(put(&mut fx, None, &members, SPACE_ENTRY, TID, entry).is_ok());
    }

    /// T10: the meta and members spaces come and go with the group.
    #[test]
    fn fixed_spaces() {
        let e = check_space_create(&Fx::meta(), true).unwrap_err();
        assert_eq!((e.status, e.error), (400, "SpaceAlreadyExists"));
        assert_eq!(check_space_create(&SpaceRef::new(G, MEMBERS_SPACE, "other"), false).unwrap_err().status, 400);
        assert_eq!(check_space_create(&SpaceRef::new(G, INBOX_SPACE, "self"), false).unwrap_err().status, 400);
        assert!(check_space_create(&SpaceRef::new(G, FORUM, "general"), false).is_ok());
        for s in [Fx::meta(), Fx::members()] {
            let e = check_space_delete(&s).unwrap_err();
            assert_eq!((e.status, e.error), (400, "NotAuthorized"));
        }
        assert!(check_space_delete(&SpaceRef::new(G, FORUM, "general")).is_ok());
    }

    /// T18: canAssign bounds whom a member may promote, demote or put out.
    #[test]
    fn can_assign_bounds_memberships() {
        let mut fx = Fx::with_lead();
        let lead = Some(BOB);
        assert!(membership(&mut fx, lead, CAROL, &["member", "helper"]).is_ok());
        assert!(membership(&mut fx, lead, CAROL, &["member"]).is_ok());
        assert_eq!(err(membership(&mut fx, lead, CAROL, &["member", "admin"])), (403, "NotAssignable"));
        assert_eq!(err(membership(&mut fx, lead, CAROL, &["member", "lead"])), (403, "NotAssignable"));
        // An admin can be neither stripped nor ejected, and every current role counts.
        assert_eq!(err(membership(&mut fx, lead, ALICE, &["member"])), (403, "NotAssignable"));
        assert_eq!(err(del(&mut fx, lead, &Fx::members(), MEMBERSHIP, ALICE)), (403, "NotAssignable"));
        assert_eq!(err(del(&mut fx, lead, &Fx::members(), MEMBERSHIP, BOB)), (403, "NotAssignable"));
        // Roles already held and left alone need nothing.
        assert!(membership(&mut fx, lead, BOB, &["lead", "member", "helper"]).is_ok());
        let out = del(&mut fx, lead, &Fx::members(), MEMBERSHIP, CAROL).unwrap();
        assert_eq!(out.removed, vec![CAROL]);
        assert!(out.roles_changed);
        assert!(check_membership_change(&Assignable::default(), G, DAVE, None, None, &fx.roles).is_ok());
        let m = Membership { roles: vec!["admin".into()], created_at: "t".into() };
        let e = check_membership_change(&Assignable::default(), G, DAVE, None, Some(&m), &fx.roles).unwrap_err();
        assert_eq!(e.message, "You may not grant or revoke admin");
    }

    /// T19: nobody grants more than they hold.
    #[test]
    fn nobody_grants_more_than_they_hold() {
        let mut fx = Fx::with_lead();
        let lead = Some(BOB);
        // Their own role, and roles they can't assign, are out of reach.
        assert_eq!(
            err(role(&mut fx, lead, "lead", json!({ "permissions": ["repo:*"], "canAssign": ["*"] }))),
            (403, "NotAssignable")
        );
        assert_eq!(err(role(&mut fx, lead, "fresh", json!({ "canAssign": ["member"] }))), (403, "NotAssignable"));
        assert_eq!(err(del(&mut fx, lead, &Fx::members(), ROLE, "admin")), (403, "NotAssignable"));
        // Being what joiners get is as good as a grant.
        let admin = json!({
            "displayName": "Admin",
            "default": true,
            "permissions": ["include:org.atgrp.authManageAdmin"],
            "canAssign": ["*"],
        });
        assert_eq!(err(role(&mut fx, lead, "admin", admin)), (403, "NotAssignable"));
        // On one they can assign: only permissions and roles of theirs.
        assert_eq!(err(role(&mut fx, lead, "helper", json!({ "permissions": ["repo:*"] }))), (403, "ScopeNotHeld"));
        let r = role(&mut fx, lead, "helper", json!({ "permissions": ["include:org.atgrp.authManageAdmin"] }));
        assert_eq!(err(r), (403, "ScopeNotHeld"));
        assert_eq!(err(role(&mut fx, lead, "helper", json!({ "canAssign": ["lead"] }))), (403, "NotAssignable"));
        assert_eq!(err(role(&mut fx, lead, "helper", json!({ "canAssign": ["*"] }))), (403, "NotAssignable"));
        let ok = json!({
            "permissions": ["rpc:org.atgrp.listJoinRequests?aud=*", "space:*?action=read&manage=update"],
            "canAssign": ["member"],
        });
        assert!(role(&mut fx, lead, "helper", ok).is_ok());
        assert_eq!(fx.roles["helper"].can_assign, ["member"]);
        // A role with no grant is only a name, which anyone who writes roles may change.
        assert!(role(&mut fx, lead, "flair", json!({ "displayName": "Green thumb" })).is_ok());
        // Permissions that expand to nothing are never held.
        let r = role(&mut fx, lead, "helper", json!({ "permissions": ["include:com.example.unknownSet"] }));
        assert_eq!(err(r), (403, "ScopeNotHeld"));
        // The host is not bounded.
        assert!(role(&mut fx, None, "helper", json!({ "permissions": ["repo:*"], "canAssign": ["*"] })).is_ok());
        let e = role(&mut fx, lead, "admin", json!({ "displayName": "A" })).unwrap_err();
        assert_eq!(e.message, "You may not change the grants of role admin");
    }

    /// T20: a policy update grants no more than its maker holds.
    #[test]
    fn policy_updates_are_bounded() {
        let mut fx = Fx::with_lead();
        let forum = fx.forum(
            "general",
            policy(json!([{ "role": "admin", "read": true, "write": true }, { "role": "member", "read": true }])),
        );
        let was = fx.spaces.last().unwrap().1.clone();
        let lead = fx.held(BOB);
        let mine = fx.memberships[BOB].clone();
        let update = |fx: &Fx, space: &SpaceRef, was: &GroupPolicy, p: Value| {
            let now = GroupPolicy::from_lex(&p, &fx.roles).unwrap();
            check_policy_change(&lead, space, was, &now, &mine, &fx.roles, lex()).map_err(|e| (e.status, e.error))
        };
        let admin = json!({ "role": "admin", "read": true, "write": true });
        let member = json!({ "role": "member", "read": true });
        let na = Err((403, "NotAuthorized"));
        assert_eq!(
            update(&fx, &forum, &was, policy(json!([admin, member, { "role": "helper", "read": true }]))),
            Ok(())
        );
        assert_eq!(update(&fx, &forum, &was, policy(json!([admin, member, { "role": "helper", "write": true }]))), na);
        assert_eq!(update(&fx, &forum, &was, policy(json!([admin, member, { "role": "lead", "read": true }]))), na);
        // Takes the admins' grant away.
        assert_eq!(update(&fx, &forum, &was, policy(json!([member]))), na);
        let pin = json!({ "role": "helper", "permissions": ["space:*?collection=com.example.pin"] });
        assert_eq!(update(&fx, &forum, &was, policy(json!([admin, member, pin]))), na);
        let manage = json!({ "role": "helper", "permissions": ["space:*?action=read&manage=update"] });
        assert_eq!(update(&fx, &forum, &was, policy(json!([admin, member, manage]))), Ok(()));
        // Unchanged grants need nothing, in any order.
        assert_eq!(update(&fx, &forum, &was, policy(json!([member, admin]))), Ok(()));
        // Opening a space to anyone takes reading it.
        let staff = fx.forum("staff", policy(json!([admin])));
        let was_staff = fx.spaces.last().unwrap().1.clone();
        let mut open = policy(json!([admin]));
        open["publicRead"] = json!(true);
        assert_eq!(update(&fx, &staff, &was_staff, open.clone()), na);
        assert_eq!(
            update(&fx, &forum, &was, {
                let mut p = policy(json!([admin, member]));
                p["publicRead"] = json!(true);
                p
            }),
            Ok(())
        );
        // The lead may update a space's policy at all: manage=update.
        let t = crate::oauth::scopes::SpaceTarget { space_type: FORUM, authority: G, skey: "staff" };
        assert!(crate::groups::perms::allows(
            &lead.atoms,
            &Atom::space(&t, crate::oauth::scopes::SpaceAccess::Manage("update"))
        ));
        assert!(!crate::groups::perms::allows(
            &lead.atoms,
            &Atom::space(&t, crate::oauth::scopes::SpaceAccess::Manage("create"))
        ));
    }

    /// T21: the group is never left without an admin.
    #[test]
    fn never_without_an_admin() {
        for who in [Some(ALICE), None] {
            let mut fx = Fx::new(&[BOB]);
            let lc = (400, "LastConfigurer");
            assert_eq!(err(membership(&mut fx, who, ALICE, &["member"])), lc);
            assert_eq!(err(del(&mut fx, who, &Fx::members(), MEMBERSHIP, ALICE)), lc);
            assert_eq!(err(del(&mut fx, who, &Fx::members(), ROLE, "admin")), lc);
            assert_eq!(err(role(&mut fx, who, "admin", json!({ "displayName": "Admin" }))), lc);
        }
        let mut fx = Fx::new(&[BOB]);
        // Leaving is the host's write.
        assert_eq!(err(del(&mut fx, None, &Fx::members(), MEMBERSHIP, ALICE)), (400, "LastConfigurer"));
        // A batch counts as it leaves things: handing over in one is fine.
        let handover = batch(
            &mut fx,
            Some(ALICE),
            &Fx::members(),
            &[
                (Action::Update, MEMBERSHIP, ALICE, Some(json!({ "roles": ["member"], "createdAt": "t" }))),
                (Action::Update, MEMBERSHIP, BOB, Some(json!({ "roles": ["admin", "member"], "createdAt": "t" }))),
            ],
        );
        assert!(handover.is_ok());
        assert!(del(&mut fx, None, &Fx::members(), MEMBERSHIP, ALICE).is_ok());
        // A group that had no admin may stay that way.
        let mut roles = fx.roles.clone();
        roles.remove("admin");
        assert!(last_admin(false, &fx.memberships, &roles, G, lex()).is_ok());
        assert!(last_admin(true, &fx.memberships, &roles, G, lex()).is_err());
    }

    /// T22: a batch lands whole or not at all, judged by the roles before it.
    #[test]
    fn batches_are_judged_by_the_roles_before() {
        let mut fx = Fx::with_lead();
        let w = |did: &'static str, roles: &[&str]| {
            (Action::Update, MEMBERSHIP, did, Some(json!({ "roles": roles, "createdAt": "t" })))
        };
        let res = batch(
            &mut fx,
            Some(BOB),
            &Fx::members(),
            &[w(CAROL, &["member", "helper"]), w(BOB, &["member", "lead", "admin"])],
        );
        assert_eq!(err(res), (403, "NotAssignable"));
        assert_eq!(fx.memberships[CAROL], ["member"]);
        // Each write sees the ones before it.
        let res = batch(
            &mut fx,
            None,
            &Fx::members(),
            &[
                (Action::Create, ROLE, "poster", Some(json!({}))),
                (Action::Create, MEMBERSHIP, DAVE, Some(json!({ "roles": ["poster", "poster"], "createdAt": "t" }))),
                (Action::Delete, ROLE, "poster", None),
                (Action::Delete, ROLE, "poster", None),
            ],
        )
        .unwrap();
        assert_eq!((res.joined, res.admitted), (vec![DAVE.to_string()], vec![DAVE.to_string()]));
        assert_eq!(fx.memberships[DAVE], ["poster"]);
        assert!(!fx.roles.contains_key("poster"));
        // A membership naming a role deleted earlier in the batch is refused.
        let res = batch(
            &mut fx,
            None,
            &Fx::members(),
            &[(Action::Delete, ROLE, "helper", None), w(CAROL, &["member", "helper"])],
        );
        assert_eq!(err(res), (400, "InvalidRequest"));
    }

    /// T29, T31: invites go in someone else's inbox, take the permission,
    /// and expire in the future; an inbox takes only invites.
    #[test]
    fn invites() {
        let mut fx = Fx::new(&[CAROL]);
        let inbox = SpaceRef::new(BOB, INBOX_SPACE, "self");
        let invite = |exp: Option<&str>| match exp {
            Some(e) => json!({ "createdAt": "t", "expiresAt": e }),
            None => json!({ "createdAt": "t" }),
        };
        assert_eq!(err(put(&mut fx, Some(CAROL), &inbox, INVITE, TID, invite(None))), (403, "Forbidden"));
        assert_eq!(
            err(put(&mut fx, None, &inbox, "com.example.note", "x", json!({ "text": "hi" }))),
            (400, "InvalidRequest")
        );
        assert_eq!(err(put(&mut fx, None, &Fx::meta(), INVITE, TID, invite(None))), (400, "InvalidRequest"));
        assert_eq!(
            err(put(&mut fx, None, &SpaceRef::new(G, INBOX_SPACE, "self"), INVITE, TID, invite(None))),
            (400, "InvalidRequest")
        );
        assert!(put(&mut fx, Some(ALICE), &inbox, INVITE, TID, invite(None)).is_ok());
        assert_eq!(err(put(&mut fx, Some(ALICE), &inbox, INVITE, "x", invite(None))), (400, "InvalidRequest"));
        assert_eq!(
            err(put(&mut fx, Some(ALICE), &inbox, INVITE, TID, invite(Some("2026-01-01T00:00:00Z")))),
            (400, "InvalidRequest")
        );
        assert_eq!(err(put(&mut fx, Some(ALICE), &inbox, INVITE, TID, invite(Some("soon")))), (400, "InvalidRequest"));
        assert!(put(&mut fx, Some(ALICE), &inbox, INVITE, TID, invite(Some("2027-01-01T00:00:00.000Z"))).is_ok());
        // A write elsewhere touches no roles.
        let fx2 = fx.clone();
        assert!(del(&mut fx, Some(ALICE), &inbox, INVITE, TID).is_ok());
        assert_eq!(fx.memberships, fx2.memberships);
    }

    /// T35: labels stay beside their subject.
    #[test]
    fn labels() {
        let mut fx = Fx::new(&[BOB]);
        fx.role(
            "moderator",
            json!({
                "permissions": ["include:org.atgrp.authModerate", "space:*?collection=com.atproto.label.record"],
                "canAssign": ["member"],
            }),
        );
        fx.seed(CAROL, &["moderator", "member"]);
        let forum = fx.forum(
            "general",
            policy(json!([{ "role": "admin", "read": true }, { "role": "member", "read": true, "write": true }])),
        );
        let post = format!("{}/{BOB}/com.example.thread/one", forum.uri());
        let label = |uri: &str, val: &str| json!({ "uri": uri, "val": val, "cts": "t" });
        let m = Some(CAROL);
        let made = put(&mut fx, m, &forum, LABEL, TID, label(&post, "!hide")).unwrap();
        assert_eq!(
            made.labels,
            vec![LabelEvent {
                uri: post.clone(),
                val: "!hide".into(),
                cid: None,
                label: format!("{}/{G}/{LABEL}/{TID}", forum.uri()),
                deleted: false,
            }]
        );
        assert!(!made.roles_changed);
        let members = Fx::members();
        assert_eq!(err(put(&mut fx, m, &members, LABEL, TID, label(&post, "!hide"))), (400, "InvalidRequest"));
        assert_eq!(err(put(&mut fx, m, &forum, LABEL, TID, label(BOB, "!hide"))), (400, "InvalidRequest"));
        assert!(put(&mut fx, m, &members, LABEL, TID, label(BOB, "!hide")).is_ok());
        assert_eq!(err(put(&mut fx, m, &forum, LABEL, TID, label(&post, "Not OK"))), (400, "InvalidRequest"));
        assert_eq!(
            err(put(&mut fx, m, &forum, LABEL, TID, label("https://x.example", "spam"))),
            (400, "InvalidRequest")
        );
        assert_eq!(err(put(&mut fx, m, &forum, LABEL, TID, label("did:nope", "spam"))), (400, "InvalidRequest"));
        assert_eq!(err(put(&mut fx, m, &forum, LABEL, "self", label(&post, "spam"))), (400, "InvalidRequest"));
        assert_eq!(err(put(&mut fx, m, &forum, LABEL, TID, label(&forum.uri(), "spam"))), (400, "InvalidRequest"));
        // A label changed in a batch: the old one is taken off, the new one put on.
        let changed = batch(
            &mut fx,
            m,
            &forum,
            &[
                (Action::Create, LABEL, TID, Some(label(&post, "!hide"))),
                (Action::Update, LABEL, TID, Some(label(&post, "!warn"))),
                (Action::Update, LABEL, TID, Some(label(&post, "!warn"))),
                (Action::Delete, LABEL, TID, None),
            ],
        )
        .unwrap();
        let ev: Vec<(&str, bool)> = changed.labels.iter().map(|e| (e.val.as_str(), e.deleted)).collect();
        assert_eq!(ev, [("!hide", false), ("!hide", true), ("!warn", false), ("!warn", true)]);
        // Bob, a member, may not label.
        assert_eq!(code(put(&mut fx, Some(BOB), &forum, LABEL, TID, label(&post, "!hide"))), "Forbidden");
    }
}
