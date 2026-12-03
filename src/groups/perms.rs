//! The permission algebra for group roles, ported from vivarium
//! (`packages/pds/src/groups/permissions.ts` and the role half of
//! `groups/host.ts`). A scope decomposes into atoms (one space × action ×
//! collection, one rpc method × audience, …), which can be compared
//! ([`covers`]: does a role hold at least this?) and intersected ([`meet`]:
//! what of a requested scope does a role grant?).
//!
//! Scopes are parsed by vlpds's own grammar (`oauth::scopes`), then read with
//! vivarium's atom semantics:
//! - a `space:` scope without `collection` takes its type's declared
//!   collections for writes, none for `space:*`, and any (`*`) for a type the
//!   [`Lexicons`] don't know (vivarium: unresolvable offline);
//! - reads (`read`, `read_self`) ignore collections;
//! - `authority=self` is the group (vlpds's parser keeps `self` and resolves
//!   it at token issue; here it is resolved at decomposition). The defaults
//!   for `space:` (`authority=self`, `skey=*`, actions read/create/update/
//!   delete, also when only `manage` is given) are the same in both parsers;
//! - `rpc:` without `aud` means any audience, as vivarium. vlpds's grammar
//!   requires `aud`, so such a scope is re-read with `aud=*`. `rpc:*?aud=*`,
//!   which vlpds refuses, stays refused (it would hand a role every method);
//! - `account:` atoms are the attribute only (vlpds's `action` is ignored, as
//!   vivarium has none), and `identity:` takes only what vlpds parses
//!   (`handle`, `*`);
//! - collections are exact or `*`, never prefixes.
//!
//! `include:` sets and space types' collections come from a [`Lexicons`].

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;

use super::model::{GroupPolicy, Role, SpaceRef, EVERY, MEMBERS_SPACE, ROLE};
use crate::oauth::scopes::{IncludeScope, Permission, SpaceAccess, SpaceTarget};
use crate::oauth::util::form_encode;

/// The lexicons the engine resolves names through: the bundled
/// `org.atgrp.*` ones (and any others the host knows).
pub trait Lexicons {
    /// `defs.main` of the permission-set lexicon `nsid` (the object holding
    /// `permissions`), as `IncludeScope::to_permissions` takes it.
    fn permission_set(&self, nsid: &str) -> Option<&Value>;
    /// The `collections` a space-type lexicon declares (`defs.main.type == "space"`).
    fn space_collections(&self, space_type: &str) -> Option<&[String]>;
}

/// One indivisible permission. Every field is an exact value or `*`.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Atom {
    Space { authority: String, space_type: String, skey: String, action: String, collection: String },
    Manage { authority: String, space_type: String, skey: String, op: String },
    Repo { collection: String, action: String },
    Rpc { lxm: String, aud: String },
    Blob { mime: String },
    Account { attr: String },
    Identity { attr: String },
}

/// How a field compares (vivarium `fieldCovers` switches on the field's name).
#[derive(Clone, Copy, PartialEq, Eq)]
enum F {
    Plain,
    Action,
    Aud,
    Mime,
}

const READS: [&str; 2] = ["read", "read_self"];
const WRITES: [&str; 3] = ["create", "update", "delete"];

impl Atom {
    fn kind(&self) -> u8 {
        match self {
            Atom::Space { .. } => 0,
            Atom::Manage { .. } => 1,
            Atom::Repo { .. } => 2,
            Atom::Rpc { .. } => 3,
            Atom::Blob { .. } => 4,
            Atom::Account { .. } => 5,
            Atom::Identity { .. } => 6,
        }
    }

    /// The fields in a fixed order per kind.
    fn fields(&self) -> Vec<(F, &str)> {
        use F::*;
        match self {
            Atom::Space { authority, space_type, skey, action, collection } => {
                vec![(Plain, authority), (Plain, space_type), (Plain, skey), (Action, action), (Plain, collection)]
            }
            Atom::Manage { authority, space_type, skey, op } => {
                vec![(Plain, authority), (Plain, space_type), (Plain, skey), (Plain, op)]
            }
            Atom::Repo { collection, action } => vec![(Plain, collection), (Action, action)],
            Atom::Rpc { lxm, aud } => vec![(Plain, lxm), (Aud, aud)],
            Atom::Blob { mime } => vec![(Mime, mime)],
            Atom::Account { attr } | Atom::Identity { attr } => vec![(Plain, attr)],
        }
    }

    /// An atom of this kind with these field values, in [`Atom::fields`] order.
    fn rebuild(&self, mut v: Vec<String>) -> Atom {
        let mut next = || v.remove(0);
        match self {
            Atom::Space { .. } => {
                Atom::Space { authority: next(), space_type: next(), skey: next(), action: next(), collection: next() }
            }
            Atom::Manage { .. } => Atom::Manage { authority: next(), space_type: next(), skey: next(), op: next() },
            Atom::Repo { .. } => Atom::Repo { collection: next(), action: next() },
            Atom::Rpc { .. } => Atom::Rpc { lxm: next(), aud: next() },
            Atom::Blob { .. } => Atom::Blob { mime: next() },
            Atom::Account { .. } => Atom::Account { attr: next() },
            Atom::Identity { .. } => Atom::Identity { attr: next() },
        }
    }

    /// vivarium `atomFor` of a space check: reads ask for any collection.
    pub fn space(t: &SpaceTarget, access: SpaceAccess) -> Atom {
        let at = |action: &str, collection: &str| Atom::Space {
            authority: t.authority.into(),
            space_type: t.space_type.into(),
            skey: t.skey.into(),
            action: action.into(),
            collection: collection.into(),
        };
        match access {
            SpaceAccess::Read => at("read", EVERY),
            SpaceAccess::ReadSelf => at("read_self", EVERY),
            SpaceAccess::Write(action, collection) => at(action, collection),
            SpaceAccess::Manage(op) => Atom::Manage {
                authority: t.authority.into(),
                space_type: t.space_type.into(),
                skey: t.skey.into(),
                op: op.into(),
            },
        }
    }
    pub fn repo(collection: &str, action: &str) -> Atom {
        Atom::Repo { collection: collection.into(), action: action.into() }
    }
    pub fn rpc(lxm: &str, aud: &str) -> Atom {
        Atom::Rpc { lxm: lxm.into(), aud: aud.into() }
    }
    pub fn blob(mime: &str) -> Atom {
        Atom::Blob { mime: mime.into() }
    }
    pub fn account(attr: &str) -> Atom {
        Atom::Account { attr: attr.into() }
    }
    pub fn identity(attr: &str) -> Atom {
        Atom::Identity { attr: attr.into() }
    }

    /// The atom with its space fields replaced by `space`'s (space and manage atoms only).
    fn in_space(&self, space: &SpaceRef) -> Option<Atom> {
        match self.clone() {
            Atom::Space { action, collection, .. } => Some(Atom::Space {
                authority: space.authority.clone(),
                space_type: space.space_type.clone(),
                skey: space.skey.clone(),
                action,
                collection,
            }),
            Atom::Manage { op, .. } => Some(Atom::Manage {
                authority: space.authority.clone(),
                space_type: space.space_type.clone(),
                skey: space.skey.clone(),
                op,
            }),
            _ => None,
        }
    }
}

/// `read` on a space as the member reading it.
fn read_atom(space: &SpaceRef) -> Atom {
    Atom::Space {
        authority: space.authority.clone(),
        space_type: space.space_type.clone(),
        skey: space.skey.clone(),
        action: "read".into(),
        collection: EVERY.into(),
    }
}

/// A scope as vlpds parses it, but with vivarium's `rpc:` default audience.
pub fn parse_permission(scope: &str) -> Option<Permission> {
    if let Some(p) = Permission::parse(scope) {
        return Some(p);
    }
    let is_rpc = scope.starts_with("rpc:") || scope.starts_with("rpc?");
    if is_rpc && !scope.contains("aud=") {
        let sep = if scope.contains('?') { '&' } else { '?' };
        return Permission::parse(&format!("{scope}{sep}aud=*"));
    }
    None
}

/// vivarium `scopeIsKnown`, through vlpds's grammar: a permission, an
/// `include:`, or one of the static scopes.
pub fn is_known_scope(scope: &str) -> bool {
    matches!(scope, "atproto" | "transition:generic" | "transition:chat.bsky" | "transition:email")
        || parse_permission(scope).is_some()
        || IncludeScope::parse(scope).is_some()
}

fn permission_atoms(p: &Permission, group: &str, lex: &dyn Lexicons) -> Vec<Atom> {
    match p {
        Permission::Repo { collection, action } => {
            collection.iter().flat_map(|c| action.iter().map(move |a| Atom::repo(c, a))).collect()
        }
        Permission::Rpc { aud, lxm } => lxm.iter().map(|l| Atom::rpc(l, aud)).collect(),
        Permission::Blob { accept } => accept.iter().map(|m| Atom::blob(m)).collect(),
        Permission::Account { attr, .. } => vec![Atom::account(attr)],
        Permission::Identity { attr } => vec![Atom::identity(attr)],
        Permission::Space(sp) => {
            let authority = if sp.authority == "self" { group } else { &sp.authority };
            let collections: Vec<String> = match &sp.collection {
                Some(c) if !c.is_empty() => c.clone(),
                _ if sp.space_type == EVERY => vec![],
                _ => match lex.space_collections(&sp.space_type) {
                    Some(c) => c.to_vec(),
                    None => vec![EVERY.into()],
                },
            };
            let at = |action: &str, collection: &str| Atom::Space {
                authority: authority.into(),
                space_type: sp.space_type.clone(),
                skey: sp.skey.clone(),
                action: action.into(),
                collection: collection.into(),
            };
            let mut out = Vec::new();
            for action in &sp.action {
                if READS.contains(&action.as_str()) {
                    out.push(at(action, EVERY));
                } else {
                    out.extend(collections.iter().map(|c| at(action, c)));
                }
            }
            for op in sp.manage.iter().flatten() {
                out.push(Atom::Manage {
                    authority: authority.into(),
                    space_type: sp.space_type.clone(),
                    skey: sp.skey.clone(),
                    op: op.clone(),
                });
            }
            out
        }
    }
}

/// vivarium `atomsOf`: a scope as atoms, permission sets expanded, `self`
/// made `group`. Anything unparseable, the static scopes included, is none.
pub fn atoms_of(scope: &str, group: &str, lex: &dyn Lexicons) -> Vec<Atom> {
    if scope.starts_with("include:") || scope.starts_with("include?") {
        let Some(inc) = IncludeScope::parse(scope) else { return vec![] };
        let Some(set) = lex.permission_set(&inc.nsid) else { return vec![] };
        return inc.to_permissions(set, true).iter().flat_map(|p| permission_atoms(p, group, lex)).collect();
    }
    match parse_permission(scope) {
        Some(p) => permission_atoms(&p, group, lex),
        None => vec![],
    }
}

fn audience(aud: &str) -> &str {
    aud.split('#').next().unwrap_or(aud)
}

/// vivarium `fieldCovers`: does holding `value` of a field include `want` of it?
fn field_covers(f: F, value: &str, want: &str) -> bool {
    if value == EVERY || value == want {
        return true;
    }
    match f {
        F::Action => value == "read" && want == "read_self",
        // An audience may be named with or without its service fragment.
        F::Aud => value == audience(want) || audience(value) == want,
        F::Mime => value == "*/*" || (value.ends_with("/*") && want.starts_with(&value[..value.len() - 1])),
        F::Plain => false,
    }
}

/// vivarium `atomCovers`.
pub fn atom_covers(held: &Atom, want: &Atom) -> bool {
    held.kind() == want.kind() && held.fields().iter().zip(want.fields()).all(|((f, h), (_, w))| field_covers(*f, h, w))
}

/// vivarium `covers`: some held atom covers `want`.
pub fn covers(held: &[Atom], want: &Atom) -> bool {
    held.iter().any(|h| atom_covers(h, want))
}

/// vivarium `meet`: the largest atom inside both, or None.
pub fn meet(a: &Atom, b: &Atom) -> Option<Atom> {
    if a.kind() != b.kind() {
        return None;
    }
    let mut out = Vec::new();
    for ((f, x), (_, y)) in a.fields().into_iter().zip(b.fields()) {
        if field_covers(f, x, y) {
            out.push(y.to_string());
        } else if field_covers(f, y, x) {
            out.push(x.to_string());
        } else {
            return None;
        }
    }
    Some(a.rebuild(out))
}

/// vivarium `intersect`: everything in both `wants` and `held`, without
/// atoms another one covers.
pub fn intersect(wants: &[Atom], held: &[Atom]) -> Vec<Atom> {
    let mut out: Vec<Atom> = Vec::new();
    for w in wants {
        for h in held {
            let Some(atom) = meet(w, h) else { continue };
            if covers(&out, &atom) {
                continue;
            }
            out.retain(|o| !atom_covers(&atom, o));
            out.push(atom);
        }
    }
    out
}

/// vivarium `isWrite`.
pub fn is_write(a: &Atom) -> bool {
    match a {
        Atom::Repo { .. } => true,
        Atom::Space { action, .. } => WRITES.contains(&action.as_str()),
        _ => false,
    }
}

/// The group's whole public repo: every write to every collection.
pub fn holds_whole_repo(held: &[Atom]) -> bool {
    WRITES.iter().all(|a| covers(held, &Atom::repo(EVERY, a)))
}

/// `?k=v&…` as `URLSearchParams` writes it, `:` left readable (as on
/// consent screens and in token responses).
fn query(pairs: &[(String, String)]) -> String {
    let q = form_encode(pairs).replace("%3A", ":");
    if q.is_empty() {
        q
    } else {
        format!("?{q}")
    }
}

fn pairs(k: &str, vals: &[&str]) -> Vec<(String, String)> {
    vals.iter().map(|v| (k.to_string(), v.to_string())).collect()
}

/// vivarium `atomsToScopes`: atoms sharing a space (or a method audience)
/// and actions become one scope. `action` is always spelled out, since
/// leaving it out would ask for the defaults.
pub fn atoms_to_scopes(atoms: &[Atom]) -> Vec<String> {
    let mut out = Vec::new();
    let mut by_space: Vec<((&str, &str, &str), Vec<&Atom>)> = Vec::new();
    let mut repo: Vec<(&str, Vec<&str>)> = Vec::new();
    for a in atoms {
        match a {
            Atom::Space { authority, space_type, skey, .. } | Atom::Manage { authority, space_type, skey, .. } => {
                let key = (space_type.as_str(), authority.as_str(), skey.as_str());
                match by_space.iter_mut().find(|(k, _)| *k == key) {
                    Some((_, items)) => items.push(a),
                    None => by_space.push((key, vec![a])),
                }
            }
            Atom::Repo { collection, action } => match repo.iter_mut().find(|(c, _)| c == collection) {
                Some((_, acts)) => {
                    if !acts.contains(&action.as_str()) {
                        acts.push(action)
                    }
                }
                None => repo.push((collection, vec![action])),
            },
            Atom::Rpc { lxm, aud } => out.push(format!("rpc:{lxm}{}", query(&pairs("aud", &[aud])))),
            Atom::Blob { mime } => out.push(format!("blob:{mime}")),
            Atom::Account { attr } => out.push(format!("account:{attr}")),
            Atom::Identity { attr } => out.push(format!("identity:{attr}")),
        }
    }
    for ((space_type, authority, skey), items) in by_space {
        let mut reads = Vec::new();
        let mut ops = Vec::new();
        let mut by_collection: Vec<(&str, Vec<&str>)> = Vec::new();
        for a in &items {
            match a {
                Atom::Space { action, .. } if READS.contains(&action.as_str()) => reads.push(action.as_str()),
                Atom::Space { action, collection, .. } => {
                    match by_collection.iter_mut().find(|(c, _)| c == collection) {
                        Some((_, list)) => list.push(action),
                        None => by_collection.push((collection, vec![action])),
                    }
                }
                Atom::Manage { op, .. } => ops.push(op.as_str()),
                _ => {}
            }
        }
        let at = [("authority".to_string(), authority.to_string()), ("skey".to_string(), skey.to_string())];
        let scope = |extra: Vec<(String, String)>| {
            let mut all = at.to_vec();
            all.extend(extra);
            format!("space:{space_type}{}", query(&all))
        };
        let mut by_actions: Vec<(String, Vec<&str>)> = Vec::new();
        for (collection, mut list) in by_collection {
            list.sort();
            let k = list.join(" ");
            match by_actions.iter_mut().find(|(x, _)| *x == k) {
                Some((_, cols)) => cols.push(collection),
                None => by_actions.push((k, vec![collection])),
            }
        }
        if !reads.is_empty() || !ops.is_empty() {
            let mut extra = pairs("action", if reads.is_empty() { &["read_self"] } else { &reads });
            extra.extend(pairs("manage", &ops));
            out.push(scope(extra));
        }
        for (k, collections) in by_actions {
            let mut extra = pairs("collection", &collections);
            extra.extend(pairs("action", &k.split(' ').collect::<Vec<_>>()));
            out.push(scope(extra));
        }
    }
    for (collection, actions) in repo {
        let q = if actions.len() == WRITES.len() { String::new() } else { query(&pairs("action", &actions)) };
        out.push(format!("repo:{collection}{q}"));
    }
    out
}

/// Read or write access to a space under its policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access {
    Read,
    Write,
}

/// The roles a membership names that exist, each once, in its order (a
/// membership naming a deleted role gets nothing from it).
pub fn roles_of<'a>(member_roles: &[String], roles: &'a BTreeMap<String, Role>) -> Vec<&'a Role> {
    let mut out: Vec<&Role> = Vec::new();
    for r in member_roles {
        if let Some(role) = roles.get(r) {
            if !out.iter().any(|o| o.id == role.id) {
                out.push(role);
            }
        }
    }
    out
}

/// vivarium `spaceAccess`: `org.atgrp.policy` access for an account acting
/// as itself (`user` None: anonymous). The group always has it.
pub fn space_access(
    group: &str,
    policy: &GroupPolicy,
    user: Option<&str>,
    member_roles: &[String],
    roles: &BTreeMap<String, Role>,
    access: Access,
) -> bool {
    if user == Some(group) {
        return true;
    }
    if access == Access::Read && policy.public_read() {
        return true;
    }
    if user.is_none() {
        return false;
    }
    let held = roles_of(member_roles, roles);
    policy.grants.iter().any(|g| {
        held.iter().any(|r| r.id == g.role)
            && match access {
                Access::Read => g.read(),
                Access::Write => g.write(),
            }
    })
}

/// The roles a member may give out or take away: the union of their roles' `canAssign`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Assignable(pub BTreeSet<String>);

impl Assignable {
    /// What the host itself may assign: every role.
    pub fn every() -> Assignable {
        Assignable(BTreeSet::from([EVERY.to_string()]))
    }
    pub fn has_every(&self) -> bool {
        self.0.contains(EVERY)
    }
    /// vivarium `assigns`.
    pub fn assigns(&self, role: &str) -> bool {
        self.has_every() || self.0.contains(role)
    }
}

/// What a member may do acting as the group.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Held {
    pub atoms: Vec<Atom>,
    pub assignable: Assignable,
}

/// vivarium `policyAtoms`: a policy grant's permissions, which apply only
/// to the policy's own space (anything else in them is dropped).
pub fn policy_atoms(space: &SpaceRef, permissions: &[String], lex: &dyn Lexicons) -> Vec<Atom> {
    permissions
        .iter()
        .flat_map(|p| atoms_of(p, &space.authority, lex))
        .filter_map(|a| meet(&a, &a.in_space(space)?))
        .collect()
}

/// vivarium `held` and `canAssign`: the member's roles' group-wide
/// permissions, plus each space policy's grants held to that space, plus
/// `read` of every space a grant lets them read (reading a space as a
/// member lets an app read it as the group for them).
pub fn held(
    group: &str,
    member_roles: &[String],
    roles: &BTreeMap<String, Role>,
    spaces: &[(SpaceRef, GroupPolicy)],
    lex: &dyn Lexicons,
) -> Held {
    let mine = roles_of(member_roles, roles);
    let mut atoms: Vec<Atom> =
        mine.iter().flat_map(|r| r.permissions.iter().flat_map(|p| atoms_of(p, group, lex))).collect();
    for (space, policy) in spaces {
        for g in policy.grants.iter().filter(|g| mine.iter().any(|r| r.id == g.role)) {
            atoms.extend(policy_atoms(space, g.permissions(), lex));
            if g.read() {
                atoms.push(read_atom(space));
            }
        }
    }
    let assignable = Assignable(mine.iter().flat_map(|r| r.can_assign.iter().cloned()).collect());
    Held { atoms, assignable }
}

/// vivarium `allows`: do the member's roles let them do `want` as the group?
/// (A check no role can grant, like a full session, never gets here.)
pub fn allows(held: &[Atom], want: &Atom) -> bool {
    if covers(held, want) {
        return true;
    }
    match want {
        // A file is uploaded to be put in a record: any write will do.
        Atom::Blob { .. } => held.iter().any(is_write),
        // The host can't see what another service's method does with the
        // group's name, so calling one takes the whole public repo.
        Atom::Rpc { lxm, .. } if !lxm.starts_with("org.atgrp.") => holds_whole_repo(held),
        _ => false,
    }
}

/// A requested OAuth scope, narrowed.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Narrowed {
    pub granted: Vec<String>,
    pub withheld: Vec<String>,
}

/// vivarium `narrow`: a requested scope cut down to what the member holds,
/// permission sets expanded and `self` made the group. The consent-time
/// bound; roles are asked again on every request.
pub fn narrow(group: &str, held: &[Atom], scope: &str, lex: &dyn Lexicons) -> Narrowed {
    let whole = holds_whole_repo(held);
    let writes = held.iter().any(is_write);
    let mut out = Narrowed::default();
    for s in scope.split(' ').filter(|s| !s.is_empty()) {
        if s == "atproto" {
            if !out.granted.iter().any(|g| g == s) {
                out.granted.push(s.into());
            }
        } else if s == "transition:generic" || s == "transition:chat.bsky" {
            if whole { &mut out.granted } else { &mut out.withheld }.push(s.into());
        } else {
            let wants = atoms_of(s, group, lex);
            let plain: Vec<Atom> = wants.iter().filter(|a| !matches!(a, Atom::Blob { .. })).cloned().collect();
            let mut kept = intersect(&plain, held);
            for w in &wants {
                match w {
                    Atom::Blob { .. } if writes => kept.push(w.clone()),
                    Atom::Rpc { lxm, .. } if whole && !lxm.starts_with("org.atgrp.") && lxm != EVERY => {
                        kept.push(w.clone())
                    }
                    _ => {}
                }
            }
            for g in atoms_to_scopes(&kept) {
                if !out.granted.contains(&g) {
                    out.granted.push(g);
                }
            }
            if wants.is_empty() || !wants.iter().all(|w| covers(&kept, w)) {
                out.withheld.push(s.into());
            }
        }
    }
    out
}

/// What makes a role an admin's: it assigns every role, and it may update
/// roles in the members space.
pub fn is_admin_role(group: &str, role: &Role, lex: &dyn Lexicons) -> bool {
    let want = Atom::Space {
        authority: group.into(),
        space_type: MEMBERS_SPACE.into(),
        skey: "self".into(),
        action: "update".into(),
        collection: ROLE.into(),
    };
    role.can_assign.iter().any(|c| c == EVERY)
        && role.permissions.iter().any(|p| atoms_of(p, group, lex).iter().any(|a| atom_covers(a, &want)))
}

/// vivarium `hasAdmin`: someone holds an admin role (`memberships`: DID → role IDs).
pub fn has_admin(
    group: &str,
    roles: &BTreeMap<String, Role>,
    memberships: &BTreeMap<String, Vec<String>>,
    lex: &dyn Lexicons,
) -> bool {
    let admin: Vec<&str> =
        roles.iter().filter(|(_, r)| is_admin_role(group, r, lex)).map(|(k, _)| k.as_str()).collect();
    memberships.values().any(|held| held.iter().any(|r| admin.contains(&r.as_str())))
}

/// The lexicons bundled with the server (`lexicons/atgrp`): `include:`
/// resolves only the `org.atgrp.*` permission sets, never a fetched one, so
/// what a role holds can't change with a third party's lexicon. A space type
/// that isn't bundled is unknown (its writes cover any collection).
pub struct Bundled;

impl Lexicons for Bundled {
    fn permission_set(&self, nsid: &str) -> Option<&Value> {
        if !nsid.starts_with("org.atgrp.") {
            return None;
        }
        let main = &crate::lexicon::bundled(nsid)?["defs"]["main"];
        (main["type"] == "permission-set").then_some(main)
    }

    fn space_collections(&self, space_type: &str) -> Option<&[String]> {
        static SPACES: std::sync::LazyLock<BTreeMap<&'static str, Vec<String>>> = std::sync::LazyLock::new(|| {
            [super::model::META_SPACE, super::model::MEMBERS_SPACE, super::model::INBOX_SPACE]
                .into_iter()
                .filter_map(|t| {
                    let main = &crate::lexicon::bundled(t)?["defs"]["main"];
                    let c = main["collections"].as_array()?;
                    Some((t, c.iter().filter_map(|x| x.as_str().map(String::from)).collect()))
                })
                .collect()
        });
        SPACES.get(space_type).map(|v| v.as_slice())
    }
}

#[cfg(test)]
pub(crate) mod fixture {
    //! The bundled spec lexicons (lexicons/atgrp), and a group as
    //! vivarium's tests make one.
    use std::collections::BTreeMap;

    use serde_json::{json, Value};

    use super::{held, Held};
    use crate::groups::model::*;

    /// The bundled lexicons, as the server resolves them.
    pub fn lex() -> &'static super::Bundled {
        &super::Bundled
    }

    pub const G: &str = "did:plc:garden";
    pub const ALICE: &str = "did:plc:alice";
    pub const BOB: &str = "did:plc:bob";
    pub const CAROL: &str = "did:plc:carol";
    pub const DAVE: &str = "did:plc:dave";
    pub const FORUM: &str = "com.example.forum";

    /// A group as `createGroup` makes it: alice founds it (admin, member),
    /// `members` are seeded with `member`.
    #[derive(Clone)]
    pub struct Fx {
        pub roles: BTreeMap<String, Role>,
        pub memberships: BTreeMap<String, Vec<String>>,
        pub spaces: Vec<(SpaceRef, GroupPolicy)>,
    }

    impl Fx {
        pub fn new(members: &[&str]) -> Fx {
            let mut fx = Fx {
                roles: default_roles(),
                memberships: BTreeMap::from([(ALICE.into(), vec!["admin".into(), "member".into()])]),
                spaces: vec![
                    (Fx::meta(), GroupPolicy::meta_default(true)),
                    (Fx::members(), GroupPolicy::members_default()),
                ],
            };
            for m in members {
                fx.seed(m, &["member"]);
            }
            fx
        }
        pub fn meta() -> SpaceRef {
            SpaceRef::new(G, META_SPACE, "self")
        }
        pub fn members() -> SpaceRef {
            SpaceRef::new(G, MEMBERS_SPACE, "self")
        }
        pub fn seed(&mut self, did: &str, roles: &[&str]) {
            self.memberships.insert(did.into(), roles.iter().map(|s| s.to_string()).collect());
        }
        pub fn role(&mut self, id: &str, record: Value) {
            self.roles.insert(id.into(), Role::from_record(id, &record));
        }
        /// A `com.example.forum` space with this policy (normalized).
        pub fn forum(&mut self, skey: &str, policy: Value) -> SpaceRef {
            let p = GroupPolicy::from_lex(&policy, &self.roles).unwrap();
            let s = SpaceRef::new(G, FORUM, skey);
            self.spaces.push((s.clone(), p));
            s
        }
        pub fn held(&self, did: &str) -> Held {
            let mine = self.memberships.get(did).cloned().unwrap_or_default();
            held(G, &mine, &self.roles, &self.spaces, lex())
        }
        /// vivarium's `withLead`: `lead` manages members but assigns only
        /// `member` and `helper`; bob is lead, carol a member.
        pub fn with_lead() -> Fx {
            let mut fx = Fx::new(&[CAROL]);
            fx.role("helper", json!({ "displayName": "Helper" }));
            fx.role(
                "lead",
                json!({
                    "permissions": [
                        "include:org.atgrp.authManageMembers",
                        "space:org.atgrp.members?skey=self&collection=org.atgrp.role",
                        "space:*?manage=update",
                    ],
                    "canAssign": ["member", "helper"],
                }),
            );
            fx.seed(BOB, &["lead", "member"]);
            fx
        }
    }

    pub fn policy(grants: Value) -> Value {
        json!({ "$type": ATGRP_POLICY, "grants": grants })
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::fixture::*;
    use super::*;
    use crate::groups::model::*;

    fn sp(authority: &str, t: &str, skey: &str, action: &str, collection: &str) -> Atom {
        Atom::Space {
            authority: authority.into(),
            space_type: t.into(),
            skey: skey.into(),
            action: action.into(),
            collection: collection.into(),
        }
    }
    fn mg(authority: &str, t: &str, skey: &str, op: &str) -> Atom {
        Atom::Manage { authority: authority.into(), space_type: t.into(), skey: skey.into(), op: op.into() }
    }
    fn target<'a>(s: &'a SpaceRef) -> SpaceTarget<'a> {
        SpaceTarget { space_type: &s.space_type, authority: &s.authority, skey: &s.skey }
    }
    fn write(s: &SpaceRef, action: &'static str, collection: &'static str) -> Atom {
        Atom::space(&target(s), SpaceAccess::Write(action, collection))
    }

    #[test]
    fn atoms_of_scopes() {
        let l = lex();
        assert_eq!(atoms_of("repo:*", G, l), WRITES.map(|a| Atom::repo("*", a)).to_vec());
        assert_eq!(
            atoms_of("repo:app.bsky.feed.post?action=create", G, l),
            vec![Atom::repo("app.bsky.feed.post", "create")]
        );
        assert_eq!(
            atoms_of("rpc:org.atgrp.listJoinRequests?aud=*", G, l),
            vec![Atom::rpc("org.atgrp.listJoinRequests", "*")]
        );
        // vivarium's default audience, which vlpds's grammar lacks.
        assert_eq!(atoms_of("rpc:app.bsky.feed.getTimeline", G, l), vec![Atom::rpc("app.bsky.feed.getTimeline", "*")]);
        assert!(atoms_of("rpc:*?aud=*", G, l).is_empty());
        assert_eq!(atoms_of("blob:image/*", G, l), vec![Atom::blob("image/*")]);
        assert_eq!(atoms_of("account:email", G, l), vec![Atom::account("email")]);
        assert_eq!(atoms_of("account:email?action=manage", G, l), vec![Atom::account("email")]);
        assert_eq!(atoms_of("identity:handle", G, l), vec![Atom::identity("handle")]);
        for none in [
            "atproto",
            "transition:generic",
            "transition:email",
            "nonsense",
            "include:com.example.unknown",
            "space:not a type",
        ] {
            assert!(atoms_of(none, G, l).is_empty(), "{none}");
        }
        // space: reads ignore collections; self is the group.
        assert_eq!(
            atoms_of("space:org.atgrp.meta?skey=self&collection=org.atgrp.about&action=read&action=update", G, l),
            vec![sp(G, META_SPACE, "self", "read", "*"), sp(G, META_SPACE, "self", "update", ABOUT)]
        );
        // No collection: the type's declared ones; `space:*` none; an unknown type any.
        let declared = atoms_of("space:org.atgrp.inbox?authority=*&action=create", G, l);
        assert_eq!(declared, vec![sp("*", INBOX_SPACE, "*", "create", INVITE)]);
        assert_eq!(
            atoms_of("space:*?manage=update", G, l),
            vec![sp(G, "*", "*", "read", "*"), mg(G, "*", "*", "update")]
        );
        assert_eq!(atoms_of("space:com.example.forum?action=create", G, l), vec![sp(G, FORUM, "*", "create", "*")]);
        assert_eq!(
            atoms_of("space:*?collection=com.example.pin", G, l),
            vec![
                sp(G, "*", "*", "read", "*"),
                sp(G, "*", "*", "create", "com.example.pin"),
                sp(G, "*", "*", "update", "com.example.pin"),
                sp(G, "*", "*", "delete", "com.example.pin"),
            ]
        );
        // Permission sets expand.
        let admin = atoms_of("include:org.atgrp.authManageAdmin", G, l);
        assert!(admin.contains(&mg(G, META_SPACE, "self", "update")));
        assert!(admin.contains(&sp("*", INBOX_SPACE, "self", "read_self", "*")));
        assert!(admin.contains(&sp(G, MEMBERS_SPACE, "self", "delete", MEMBERSHIP)));
        assert!(admin.contains(&Atom::rpc("org.atgrp.mod.updateSubject", "*")));
        // meta 1 + 3×3 + 1, members 1 + 3×5 + 1, inbox 1 + 3, rpc 5.
        assert_eq!(admin.len(), 11 + 17 + 4 + 5);
        assert!(is_known_scope("rpc:app.bsky.feed.getTimeline"));
        assert!(is_known_scope("include:org.atgrp.authManageAdmin"));
        assert!(!is_known_scope("not a permission"));
    }

    #[test]
    fn field_covers_rules() {
        // read ⊇ read_self, never the other way.
        let r = sp(G, FORUM, "a", "read", "*");
        let rs = sp(G, FORUM, "a", "read_self", "*");
        assert!(atom_covers(&r, &rs));
        assert!(!atom_covers(&rs, &r));
        assert!(atom_covers(&sp(G, FORUM, "a", "*", "*"), &sp(G, FORUM, "a", "create", "x.y.z")));
        assert!(!atom_covers(&sp(G, FORUM, "a", "create", "*"), &sp(G, FORUM, "a", "update", "x.y.z")));
        // Wildcards per field; no prefix wildcards in collections.
        assert!(atom_covers(&sp("*", "*", "*", "read", "*"), &r));
        assert!(!atom_covers(
            &sp(G, FORUM, "a", "create", "com.example.*"),
            &sp(G, FORUM, "a", "create", "com.example.pin")
        ));
        assert!(!atom_covers(&r, &sp(G, FORUM, "b", "read", "*")));
        // aud with and without its #fragment.
        let bare = Atom::rpc("com.example.m", "did:web:svc.example");
        let frag = Atom::rpc("com.example.m", "did:web:svc.example#svc");
        assert!(atom_covers(&bare, &frag));
        assert!(atom_covers(&frag, &bare));
        assert!(!atom_covers(&frag, &Atom::rpc("com.example.m", "did:web:svc.example#other")));
        assert!(atom_covers(&Atom::rpc("com.example.m", "*"), &frag));
        assert!(!atom_covers(&Atom::rpc("com.example.n", "*"), &frag));
        // mime.
        assert!(atom_covers(&Atom::blob("image/*"), &Atom::blob("image/png")));
        assert!(atom_covers(&Atom::blob("*/*"), &Atom::blob("video/mp4")));
        assert!(atom_covers(&Atom::blob("*"), &Atom::blob("video/mp4")));
        assert!(!atom_covers(&Atom::blob("image/*"), &Atom::blob("video/mp4")));
        assert!(!atom_covers(&Atom::blob("image/png"), &Atom::blob("image/*")));
        assert!(!atom_covers(&Atom::blob("image/*"), &Atom::blob("*/*")));
        // Kinds never mix; action is only special for read.
        assert!(!atom_covers(&Atom::account("email"), &Atom::identity("email")));
        assert!(!atom_covers(&mg(G, FORUM, "a", "update"), &sp(G, FORUM, "a", "update", "*")));
        assert!(atom_covers(&Atom::identity("*"), &Atom::identity("handle")));
        assert!(covers(&[Atom::blob("text/plain"), Atom::repo("*", "create")], &Atom::repo("x.y.z", "create")));
        assert!(!covers(&[], &Atom::repo("x.y.z", "create")));
    }

    #[test]
    fn meet_and_intersect() {
        assert_eq!(
            meet(&sp("*", FORUM, "*", "read", "*"), &sp(G, "*", "a", "read_self", "*")),
            Some(sp(G, FORUM, "a", "read_self", "*"))
        );
        assert_eq!(meet(&sp(G, FORUM, "a", "create", "x.y.z"), &sp(G, FORUM, "b", "create", "x.y.z")), None);
        assert_eq!(meet(&Atom::repo("*", "create"), &sp(G, FORUM, "a", "create", "*")), None);
        assert_eq!(meet(&Atom::blob("image/*"), &Atom::blob("image/png")), Some(Atom::blob("image/png")));
        assert_eq!(
            meet(&Atom::rpc("*", "did:web:a.example#x"), &Atom::rpc("m.n.o", "did:web:a.example")),
            Some(Atom::rpc("m.n.o", "did:web:a.example"))
        );
        // Deduped: what another kept atom covers goes, whichever came first.
        let wants =
            [sp(G, FORUM, "a", "read_self", "*"), sp(G, FORUM, "a", "read", "*"), Atom::repo("x.y.z", "create")];
        let held = [sp(G, "*", "*", "read", "*"), sp(G, FORUM, "*", "read", "*"), Atom::repo("*", "*")];
        assert_eq!(intersect(&wants, &held), vec![sp(G, FORUM, "a", "read", "*"), Atom::repo("x.y.z", "create")]);
        assert_eq!(intersect(&wants, &[]), vec![]);
        let twice = [Atom::repo("x.y.z", "create"), Atom::repo("x.y.z", "create")];
        assert_eq!(intersect(&twice, &held), vec![Atom::repo("x.y.z", "create")]);
    }

    #[test]
    fn atoms_to_scopes_round_trip() {
        let l = lex();
        let atoms = vec![
            sp(G, META_SPACE, "self", "read", "*"),
            sp(G, META_SPACE, "self", "update", ABOUT),
            sp(G, META_SPACE, "self", "create", ABOUT),
            sp(G, META_SPACE, "self", "create", CONFIG),
            sp(G, META_SPACE, "self", "update", CONFIG),
            sp(G, META_SPACE, "self", "delete", LABEL),
            mg(G, META_SPACE, "self", "update"),
            mg(G, FORUM, "*", "create"),
            sp("*", INBOX_SPACE, "self", "create", INVITE),
            Atom::rpc("org.atgrp.listJoinRequests", "*"),
            Atom::rpc("com.example.m", "did:web:svc.example#svc"),
            Atom::blob("image/*"),
            Atom::account("email"),
            Atom::identity("handle"),
            Atom::repo("*", "create"),
            Atom::repo("*", "update"),
            Atom::repo("*", "delete"),
            Atom::repo("app.bsky.feed.post", "create"),
        ];
        let scopes = atoms_to_scopes(&atoms);
        assert_eq!(
            scopes,
            vec![
                "rpc:org.atgrp.listJoinRequests?aud=*",
                "rpc:com.example.m?aud=did:web:svc.example%23svc",
                "blob:image/*",
                "account:email",
                "identity:handle",
                "space:org.atgrp.meta?authority=did:plc:garden&skey=self&action=read&manage=update",
                "space:org.atgrp.meta?authority=did:plc:garden&skey=self&collection=org.atgrp.about&collection=org.atgrp.config&action=create&action=update",
                "space:org.atgrp.meta?authority=did:plc:garden&skey=self&collection=com.atproto.label.record&action=delete",
                "space:com.example.forum?authority=did:plc:garden&skey=*&action=read_self&manage=create",
                "space:org.atgrp.inbox?authority=*&skey=self&collection=org.atgrp.invite&action=create",
                "repo:*",
                "repo:app.bsky.feed.post?action=create",
            ]
        );
        // Each scope parses back, and the atoms come back (a manage-only
        // scope spells out read_self, which is all it adds).
        let mut back = Vec::new();
        for s in &scopes {
            assert!(is_known_scope(s), "{s}");
            back.extend(atoms_of(s, "did:plc:other", l));
        }
        for a in &atoms {
            assert!(covers(&back, a), "{a:?}");
        }
        for b in &back {
            assert!(covers(&atoms, b) || matches!(b, Atom::Space { action, .. } if action == "read_self"), "{b:?}");
        }
        assert!(atoms_to_scopes(&[]).is_empty());
    }

    #[test]
    fn the_default_admin_role_is_an_admin() {
        let roles = default_roles();
        assert!(is_admin_role(G, &roles["admin"], lex()));
        assert!(!is_admin_role(G, &roles["member"], lex()));
        // Assigning everything isn't enough, nor is writing roles alone.
        let mut r = roles["admin"].clone();
        r.can_assign = vec!["member".into()];
        assert!(!is_admin_role(G, &r, lex()));
        let r = Role {
            permissions: vec!["include:org.atgrp.authManageBasic".into()],
            can_assign: vec!["*".into()],
            ..Role::none("x")
        };
        assert!(!is_admin_role(G, &r, lex()));
        let r = Role {
            permissions: vec!["include:org.atgrp.authManageAdmin".into()],
            can_assign: vec!["*".into()],
            ..Role::none("x")
        };
        assert!(is_admin_role(G, &r, lex()));
        let fx = Fx::new(&[BOB]);
        assert!(has_admin(G, &fx.roles, &fx.memberships, lex()));
        let mut m = fx.memberships.clone();
        m.insert(ALICE.into(), vec!["member".into()]);
        assert!(!has_admin(G, &fx.roles, &m, lex()));
    }

    /// T5, T6: who reads and writes each space as themselves.
    #[test]
    fn space_access_by_role() {
        let mut fx = Fx::new(&[BOB]);
        let (meta, members) = (&fx.spaces[0].1.clone(), &fx.spaces[1].1.clone());
        let acc = |fx: &Fx, p: &GroupPolicy, who: Option<&str>, a| {
            let mine = who.and_then(|w| fx.memberships.get(w)).cloned().unwrap_or_default();
            space_access(G, p, who, &mine, &fx.roles, a)
        };
        assert!(acc(&fx, meta, None, Access::Read));
        assert!(!acc(&fx, meta, None, Access::Write));
        assert!(!acc(&fx, members, None, Access::Read));
        assert!(acc(&fx, members, Some(BOB), Access::Read));
        assert!(acc(&fx, members, Some(BOB), Access::Write));
        assert!(!acc(&fx, members, Some(DAVE), Access::Read));
        assert!(acc(&fx, members, Some(G), Access::Write));
        let forum = GroupPolicy::from_lex(
            &policy(json!([{ "role": "admin", "read": true, "write": true }, { "role": "member", "read": true }])),
            &fx.roles,
        )
        .unwrap();
        assert!(acc(&fx, &forum, Some(ALICE), Access::Write));
        assert!(!acc(&fx, &forum, Some(BOB), Access::Write));
        fx.role("poster", json!({ "displayName": "Poster" }));
        fx.seed(BOB, &["member", "poster"]);
        let both = GroupPolicy::from_lex(
            &policy(json!([
                { "role": "admin", "read": true, "write": true },
                { "role": "member", "read": true },
                { "role": "poster", "write": true },
            ])),
            &fx.roles,
        )
        .unwrap();
        assert!(acc(&fx, &both, Some(BOB), Access::Write));
        // A deleted role gives nothing, though the membership still names it.
        fx.roles.remove("poster");
        assert!(!acc(&fx, &both, Some(BOB), Access::Write));
        assert!(acc(&fx, &both, Some(BOB), Access::Read));
        fx.memberships.remove(BOB);
        assert!(!acc(&fx, &both, Some(BOB), Access::Read));
    }

    /// T13: a member without permissions may do nothing as the group, but
    /// reads as the group what the member reads.
    #[test]
    fn member_without_permissions() {
        let fx = Fx::new(&[BOB]);
        let held = fx.held(BOB).atoms;
        let (meta, members) = (Fx::meta(), Fx::members());
        let new_forum = SpaceRef::new(G, FORUM, "general");
        let refused = [
            write(&meta, "update", ABOUT),
            write(&members, "update", ROLE),
            write(&members, "update", MEMBERSHIP),
            Atom::space(&target(&new_forum), SpaceAccess::Manage("create")),
            Atom::space(&target(&meta), SpaceAccess::Manage("update")),
            Atom::repo("app.bsky.feed.post", "create"),
            Atom::identity("handle"),
            Atom::account("status"),
            Atom::rpc("app.bsky.feed.getTimeline", "did:web:example.com"),
            Atom::rpc("org.atgrp.listJoinRequests", G),
            Atom::blob("image/png"),
        ];
        for want in &refused {
            assert!(!allows(&held, want), "{want:?}");
        }
        assert!(allows(&held, &Atom::space(&target(&members), SpaceAccess::Read)));
        assert!(allows(&held, &Atom::space(&target(&meta), SpaceAccess::ReadSelf)));
        assert!(fx.held(BOB).assignable.0.is_empty());
        // dave holds nothing at all, not even reads.
        assert!(fx.held(DAVE).atoms.is_empty());
    }

    #[test]
    fn admin_allows() {
        let fx = Fx::new(&[]);
        let held = fx.held(ALICE).atoms;
        assert!(holds_whole_repo(&held));
        assert!(fx.held(ALICE).assignable.has_every());
        for want in [
            write(&Fx::meta(), "update", ABOUT),
            write(&Fx::members(), "delete", ROLE),
            Atom::space(&target(&SpaceRef::new(G, FORUM, "x")), SpaceAccess::Manage("create")),
            write(&SpaceRef::new(G, FORUM, "x"), "create", "com.example.thread"),
            Atom::repo("app.bsky.feed.post", "create"),
            // Another service's method takes the whole repo; a file, any write.
            Atom::rpc("app.bsky.feed.getTimeline", "did:web:example.com"),
            Atom::blob("image/png"),
            Atom::rpc("org.atgrp.mod.querySubjects", G),
        ] {
            assert!(allows(&held, &want), "{want:?}");
        }
        // Not given to the admin role: identity, account, and joining others.
        assert!(!allows(&held, &Atom::identity("handle")));
        assert!(!allows(&held, &Atom::rpc("org.atgrp.requestJoin", G)));
    }

    /// T15: a policy grant's permissions apply only in its space.
    #[test]
    fn policy_grants_are_clipped() {
        let mut fx = Fx::new(&[BOB]);
        let pin = json!({ "role": "member", "read": true, "permissions": ["space:*?collection=com.example.pin"] });
        let one = fx.forum("one", policy(json!([pin])));
        let two = fx.forum("two", policy(json!([{ "role": "member", "read": true }])));
        let held = fx.held(BOB).atoms;
        assert!(allows(&held, &write(&one, "create", "com.example.pin")));
        assert!(!allows(&held, &write(&one, "create", "com.example.other")));
        assert!(!allows(&held, &write(&two, "create", "com.example.pin")));
        assert_eq!(
            policy_atoms(&one, &["space:*?collection=com.example.pin".into()], lex()),
            vec![
                sp(G, FORUM, "one", "read", "*"),
                sp(G, FORUM, "one", "create", "com.example.pin"),
                sp(G, FORUM, "one", "update", "com.example.pin"),
                sp(G, FORUM, "one", "delete", "com.example.pin"),
            ]
        );
        // Anything not about this space, or about another space, is dropped.
        let clipped = policy_atoms(
            &one,
            &[
                "space:org.atgrp.meta?collection=org.atgrp.about".into(),
                "space:com.example.forum?skey=two&action=create&collection=x.y.z".into(),
                "space:com.example.forum?authority=did:plc:other&action=create&collection=x.y.z".into(),
                "repo:*".into(),
                "include:org.atgrp.authManageAdmin".into(),
                "space:*?manage=update".into(),
            ],
            lex(),
        );
        assert_eq!(clipped, vec![sp(G, FORUM, "one", "read", "*"), mg(G, FORUM, "one", "update")]);
    }

    /// T16: a session narrows as its member's roles do, at once.
    #[test]
    fn roles_decide_each_request() {
        let mut fx = Fx::new(&[]);
        fx.seed(BOB, &["admin", "member"]);
        let about = write(&Fx::meta(), "update", ABOUT);
        assert!(allows(&fx.held(BOB).atoms, &about));
        fx.seed(BOB, &["member"]);
        assert!(!allows(&fx.held(BOB).atoms, &about));
        fx.seed(BOB, &["admin", "member"]);
        assert!(allows(&fx.held(BOB).atoms, &about));
        fx.memberships.remove(BOB);
        assert!(!allows(&fx.held(BOB).atoms, &about));
    }

    /// T37: a member signs an app in with what their roles grant.
    #[test]
    fn narrowing_to_the_roles() {
        let mut fx = Fx::new(&[BOB]);
        fx.role("editor", json!({ "permissions": ["include:org.atgrp.authManageBasic"], "canAssign": [] }));
        fx.seed(BOB, &["member", "editor"]);
        let n = narrow(G, &fx.held(BOB).atoms, "atproto include:org.atgrp.authManageAdmin", lex());
        let granted = n.granted.join(" ");
        assert!(granted.contains("collection=org.atgrp.about"));
        assert!(!granted.contains("org.atgrp.role"));
        assert!(!granted.contains("rpc:"));
        assert_eq!(
            n.granted,
            vec![
                "atproto",
                "space:org.atgrp.meta?authority=did:plc:garden&skey=self&action=read",
                "space:org.atgrp.meta?authority=did:plc:garden&skey=self&collection=org.atgrp.about&action=create&action=delete&action=update",
                "space:org.atgrp.members?authority=did:plc:garden&skey=self&action=read",
                "space:org.atgrp.members?authority=did:plc:garden&skey=self&collection=org.atgrp.rule&action=create&action=delete&action=update",
            ]
        );
        assert_eq!(n.withheld, vec!["include:org.atgrp.authManageAdmin"]);
        // The granted scopes give exactly what both allow.
        let back: Vec<Atom> = n.granted.iter().flat_map(|s| atoms_of(s, G, lex())).collect();
        assert!(allows(&back, &write(&Fx::meta(), "update", ABOUT)));
        assert!(!allows(&back, &write(&Fx::members(), "update", ROLE)));
        assert!(allows(&back, &write(&Fx::members(), "create", RULE)));
        assert!(!allows(&back, &write(&Fx::meta(), "update", CONFIG)));

        // An admin gets the whole set, and asking for it is not withheld.
        let alice = fx.held(ALICE).atoms;
        let n = narrow(G, &alice, "atproto include:org.atgrp.authManageAdmin", lex());
        assert!(n.withheld.is_empty(), "{n:?}");
        // Asked twice, granted once.
        let n = narrow(G, &alice, "atproto atproto repo:app.bsky.feed.post repo:app.bsky.feed.post", lex());
        assert_eq!(n.granted, vec!["atproto", "repo:app.bsky.feed.post"]);
    }

    /// T37/T38 rules for transition, blob and rpc scopes.
    #[test]
    fn narrowing_rules() {
        let mut fx = Fx::new(&[BOB]);
        let admin = fx.held(ALICE).atoms;
        let member = fx.held(BOB).atoms;
        let n = narrow(G, &admin, "atproto transition:generic transition:chat.bsky transition:email", lex());
        assert_eq!(n.granted, vec!["atproto", "transition:generic", "transition:chat.bsky"]);
        assert_eq!(n.withheld, vec!["transition:email"]);
        let n = narrow(G, &member, "transition:generic", lex());
        assert_eq!((n.granted.len(), n.withheld), (0, vec!["transition:generic".to_string()]));
        // A file goes with any write; another service's method with the whole repo.
        let n = narrow(G, &admin, "blob:*/* rpc:app.bsky.feed.getTimeline?aud=did:web:api.example#bsky_appview", lex());
        assert_eq!(n.granted, vec!["blob:*/*", "rpc:app.bsky.feed.getTimeline?aud=did:web:api.example%23bsky_appview"]);
        assert!(n.withheld.is_empty());
        let n = narrow(G, &member, "blob:*/* rpc:app.bsky.feed.getTimeline?aud=did:web:api.example", lex());
        assert!(n.granted.is_empty());
        assert_eq!(n.withheld.len(), 2);
        // org.atgrp methods come only from roles, even with the whole repo.
        let n = narrow(G, &admin, "rpc:org.atgrp.requestJoin?aud=*", lex());
        assert_eq!(n.withheld, vec!["rpc:org.atgrp.requestJoin?aud=*"]);
        let n = narrow(G, &admin, "rpc:org.atgrp.listJoinRequests?aud=*", lex());
        assert_eq!(n.granted, vec!["rpc:org.atgrp.listJoinRequests?aud=*"]);
        // A writer of one space gets the file too; part of a scope is granted, the rest withheld.
        fx.role("poster", json!({}));
        let forum = fx.forum(
            "x",
            policy(json!([{ "role": "poster", "permissions": ["space:*?collection=com.example.thread"] }])),
        );
        fx.seed(DAVE, &["poster"]);
        let dave = fx.held(DAVE).atoms;
        let n = narrow(
            G,
            &dave,
            "blob:image/* space:com.example.forum?collection=com.example.thread&collection=com.example.pin",
            lex(),
        );
        assert_eq!(
            n.granted,
            vec![
                "blob:image/*",
                "space:com.example.forum?authority=did:plc:garden&skey=x&action=read",
                "space:com.example.forum?authority=did:plc:garden&skey=x&collection=com.example.thread&action=create&action=delete&action=update",
            ]
        );
        assert_eq!(
            n.withheld,
            vec!["space:com.example.forum?collection=com.example.thread&collection=com.example.pin"]
        );
        assert!(allows(&dave, &write(&forum, "delete", "com.example.thread")));
        // Unknown scopes are withheld.
        assert_eq!(narrow(G, &admin, "nonsense", lex()).withheld, vec!["nonsense"]);
    }
}
