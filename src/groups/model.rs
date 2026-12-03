//! Atmosphere Groups (`org.atgrp.*`, spec at 0885261) records and policy as
//! plain values: roles, memberships, `org.atgrp.policy`, and the names they
//! use. Read leniently, as vivarium's `toRole`; a policy is normalized as
//! vivarium's `GroupHost.normalizePolicy`.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::oauth::scopes::Permission;

pub const ATGRP_POLICY: &str = "org.atgrp.policy";

/// Space types.
pub const META_SPACE: &str = "org.atgrp.meta";
pub const MEMBERS_SPACE: &str = "org.atgrp.members";
pub const INBOX_SPACE: &str = "org.atgrp.inbox";

/// Record NSIDs.
pub const ABOUT: &str = "org.atgrp.about";
pub const CONFIG: &str = "org.atgrp.config";
pub const RULE: &str = "org.atgrp.rule";
pub const LABELER: &str = "org.atgrp.labeler";
pub const SPACE_ENTRY: &str = "org.atgrp.space";
pub const ROLE: &str = "org.atgrp.role";
pub const MEMBERSHIP: &str = "org.atgrp.membership";
pub const CONFIRMATION: &str = "org.atgrp.confirmation";
pub const INVITE: &str = "org.atgrp.invite";
pub const DECLARATION: &str = "org.atgrp.declaration";
pub const LABEL: &str = "com.atproto.label.record";

/// `canAssign` / permission wildcard.
pub const EVERY: &str = "*";

/// `org.atgrp.config` `joinPolicy` values.
pub const JOIN_POLICIES: [&str; 3] = ["open", "approval", "invite"];

/// The role a new group's creator holds: every permission, and every role to assign.
pub const ADMIN_PERMISSIONS: [&str; 6] = [
    "include:org.atgrp.authManageAdmin",
    "space:*?collection=com.atproto.label.record",
    "space:*?manage=update",
    "space:*?manage=create&manage=delete",
    "space:*?collection=*",
    "repo:*",
];

/// A space, without its URI form.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SpaceRef {
    pub authority: String,
    pub space_type: String,
    pub skey: String,
}

impl SpaceRef {
    pub fn new(authority: &str, space_type: &str, skey: &str) -> SpaceRef {
        SpaceRef { authority: authority.into(), space_type: space_type.into(), skey: skey.into() }
    }

    /// `at:space/{authority}/{type}/{skey}`
    pub fn uri(&self) -> String {
        format!("at:space/{}/{}/{}", self.authority, self.space_type, self.skey)
    }

    /// The meta and members spaces come and go with the group.
    pub fn is_fixed(&self) -> bool {
        self.space_type == META_SPACE || self.space_type == MEMBERS_SPACE
    }
}

/// `^[a-z-]{3,}$`
pub fn valid_role_id(id: &str) -> bool {
    id.len() >= 3 && id.bytes().all(|b| b.is_ascii_lowercase() || b == b'-')
}

fn strings(v: Option<&Value>) -> Vec<String> {
    match v {
        Some(Value::Array(a)) => a.iter().filter_map(|x| x.as_str().map(String::from)).collect(),
        _ => vec![],
    }
}

/// An `org.atgrp.role` record, keyed by its role ID.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Role {
    pub id: String,
    pub display_name: Option<String>,
    pub description: Option<String>,
    pub default: bool,
    pub permissions: Vec<String>,
    pub can_assign: Vec<String>,
}

impl Role {
    /// vivarium `toRole`: anything malformed reads as absent.
    pub fn from_record(id: &str, v: &Value) -> Role {
        let s = |k: &str| v.get(k).and_then(Value::as_str).map(String::from);
        Role {
            id: id.into(),
            display_name: s("displayName"),
            description: s("description"),
            default: v.get("default") == Some(&Value::Bool(true)),
            permissions: strings(v.get("permissions")),
            can_assign: strings(v.get("canAssign")),
        }
    }

    /// A role that grants nothing (what a missing role compares as).
    pub fn none(id: &str) -> Role {
        Role {
            id: id.into(),
            display_name: None,
            description: None,
            default: false,
            permissions: vec![],
            can_assign: vec![],
        }
    }

    /// The record, `$type` included.
    pub fn to_record(&self) -> Value {
        let mut m = serde_json::Map::new();
        m.insert("$type".into(), ROLE.into());
        if let Some(d) = &self.display_name {
            m.insert("displayName".into(), d.clone().into());
        }
        if let Some(d) = &self.description {
            m.insert("description".into(), d.clone().into());
        }
        if self.default {
            m.insert("default".into(), true.into());
        }
        if !self.permissions.is_empty() {
            m.insert("permissions".into(), json!(self.permissions));
        }
        if !self.can_assign.is_empty() {
            m.insert("canAssign".into(), json!(self.can_assign));
        }
        Value::Object(m)
    }
}

/// The roles a new group starts with: `admin` (every permission, assigns
/// every role) and `member` (the default, no permissions).
pub fn default_roles() -> BTreeMap<String, Role> {
    let admin = Role {
        display_name: Some("Admin".into()),
        permissions: ADMIN_PERMISSIONS.iter().map(|s| s.to_string()).collect(),
        can_assign: vec![EVERY.into()],
        ..Role::none("admin")
    };
    let member = Role { display_name: Some("Member".into()), default: true, ..Role::none("member") };
    BTreeMap::from([("admin".into(), admin), ("member".into(), member)])
}

/// An `org.atgrp.membership` record, keyed by the member's DID.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Membership {
    pub roles: Vec<String>,
    pub created_at: String,
}

impl Membership {
    pub fn from_record(v: &Value) -> Membership {
        Membership {
            roles: strings(v.get("roles")),
            created_at: v.get("createdAt").and_then(Value::as_str).unwrap_or_default().into(),
        }
    }

    pub fn to_record(&self) -> Value {
        json!({ "$type": MEMBERSHIP, "roles": self.roles, "createdAt": self.created_at })
    }
}

/// A DID as a record key: a localhost did:web's encoded port is left
/// unencoded (record keys can't hold `%`), as the reference PDS.
pub fn did_to_record_key(did: &str) -> String {
    did.replacen("%3A", ":", 1)
}

/// The inverse of [`did_to_record_key`]: `did:web:host:1234` → `did:web:host%3A1234`.
pub fn record_key_to_did(rkey: &str) -> String {
    if let Some(rest) = rkey.strip_prefix("did:web:") {
        if let Some((host, port)) = rest.split_once(':') {
            if !host.is_empty() && !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) {
                return format!("did:web:{host}%3A{port}");
            }
        }
    }
    rkey.into()
}

/// One role's grants in one space. Keys absent from the record stay absent,
/// so what is published is what was asked for; read them through the
/// accessors, which apply the lexicon's defaults.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Grant {
    pub role: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub read: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub write: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub permissions: Option<Vec<String>>,
}

impl Grant {
    pub fn read(&self) -> bool {
        self.read == Some(true)
    }
    pub fn write(&self) -> bool {
        self.write == Some(true)
    }
    pub fn permissions(&self) -> &[String] {
        self.permissions.as_deref().unwrap_or_default()
    }
    /// The grant a policy without one for `role` gives it: nothing.
    pub fn none(role: &str) -> Grant {
        Grant { role: role.into(), read: None, write: None, permissions: None }
    }
}

/// `org.atgrp.policy`, normalized. Serializes without `$type` (for embedding
/// in a `$type`-tagged enum); [`GroupPolicy::to_lex`] adds it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GroupPolicy {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_read: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unlisted: Option<bool>,
    pub grants: Vec<Grant>,
}

/// A refused policy: always 400. `error` is `UnsupportedPolicy` or `InvalidRequest`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyErr {
    pub error: &'static str,
    pub message: String,
}

fn invalid(message: impl Into<String>) -> PolicyErr {
    PolicyErr { error: "InvalidRequest", message: format!("Invalid policy: {}", message.into()) }
}

fn opt_bool(m: &serde_json::Map<String, Value>, k: &str, at: &str) -> Result<Option<bool>, PolicyErr> {
    match m.get(k) {
        None => Ok(None),
        Some(Value::Bool(b)) => Ok(Some(*b)),
        Some(_) => Err(invalid(format!("{at}/{k} must be a boolean"))),
    }
}

impl GroupPolicy {
    pub fn public_read(&self) -> bool {
        self.public_read == Some(true)
    }
    pub fn unlisted(&self) -> bool {
        self.unlisted == Some(true)
    }

    /// The grant naming `role`, or one that grants nothing.
    pub fn grant_of(&self, role: &str) -> Grant {
        self.grants.iter().find(|g| g.role == role).cloned().unwrap_or_else(|| Grant::none(role))
    }

    /// As published: `$type` first, then only the keys that were given.
    pub fn to_lex(&self) -> Value {
        let mut v = serde_json::to_value(self).expect("policy serializes");
        v.as_object_mut().expect("an object").insert("$type".into(), ATGRP_POLICY.into());
        v
    }

    /// vivarium `GroupHost.normalizePolicy` for a group authority: the
    /// `$type` must be `org.atgrp.policy` (`UnsupportedPolicy`), the value
    /// must match the lexicon, there is at most one grant per role, every
    /// role exists, and grant permissions are `space:` scopes. Unknown
    /// fields are dropped; given keys are kept even when they hold the default.
    pub fn from_lex(value: &Value, roles: &BTreeMap<String, Role>) -> Result<GroupPolicy, PolicyErr> {
        if value.get("$type").and_then(Value::as_str) != Some(ATGRP_POLICY) {
            return Err(PolicyErr {
                error: "UnsupportedPolicy",
                message: format!("A group's spaces are governed by {ATGRP_POLICY}"),
            });
        }
        let m = value.as_object().ok_or_else(|| invalid("must be an object"))?;
        let public_read = opt_bool(m, "publicRead", "policy")?;
        let unlisted = opt_bool(m, "unlisted", "policy")?;
        let raw = match m.get("grants") {
            Some(Value::Array(a)) => a,
            Some(_) => return Err(invalid("policy/grants must be an array")),
            None => return Err(invalid(r#"policy must have the property "grants""#)),
        };
        if raw.len() > 100 {
            return Err(invalid("policy/grants must not have more than 100 elements"));
        }
        // The lexicon first, for every grant, as one validation pass does.
        // String lengths are UTF-8 bytes, as the lexicon counts them.
        let mut parsed = Vec::with_capacity(raw.len());
        for (i, g) in raw.iter().enumerate() {
            let at = format!("policy/grants/{i}");
            let g = g.as_object().ok_or_else(|| invalid(format!("{at} must be an object")))?;
            let role = match g.get("role") {
                Some(Value::String(r)) if vlatproto::syntax::valid_rkey(r) => r.clone(),
                Some(Value::String(_)) => return Err(invalid(format!("{at}/role must be a valid Record Key"))),
                Some(_) => return Err(invalid(format!("{at}/role must be a string"))),
                None => return Err(invalid(format!(r#"{at} must have the property "role""#))),
            };
            let read = opt_bool(g, "read", &at)?;
            let write = opt_bool(g, "write", &at)?;
            let permissions = match g.get("permissions") {
                None => None,
                Some(Value::Array(a)) => {
                    if a.len() > 100 {
                        return Err(invalid(format!("{at}/permissions must not have more than 100 elements")));
                    }
                    let mut out = Vec::with_capacity(a.len());
                    for (j, p) in a.iter().enumerate() {
                        match p.as_str() {
                            Some(s) if !s.is_empty() && s.len() <= 2000 => out.push(s.to_string()),
                            Some(_) => {
                                return Err(invalid(format!("{at}/permissions/{j} must be 1 to 2000 characters")))
                            }
                            None => return Err(invalid(format!("{at}/permissions/{j} must be a string"))),
                        }
                    }
                    Some(out)
                }
                Some(_) => return Err(invalid(format!("{at}/permissions must be an array"))),
            };
            parsed.push(Grant { role, read, write, permissions });
        }
        let mut seen: Vec<&str> = Vec::new();
        for g in &parsed {
            if seen.contains(&g.role.as_str()) {
                return Err(invalid(format!("more than one grant for role {}", g.role)));
            }
            seen.push(&g.role);
            if !roles.contains_key(&g.role) {
                return Err(invalid(format!("the group has no role {}", g.role)));
            }
            for p in g.permissions() {
                if !is_space_permission(p) {
                    return Err(invalid(format!("not a space permission: {p}")));
                }
            }
        }
        Ok(GroupPolicy { public_read, unlisted, grants: parsed })
    }

    /// The meta space's policy at creation: admins and members read it.
    pub fn meta_default(public_read: bool) -> GroupPolicy {
        let grant = |r: &str| Grant { read: Some(true), ..Grant::none(r) };
        GroupPolicy { public_read: Some(public_read), unlisted: None, grants: vec![grant("admin"), grant("member")] }
    }

    /// The members space's policy at creation: admins and members read and write it.
    pub fn members_default() -> GroupPolicy {
        let grant = |r: &str| Grant { read: Some(true), write: Some(true), ..Grant::none(r) };
        GroupPolicy { public_read: None, unlisted: None, grants: vec![grant("admin"), grant("member")] }
    }
}

/// A `space:` scope (vivarium: `/^space[:?]/` and `scopeIsKnown`). vlpds's
/// parser is stricter than vivarium's `scopeIsKnown`, which checks only the
/// type: an unknown parameter, a malformed authority or skey, or an unknown
/// action is refused here.
pub fn is_space_permission(p: &str) -> bool {
    matches!(Permission::parse(p), Some(Permission::Space(_)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn roles() -> BTreeMap<String, Role> {
        default_roles()
    }
    fn policy(grants: Value, extra: Value) -> Value {
        let mut v = json!({ "$type": ATGRP_POLICY, "grants": grants });
        for (k, x) in extra.as_object().unwrap() {
            v[k] = x.clone();
        }
        v
    }

    #[test]
    fn role_ids() {
        assert!(valid_role_id("mods"));
        assert!(valid_role_id("co-admin"));
        assert!(valid_role_id("---"));
        // T17
        assert!(!valid_role_id("ab"));
        assert!(!valid_role_id("Mods"));
        assert!(!valid_role_id("mod1"));
        assert!(!valid_role_id("mod_s"));
        assert!(!valid_role_id(""));
    }

    #[test]
    fn roles_read_leniently() {
        let r = Role::from_record(
            "x",
            &json!({ "displayName": 5, "default": "yes", "permissions": ["repo:*", 3], "canAssign": "*" }),
        );
        assert_eq!(r, Role { permissions: vec!["repo:*".into()], ..Role::none("x") });
        let admin = &roles()["admin"];
        assert_eq!(Role::from_record("admin", &admin.to_record()), *admin);
        assert!(roles()["member"].default);
        let m = Membership::from_record(&json!({ "roles": ["a", 1, "b"], "createdAt": "t" }));
        assert_eq!(m.roles, ["a", "b"]);
        assert_eq!(Membership::from_record(&m.to_record()), m);
    }

    #[test]
    fn did_record_keys() {
        assert_eq!(did_to_record_key("did:web:localhost%3A2583"), "did:web:localhost:2583");
        assert_eq!(record_key_to_did("did:web:localhost:2583"), "did:web:localhost%3A2583");
        assert_eq!(record_key_to_did("did:plc:abc"), "did:plc:abc");
        assert_eq!(record_key_to_did("did:web:a.example"), "did:web:a.example");
        assert_eq!(record_key_to_did("did:web:a:b"), "did:web:a:b");
    }

    /// T9: groups use org.atgrp.policy, normalized.
    #[test]
    fn policy_normalization() {
        let r = roles();
        let err = |v: Value| GroupPolicy::from_lex(&v, &r).unwrap_err().error;
        assert_eq!(err(json!({ "$type": "com.atproto.memberspace.policy" })), "UnsupportedPolicy");
        assert_eq!(err(json!({ "grants": [] })), "UnsupportedPolicy");
        assert_eq!(err(json!(null)), "UnsupportedPolicy");
        assert_eq!(err(policy(json!([{ "role": "ghost", "read": true }]), json!({}))), "InvalidRequest");
        assert_eq!(err(policy(json!([{ "role": "member" }, { "role": "member" }]), json!({}))), "InvalidRequest");
        assert_eq!(err(policy(json!([{ "role": "member", "permissions": ["repo:*"] }]), json!({}))), "InvalidRequest");
        assert_eq!(err(policy(json!([{ "role": "member", "read": "yes" }]), json!({}))), "InvalidRequest");
        // The lexicon's shape.
        assert_eq!(err(json!({ "$type": ATGRP_POLICY })), "InvalidRequest");
        assert_eq!(err(policy(json!({}), json!({}))), "InvalidRequest");
        assert_eq!(err(policy(json!([]), json!({ "publicRead": 1 }))), "InvalidRequest");
        assert_eq!(err(policy(json!([]), json!({ "unlisted": "no" }))), "InvalidRequest");
        assert_eq!(err(policy(json!(["member"]), json!({}))), "InvalidRequest");
        assert_eq!(err(policy(json!([{ "read": true }]), json!({}))), "InvalidRequest");
        assert_eq!(err(policy(json!([{ "role": "a/b" }]), json!({}))), "InvalidRequest");
        assert_eq!(err(policy(json!([{ "role": "member", "permissions": [""] }]), json!({}))), "InvalidRequest");
        assert_eq!(err(policy(json!([{ "role": "member", "permissions": "space:*" }]), json!({}))), "InvalidRequest");
        let many: Vec<Value> = (0..101).map(|i| json!({ "role": format!("r{i}") })).collect();
        assert_eq!(err(policy(json!(many), json!({}))), "InvalidRequest");
        // Not space permissions.
        for p in ["include:org.atgrp.authManageAdmin", "rpc:org.atgrp.listJoinRequests?aud=*", "spacey:x", "atproto"] {
            assert_eq!(
                err(policy(json!([{ "role": "member", "permissions": [p] }]), json!({}))),
                "InvalidRequest",
                "{p}"
            );
        }
        let msg = GroupPolicy::from_lex(&policy(json!([{ "role": "ghost" }]), json!({})), &r).unwrap_err().message;
        assert_eq!(msg, "Invalid policy: the group has no role ghost");
    }

    /// T12: the published policy is the one given; unknown fields dropped.
    #[test]
    fn policy_round_trip() {
        let r = roles();
        let p = policy(
            json!([{ "role": "member", "read": true, "permissions": ["space:com.example.forum?collection=com.example.pin"] }]),
            json!({}),
        );
        let got = GroupPolicy::from_lex(&p, &r).unwrap();
        assert_eq!(got.to_lex(), p);
        let with_defaults = policy(
            json!([{ "role": "admin", "read": false, "write": false, "permissions": [], "extra": 1 }]),
            json!({ "publicRead": false, "unlisted": false, "other": true }),
        );
        let got = GroupPolicy::from_lex(&with_defaults, &r).unwrap();
        assert_eq!(
            got.to_lex(),
            policy(
                json!([{ "role": "admin", "read": false, "write": false, "permissions": [] }]),
                json!({ "publicRead": false, "unlisted": false })
            )
        );
        assert!(!got.public_read() && !got.grants[0].read());
        // Serde form: the same keys, no $type.
        let v = serde_json::to_value(&got).unwrap();
        assert!(v.get("$type").is_none());
        assert_eq!(serde_json::from_value::<GroupPolicy>(v).unwrap(), got);
        assert_eq!(
            GroupPolicy::from_lex(&GroupPolicy::members_default().to_lex(), &r).unwrap(),
            GroupPolicy::members_default()
        );
        assert_eq!(GroupPolicy::meta_default(true).to_lex()["publicRead"], json!(true));
        assert_eq!(got.grant_of("member"), Grant::none("member"));
    }

    #[test]
    fn space_uris() {
        let s = SpaceRef::new("did:plc:g", MEMBERS_SPACE, "self");
        assert_eq!(s.uri(), "at:space/did:plc:g/org.atgrp.members/self");
        assert!(s.is_fixed());
        assert!(!SpaceRef::new("did:plc:g", "com.example.forum", "self").is_fixed());
    }
}
