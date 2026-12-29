//! Cutting a token's scope down to what an account may give an app: one
//! step for every kind of limit, an allowed list ([`Limits::ceiling`]:
//! nothing beyond these scopes), a blocked list ([`Blocked`]: everything
//! but these record types and methods), or both.
//!
//! It works on a token's concrete scopes (`include:` sets expanded, `self`
//! resolved), so what comes out is exactly what the access token carries,
//! and the ordinary scope check on each request is all the enforcement
//! there is. A scope can only name what it allows, never "all but these":
//! a grant of everything (`repo:*`, `rpc:*`, `transition:generic`) that
//! overlaps a blocked entry is withheld whole.

use super::scopes::{is_nsid, Permission, ScopeSet, DELEGATE_SCOPE};

/// A blocked record type or (`rpc:`) method: an NSID, or every NSID under
/// a prefix (`app.bsky.feed.*`). Compared without case, so another
/// spelling of a blocked one is blocked too.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    rpc: bool,
    /// Lower case; without the final `*` of a prefix (`app.bsky.feed.`).
    name: String,
    prefix: bool,
}

impl Entry {
    /// `app.bsky.feed.post`, `app.bsky.feed.*`, `rpc:chat.bsky.*`.
    pub fn parse(s: &str) -> Option<Entry> {
        let s = s.trim();
        let (rpc, pat) = match s.strip_prefix("rpc:") {
            Some(p) => (true, p),
            None => (false, s),
        };
        let (name, prefix) = match pat.strip_suffix(".*") {
            // at least an authority: `com.*` is no one's namespace
            Some(p) if p.contains('.') && is_nsid(&format!("{p}.x")) => (format!("{p}."), true),
            Some(_) => return None,
            None if is_nsid(pat) => (pat.to_string(), false),
            None => return None,
        };
        Some(Entry { rpc, name: name.to_ascii_lowercase(), prefix })
    }

    fn matches(&self, rpc: bool, nsid: &str) -> bool {
        let n = nsid.to_ascii_lowercase();
        self.rpc == rpc && if self.prefix { n.starts_with(&self.name) } else { n == self.name }
    }

    /// Whether everything `other` names is named by this one.
    fn covers(&self, other: &Entry) -> bool {
        self.rpc == other.rpc
            && match (self.prefix, other.prefix) {
                (true, _) => other.name.starts_with(&self.name),
                (false, false) => self.name == other.name,
                (false, true) => false,
            }
    }
}

/// A blocked list, less what is lifted from it for one app.
#[derive(Clone, Debug, Default)]
pub struct Blocked {
    entries: Vec<Entry>,
    lifted: Vec<Entry>,
}

impl Blocked {
    pub fn new(entries: Vec<Entry>, lifted: Vec<Entry>) -> Blocked {
        Blocked { entries, lifted }
    }

    fn nsid(&self, rpc: bool, nsid: &str) -> bool {
        self.entries.iter().any(|e| e.matches(rpc, nsid)) && !self.lifted.iter().any(|e| e.matches(rpc, nsid))
    }

    /// Writing records of `collection`.
    pub fn collection(&self, collection: &str) -> bool {
        self.nsid(false, collection)
    }

    /// Calling `lxm` as the account.
    pub fn method(&self, lxm: &str) -> bool {
        self.nsid(true, lxm)
    }

    /// Whether anything of a kind is still blocked, so that a grant of all
    /// of it can't be given.
    fn some(&self, rpc: bool) -> bool {
        self.entries.iter().any(|e| e.rpc == rpc && !self.lifted.iter().any(|l| l.covers(e)))
    }
}

pub struct Limits<'a> {
    /// Nothing beyond what these scopes grant.
    pub ceiling: Option<&'a ScopeSet>,
    pub blocked: &'a Blocked,
    /// Whether an app may manage the account (its email, repo import,
    /// status), its identity, or move it to another server.
    pub management: bool,
    /// Whether `transition:generic` may be granted (when nothing it covers
    /// is blocked).
    pub generic: bool,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Narrowed {
    pub granted: Vec<String>,
    pub withheld: Vec<String>,
}

impl Narrowed {
    pub fn scope(&self) -> String {
        self.granted.join(" ")
    }

    /// Something beyond signing in was granted.
    pub fn grants_anything(&self) -> bool {
        self.granted.iter().any(|s| s != "atproto" && s != DELEGATE_SCOPE)
    }
}

const DELETE: &str = "delete";
/// Moving the account to another server starts with a service token for this.
const CREATE_ACCOUNT: &str = "com.atproto.server.createAccount";

fn is_write(a: &str) -> bool {
    matches!(a, "create" | "update" | "delete")
}

/// What `limits` leave of `scope` (space-separated, concrete), and what
/// they don't, in the order asked.
pub fn narrow(scope: &str, limits: &Limits) -> Narrowed {
    let mut out = Narrowed::default();
    let add = |list: &mut Vec<String>, s: String| {
        if !list.contains(&s) {
            list.push(s);
        }
    };
    for s in scope.split(' ').filter(|s| !s.is_empty()) {
        let within: Vec<String> = match limits.ceiling {
            Some(c) if s != "atproto" => c.intersect(s),
            _ => vec![s.to_string()],
        };
        if within.is_empty() {
            add(&mut out.withheld, s.to_string());
        }
        for w in within {
            let (granted, withheld) = one(&w, limits);
            granted.into_iter().for_each(|g| add(&mut out.granted, g));
            withheld.into_iter().for_each(|g| add(&mut out.withheld, g));
        }
    }
    out
}

/// (granted, withheld) of one scope.
fn one(s: &str, l: &Limits) -> (Vec<String>, Vec<String>) {
    let all = |ok: bool| match ok {
        true => (vec![s.to_string()], vec![]),
        false => (vec![], vec![s.to_string()]),
    };
    match s {
        "atproto" | "transition:email" | DELEGATE_SCOPE => return all(true),
        // every record type, and every method but chat's
        "transition:generic" => return all(l.generic && !l.blocked.some(false) && !l.blocked.some(true)),
        "transition:chat.bsky" => {
            let chat = Entry { rpc: true, name: "chat.bsky.".into(), prefix: true };
            let lifted = l.blocked.lifted.iter().any(|x| x.covers(&chat));
            return all(lifted || !l.blocked.entries.iter().any(|e| e.covers(&chat) || chat.covers(e)));
        }
        _ => {}
    }
    // unknown, or an `include:` no one expanded: not something to vouch for
    let Some(p) = Permission::parse(s) else { return all(false) };
    let (mut granted, mut withheld) = (Vec::new(), Vec::new());
    match p {
        Permission::Repo { collection, action } => {
            if collection.iter().any(|c| c == "*") {
                return all(!l.blocked.some(false));
            }
            let (blocked, free): (Vec<_>, Vec<_>) = collection.into_iter().partition(|c| l.blocked.collection(c));
            if blocked.is_empty() {
                return all(true);
            }
            if !free.is_empty() {
                granted.push(Permission::Repo { collection: free, action: action.clone() });
            }
            // a blocked type's records can still be taken down
            let (del, rest): (Vec<_>, Vec<_>) = action.into_iter().partition(|a| a == DELETE);
            if !del.is_empty() {
                granted.push(Permission::Repo { collection: blocked.clone(), action: del });
            }
            if !rest.is_empty() {
                withheld.push(Permission::Repo { collection: blocked, action: rest });
            }
        }
        Permission::Rpc { aud, lxm } => {
            if lxm.iter().any(|m| m == "*") {
                return all(!l.blocked.some(true));
            }
            let moves = |m: &str| !l.management && m.eq_ignore_ascii_case(CREATE_ACCOUNT);
            let (blocked, free): (Vec<_>, Vec<_>) = lxm.into_iter().partition(|m| l.blocked.method(m) || moves(m));
            if blocked.is_empty() {
                return all(true);
            }
            if !free.is_empty() {
                granted.push(Permission::Rpc { aud: aud.clone(), lxm: free });
            }
            withheld.push(Permission::Rpc { aud, lxm: blocked });
        }
        Permission::Blob { .. } => return all(true),
        Permission::Account { attr, action } => {
            if l.management || !action.iter().any(|a| a == "manage") {
                return all(true);
            }
            withheld.push(Permission::Account { attr: attr.clone(), action: vec!["manage".into()] });
            if action.iter().any(|a| a == "read") {
                granted.push(Permission::Account { attr, action: vec!["read".into()] });
            }
        }
        Permission::Identity { .. } => return all(l.management),
        Permission::Space(p) => {
            let every = p.collection.iter().flatten().any(|c| c == "*");
            let (blocked, free): (Vec<String>, Vec<String>) = match every {
                true if l.blocked.some(false) => (vec!["*".into()], vec![]),
                _ => p.collection.clone().unwrap_or_default().into_iter().partition(|c| l.blocked.collection(c)),
            };
            if blocked.is_empty() || !p.writes() {
                return all(true);
            }
            let only =
                |keep: &dyn Fn(&str) -> bool| -> Vec<String> { p.action.iter().filter(|a| keep(a)).cloned().collect() };
            // reading, managing and the free types: as asked. An empty
            // action list would read back as all of them, so a grant that
            // only wrote blocked types keeps nothing.
            let mut kept = p.clone();
            if free.is_empty() {
                kept.collection = None;
                kept.action = only(&|a| !is_write(a));
            } else {
                kept.collection = Some(free);
            }
            if !kept.action.is_empty() {
                granted.push(Permission::Space(kept));
            }
            let del = only(&|a| a == DELETE);
            if !del.is_empty() && !every {
                let mut d = p.clone();
                (d.collection, d.action, d.manage) = (Some(blocked.clone()), del, None);
                granted.push(Permission::Space(d));
            }
            let rest = only(&|a| is_write(a) && (every || a != DELETE));
            if !rest.is_empty() {
                let mut w = p.clone();
                (w.collection, w.action, w.manage) = (Some(blocked), rest, None);
                withheld.push(Permission::Space(w));
            }
        }
    }
    let strings = |v: Vec<Permission>| v.iter().map(Permission::to_scope_string).collect();
    (strings(granted), strings(withheld))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::oauth::scopes::{SpaceAccess, SpaceTarget};

    fn entries(v: &[&str]) -> Vec<Entry> {
        v.iter().map(|s| Entry::parse(s).unwrap_or_else(|| panic!("{s}"))).collect()
    }

    fn cut(scope: &str, blocked: &[&str], lifted: &[&str]) -> (ScopeSet, Narrowed) {
        let b = Blocked::new(entries(blocked), entries(lifted));
        let n = narrow(scope, &Limits { ceiling: None, blocked: &b, management: false, generic: false });
        (ScopeSet::new(&n.scope()), n)
    }

    #[test]
    fn entry_syntax() {
        for ok in ["app.bsky.feed.post", "app.bsky.feed.*", "app.bsky.*", "rpc:chat.bsky.*", " com.example.a "] {
            assert!(Entry::parse(ok).is_some(), "{ok}");
        }
        for bad in ["", "*", "com.*", "app.bsky", "app.*.post", "app.bsky.feed*", "rpc:*", "repo:app.bsky.feed.post"] {
            assert!(Entry::parse(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn named_types_lose_create_and_update_and_keep_delete() {
        let (s, n) = cut("atproto repo:app.bsky.feed.post repo:app.bsky.feed.like", &["app.bsky.feed.post"], &[]);
        assert!(!s.allows_repo("app.bsky.feed.post", "create") && !s.allows_repo("app.bsky.feed.post", "update"));
        assert!(s.allows_repo("app.bsky.feed.post", "delete") && s.allows_repo("app.bsky.feed.like", "create"));
        assert_eq!(n.withheld.len(), 1, "{n:?}");
        assert!(n.grants_anything());

        // several types in one scope, a prefix, another spelling
        let many = "repo?collection=app.bsky.feed.post&collection=com.example.save";
        let (s, _) = cut(many, &["app.bsky.*"], &[]);
        assert!(!s.allows_repo("app.bsky.feed.post", "create") && s.allows_repo("com.example.save", "update"));
        let (s, _) = cut("repo:App.Bsky.feed.post", &["app.bsky.feed.post"], &[]);
        assert!(!s.allows_repo("App.Bsky.feed.post", "create"));
        // a prefix ends at a dot
        let (s, _) = cut("repo:app.bsky.feeds.post", &["app.bsky.feed.*"], &[]);
        assert!(s.allows_repo("app.bsky.feeds.post", "create"));

        let (_, n) = cut("atproto repo:app.bsky.feed.post?action=create", &["app.bsky.feed.post"], &[]);
        assert_eq!(n.granted, ["atproto"]);
        assert!(!n.grants_anything());
    }

    #[test]
    fn grants_of_everything_are_withheld_while_they_overlap_a_block() {
        let (s, n) = cut("atproto repo:* transition:generic", &["app.bsky.feed.post"], &[]);
        assert!(!s.allows_repo("com.example.x", "create"), "{n:?}");
        assert_eq!(n.withheld, ["repo:*", "transition:generic"]);
        // nothing of the kind is blocked
        let (s, _) = cut("repo:* rpc:*?aud=did:web:a.example%23x", &["rpc:chat.bsky.*"], &[]);
        assert!(s.allows_repo("com.example.x", "create"));
        assert!(!s.allows_rpc("com.example.get", "did:web:a.example#x"));
        // all of it lifted; a part of it isn't enough
        let (s, _) = cut("repo:*", &["app.bsky.feed.*"], &["app.bsky.*"]);
        assert!(s.allows_repo("app.bsky.feed.post", "create"));
        let (s, _) = cut("repo:*", &["app.bsky.feed.*"], &["app.bsky.feed.post"]);
        assert!(!s.allows_repo("app.bsky.feed.post", "create"));
        // transition:generic never, even with nothing blocked
        let (_, n) = cut("atproto transition:generic", &[], &[]);
        assert_eq!(n.granted, ["atproto"]);
    }

    #[test]
    fn methods_and_record_types_are_blocked_apart() {
        let aud = "did:web:api.example%23x";
        let scope = format!(
            "rpc:app.bsky.feed.getTimeline?aud={aud} rpc:chat.bsky.convo.sendMessage?aud={aud} transition:chat.bsky"
        );
        let (s, _) = cut(&scope, &["app.bsky.feed.*", "rpc:chat.bsky.*"], &[]);
        assert!(s.allows_rpc("app.bsky.feed.getTimeline", "did:web:api.example#x"));
        assert!(!s.allows_rpc("chat.bsky.convo.sendMessage", "did:web:api.example#x"));
        let (s, _) = cut(&scope, &["rpc:chat.bsky.*"], &["rpc:chat.bsky.*"]);
        assert!(s.allows_rpc("chat.bsky.convo.sendMessage", "did:web:api.example#x"));
        // one chat method blocked: no scope for the rest of transition:chat.bsky
        let (s, _) = cut("transition:chat.bsky", &["rpc:chat.bsky.convo.sendMessage"], &[]);
        assert!(!s.allows_rpc("chat.bsky.convo.sendMessage", "did:web:api.example#x"));
    }

    #[test]
    fn the_account_is_not_managed() {
        let scope = "atproto account:email?action=manage account:repo?action=manage account:status identity:* \
                     identity:handle rpc:com.atproto.server.createAccount?aud=*";
        let (s, _) = cut(scope, &[], &[]);
        for a in ["email", "repo", "status"] {
            assert!(!s.allows_account(a, "manage"), "{a}");
        }
        assert!(!s.allows_identity("handle") && !s.allows_identity("*"));
        assert!(!s.allows_rpc("com.atproto.server.createAccount", "did:web:elsewhere.example"));
        assert!(s.allows_account("status", "read"));
    }

    #[test]
    fn spaces() {
        let t = SpaceTarget { space_type: "com.example.club", authority: "did:plc:a", skey: "self" };
        let sp = "space:com.example.club?authority=did:plc:a";
        let two = format!("{sp}&collection=com.example.note&collection=com.example.mark&manage=create");
        let (s, n) = cut(&two, &["com.example.note"], &[]);
        assert!(!s.allows_space(&t, SpaceAccess::Write("create", "com.example.note")), "{n:?}");
        assert!(s.allows_space(&t, SpaceAccess::Write("delete", "com.example.note")));
        assert!(s.allows_space(&t, SpaceAccess::Write("create", "com.example.mark")));
        assert!(s.allows_space(&t, SpaceAccess::Read) && s.allows_space(&t, SpaceAccess::Manage("create")));

        // every collection: reads only
        let (s, _) = cut(&format!("{sp}&collection=*"), &["com.example.note"], &[]);
        assert!(s.allows_space(&t, SpaceAccess::Read));
        for a in ["create", "update", "delete"] {
            assert!(!s.allows_space(&t, SpaceAccess::Write(a, "com.example.mark")), "{a}");
        }
        // it only wrote a blocked type: nothing left, and no default actions
        let (s, n) = cut(&format!("{sp}&collection=com.example.note&action=create"), &["com.example.note"], &[]);
        assert!(!s.allows_space(&t, SpaceAccess::Read), "{n:?}");
        assert!(n.granted.is_empty(), "{n:?}");
    }

    #[test]
    fn an_allowed_list_and_a_blocked_list_together() {
        let ceiling = ScopeSet::new("atproto repo:com.example.a repo:com.example.b");
        let b = Blocked::new(entries(&["com.example.b"]), vec![]);
        let l = Limits { ceiling: Some(&ceiling), blocked: &b, management: true, generic: true };
        let n = narrow("atproto repo:* transition:generic", &l);
        let s = ScopeSet::new(&n.scope());
        assert!(s.allows_repo("com.example.a", "create") && !s.allows_repo("com.example.b", "create"), "{n:?}");
        assert!(!s.allows_repo("com.example.c", "create"));
        assert!(n.withheld.contains(&"transition:generic".to_string()));
    }
}
