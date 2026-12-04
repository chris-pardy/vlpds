//! A group's state as its checks need it, read from its own rows: roles and
//! memberships are records of the group's repo in its members space
//! (`sR/{group}\0{sid}org.atgrp.role/…`), and each space's `org.atgrp.policy`
//! is the policy of its `sS` row. Read from one snapshot of the group's
//! shard, so a check sees one state; no derived tables, no cache.

use std::collections::BTreeMap;

use serde_json::Value;
use vlatproto::xrpc::XrpcError;

use super::model::{did_to_record_key, GroupPolicy, Membership, Role, SpaceRef, MEMBERSHIP, MEMBERS_SPACE, ROLE};
use super::perms::{self, Access, Bundled, Held};
use crate::space::rows::{Policy, SpaceRow};
use crate::state;
use crate::xrpc::App;

type XResult<T> = Result<T, XrpcError>;

/// The group's members space.
pub fn members_space(group: &str) -> SpaceRef {
    SpaceRef::new(group, MEMBERS_SPACE, "self")
}

/// A read-only view of one group at one point.
pub struct GroupView {
    pub did: String,
    /// The group's generation at the snapshot ([`super::gen`]); 0 before
    /// any change.
    pub gen: u64,
    pub roles: BTreeMap<String, Role>,
    /// Every live space the group governs under `org.atgrp.policy`.
    pub spaces: Vec<(SpaceRef, GroupPolicy)>,
    snap: std::sync::Arc<slatedb::DbSnapshot>,
}

fn record_json(v: &[u8]) -> XResult<Value> {
    let (_, bytes) = state::record_value_parts(v).map_err(XrpcError::from_err)?;
    let v = vlatproto::cbor::Value::decode(bytes).map_err(XrpcError::from_err)?;
    Ok(v.to_json())
}

impl GroupView {
    /// Reads `group`'s roles and spaces. The caller has checked that
    /// `group` is a group hosted here.
    pub async fn load(app: &App, group: &str) -> XResult<GroupView> {
        let p = app.partition(group)?;
        let snap = {
            let _g = p.apply_lock.read().await;
            p.db.snapshot().map_err(XrpcError::from_err)?
        };
        let gen = super::gen::read(&snap, group).await?;
        let mut view = GroupView { did: group.into(), gen, roles: BTreeMap::new(), spaces: Vec::new(), snap };
        let members = state::space_id(&members_space(group).uri());
        for (path, v) in view.scan_records(&members, ROLE).await? {
            let id = &path[ROLE.len() + 1..];
            view.roles.insert(id.into(), Role::from_record(id, &record_json(&v)?));
        }
        let base = state::space_did_prefix(state::SPACE_FAMILY, group);
        let end = vlsync_store::keys::prefix_end(&base);
        let mut iter = view.snap.scan(base..end).await.map_err(XrpcError::from_err)?;
        while let Some(kv) = iter.next().await.map_err(XrpcError::from_err)? {
            let row = SpaceRow::decode(&kv.value).map_err(XrpcError::from_err)?;
            let Policy::Group(policy) = &row.policy else { continue };
            if !row.live() {
                continue;
            }
            let uri = state::current_space_uri(&row.uri);
            let Some(u) = vlatproto::syntax::parse_space_uri(&uri) else { continue };
            view.spaces.push((SpaceRef::new(u.authority, u.space_type, u.skey), policy.clone()));
        }
        Ok(view)
    }

    /// `(path, sR value)` of the group's records of `collection` in the
    /// space `sid`.
    async fn scan_records(&self, sid: &state::SpaceId, collection: &str) -> XResult<Vec<(String, bytes::Bytes)>> {
        let base = state::space_prefix(state::SPACE_RECORD_FAMILY, &self.did, sid);
        let prefix = [&base[..], collection.as_bytes(), b"/"].concat();
        let end = vlsync_store::keys::prefix_end(&prefix);
        let mut iter = self.snap.scan(prefix..end).await.map_err(XrpcError::from_err)?;
        let mut out = Vec::new();
        while let Some(kv) = iter.next().await.map_err(XrpcError::from_err)? {
            let path = String::from_utf8(kv.key[base.len()..].to_vec()).map_err(XrpcError::from_err)?;
            out.push((path, kv.value));
        }
        Ok(out)
    }

    /// The group's own record at `path` in `space` (any space its repo is in).
    pub async fn record(&self, space: &SpaceRef, path: &str) -> XResult<Option<Value>> {
        let sid = state::space_id(&space.uri());
        let k = state::space_record_key(&self.did, &sid, path);
        match self.snap.get(k).await.map_err(XrpcError::from_err)? {
            Some(v) => Ok(Some(record_json(&v)?)),
            None => Ok(None),
        }
    }

    /// The group's own records of `collection` in `space`: (rkey, value).
    pub async fn records(&self, space: &SpaceRef, collection: &str) -> XResult<Vec<(String, Value)>> {
        let sid = state::space_id(&space.uri());
        let mut out = Vec::new();
        for (path, v) in self.scan_records(&sid, collection).await? {
            out.push((path[collection.len() + 1..].to_string(), record_json(&v)?));
        }
        Ok(out)
    }

    /// The writer set of one of the group's spaces (the group itself left out).
    pub async fn writers(&self, space: &SpaceRef) -> XResult<Vec<String>> {
        let sid = state::space_id(&space.uri());
        let base = state::space_prefix(state::SPACE_WRITER_FAMILY, &self.did, &sid);
        let end = vlsync_store::keys::prefix_end(&base);
        let mut iter = self.snap.scan(base.clone()..end).await.map_err(XrpcError::from_err)?;
        let mut out = Vec::new();
        while let Some(kv) = iter.next().await.map_err(XrpcError::from_err)? {
            let did = String::from_utf8(kv.key[base.len()..].to_vec()).map_err(XrpcError::from_err)?;
            if did != self.did {
                out.push(did);
            }
        }
        Ok(out)
    }

    /// The writers of `space` whose repo there holds a record, as their
    /// servers last told the group: in the members space, the members whose
    /// confirmation it has heard of (a member writes nothing else there).
    pub async fn writers_with_records(&self, space: &SpaceRef) -> XResult<std::collections::BTreeSet<String>> {
        let empty = crate::space::lthash::LtHash::default().digest();
        let sid = state::space_id(&space.uri());
        let base = state::space_prefix(state::SPACE_WRITER_FAMILY, &self.did, &sid);
        let end = vlsync_store::keys::prefix_end(&base);
        let mut iter = self.snap.scan(base.clone()..end).await.map_err(XrpcError::from_err)?;
        let mut out = std::collections::BTreeSet::new();
        while let Some(kv) = iter.next().await.map_err(XrpcError::from_err)? {
            let did = String::from_utf8(kv.key[base.len()..].to_vec()).map_err(XrpcError::from_err)?;
            let row = crate::space::rows::WriterRow::decode(&kv.value).map_err(XrpcError::from_err)?;
            if did != self.did && row.hash != empty {
                out.insert(did);
            }
        }
        Ok(out)
    }

    /// The group's record at `path` in its members space.
    pub async fn members_record(&self, path: &str) -> XResult<Option<Value>> {
        let sid = state::space_id(&members_space(&self.did).uri());
        let k = state::space_record_key(&self.did, &sid, path);
        match self.snap.get(k).await.map_err(XrpcError::from_err)? {
            Some(v) => Ok(Some(record_json(&v)?)),
            None => Ok(None),
        }
    }

    /// The group's record at `path` in `space` (its own repo there, any
    /// space: meta, members, someone's inbox), with its CID.
    pub async fn record_in(&self, space: &SpaceRef, path: &str) -> XResult<Option<(vlatproto::cid::Cid, Value)>> {
        let k = state::space_record_key(&self.did, &state::space_id(&space.uri()), path);
        let Some(v) = self.snap.get(k).await.map_err(XrpcError::from_err)? else { return Ok(None) };
        let (cid, _) = state::record_value_parts(&v).map_err(XrpcError::from_err)?;
        Ok(Some((cid, record_json(&v)?)))
    }

    /// The group's records of `collection` in `space`: `(rkey, value)`.
    pub async fn records_in(&self, space: &SpaceRef, collection: &str) -> XResult<Vec<(String, Value)>> {
        let sid = state::space_id(&space.uri());
        let mut out = Vec::new();
        for (path, v) in self.scan_records(&sid, collection).await? {
            out.push((path[collection.len() + 1..].to_string(), record_json(&v)?));
        }
        Ok(out)
    }

    /// `did`'s membership, if any.
    pub async fn membership(&self, did: &str) -> XResult<Option<Membership>> {
        let path = format!("{MEMBERSHIP}/{}", did_to_record_key(did));
        Ok(self.members_record(&path).await?.map(|v| Membership::from_record(&v)))
    }

    /// Every membership: member DID -> role ids (for the last-admin check
    /// and the moderation and roster methods). Up to the whole member list.
    pub async fn memberships(&self) -> XResult<BTreeMap<String, Vec<String>>> {
        let sid = state::space_id(&members_space(&self.did).uri());
        let mut out = BTreeMap::new();
        for (path, v) in self.scan_records(&sid, MEMBERSHIP).await? {
            let did = super::model::record_key_to_did(&path[MEMBERSHIP.len() + 1..]);
            out.insert(did, Membership::from_record(&record_json(&v)?).roles);
        }
        Ok(out)
    }

    /// What `member` may do as the group (their roles' permissions, with
    /// each space's grants), and which roles they may assign.
    pub async fn held(&self, member: &str) -> XResult<Option<Held>> {
        let Some(m) = self.membership(member).await? else { return Ok(None) };
        Ok(Some(perms::held(&self.did, &m.roles, &self.roles, &self.spaces, &Bundled)))
    }

    /// The policy of one of the group's spaces.
    pub fn policy(&self, space: &SpaceRef) -> Option<&GroupPolicy> {
        self.spaces.iter().find(|(s, _)| s == space).map(|(_, p)| p)
    }

    /// Reference `authorizeRepo` for a group space: whether `user` (None: no
    /// delegation token) may read or write under `policy` by their roles
    /// now. The group itself always may.
    pub async fn space_access(&self, policy: &GroupPolicy, user: Option<&str>, access: Access) -> XResult<bool> {
        let roles = match user {
            Some(u) if u != self.did => self.membership(u).await?.map(|m| m.roles).unwrap_or_default(),
            _ => Vec::new(),
        };
        Ok(perms::space_access(&self.did, policy, user, &roles, &self.roles, access))
    }
}
