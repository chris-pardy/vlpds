//! A group's lifecycle and identity (`--groups`, src/xrpc/groups_admin.rs):
//! switching it off and on, deleting it, its handle, its recovery keys, and
//! what moving it out takes from a group session; by a member holding
//! `authManageAdmin` (as themselves or acting as the group) and by the
//! operator. After the reference group host's `org.atgrp.internal.*`
//! lifecycle, handle and recovery-key methods and vivarium's "lifecycle"
//! tests.
use std::sync::Arc;

use crate::common::spaces::{space_uri, Holder, SpaceClient};
use crate::common::*;
use crate::oauth::{csrf_of, exchange, location_params, pkce, refresh, Browser, DpopKey, Flow, Srv, PASSWORD};
use vlpds::plc::mock::MockPlc;

/// Everything a group may hold, and the whole-repo transition scope.
const ALL: &str = "atproto transition:generic repo:* space:*?collection=*&action=read&action=create&action=update&action=delete&manage=create&manage=update&manage=delete";

const DEACTIVATE: &str = "org.atgrp.internal.deactivateGroup";
const ACTIVATE: &str = "org.atgrp.internal.activateGroup";
const DELETE: &str = "org.atgrp.internal.deleteGroup";
const CHECK_HANDLE: &str = "org.atgrp.internal.checkGroupHandle";
const UPDATE_HANDLE: &str = "org.atgrp.internal.updateGroupHandle";
const LIST_KEYS: &str = "org.atgrp.internal.listRecoveryKeys";
const ADD_KEY: &str = "org.atgrp.internal.addRecoveryKey";
const REMOVE_KEY: &str = "org.atgrp.internal.removeRecoveryKey";
const REQUEST_JOIN: &str = "org.atgrp.requestJoin";

fn configure(c: &mut vlpds::server::Config) {
    c.spaces = true;
    c.groups = true;
}

async fn spawn() -> TestServer {
    TestServer::spawn_with(configure).await
}

/// A server registering DIDs with a mock PLC directory.
async fn spawn_plc() -> (TestServer, MockPlc) {
    let plc = MockPlc::start().await;
    let (url, rot) = (plc.url.clone(), Arc::new(vlatproto::crypto::Keypair::generate()));
    let s = TestServer::spawn_with(move |c| {
        crate::common::use_plc(c, url, rot);
        configure(c);
    })
    .await;
    (s, plc)
}

fn srv(s: &TestServer) -> Srv {
    Srv {
        app: s.app.clone(),
        base: s.url.clone(),
        http: reqwest::Client::builder().redirect(reqwest::redirect::Policy::none()).build().unwrap(),
    }
}

async fn person(s: &TestServer, name: &str) -> SpaceClient {
    SpaceClient::new(s, name, "atproto").await
}

struct Group {
    did: String,
    handle: String,
}

async fn create_group(s: &TestServer, founder: &str) -> Group {
    let handle = format!("{}.{HANDLE_DOMAIN}", unique_name("grp"));
    let body = json!({"handle": handle, "founder": founder, "joinPolicy": "open"});
    let g = s.xrpc.post("vlpds.admin.createGroup", &body, &Auth::Admin).await.ok();
    Group { did: g["did"].as_str().unwrap().into(), handle: g["handle"].as_str().unwrap().into() }
}

/// `who`'s session as `group` (an app asking [`ALL`]), and its refresh token.
async fn sign_in_as(s: &TestServer, who: &SpaceClient, group: &Group) -> (SpaceClient, String) {
    let sv = srv(s);
    let key = DpopKey::new();
    let f = Flow::loopback(ALL, &key).with("login_hint", &group.handle);
    let p = pkce();
    let ru = f.request_uri(&sv, &p, "s").await;
    let mut b = Browser::default();
    let (st, _, html) = b.authorize(&sv, &f, &ru).await;
    assert_eq!(st, 200, "{html}");
    let (st, _, html) = b.sign_in(&sv, &ru, &csrf_of(&html), &who.handle, PASSWORD).await;
    assert_eq!(st, 200, "{html}");
    let form = [("request_uri", ru.as_str()), ("csrf", &csrf_of(&html)), ("did", &group.did), ("action", "allow")];
    let (st, h, body) = b.post(&sv, "/oauth/authorize/consent", &form).await;
    assert_eq!(st, 303, "{body}");
    let code = location_params(&h).1["code"].clone();
    let r = exchange(&sv, &f, &code, &p, &[]).await;
    assert_eq!(r.status, 200, "{}", r.body);
    let rt = r.body["refresh_token"].as_str().unwrap().to_string();
    let client = SpaceClient {
        srv: sv,
        did: group.did.clone(),
        handle: group.handle.clone(),
        session_jwt: String::new(),
        key,
        access: r.body["access_token"].as_str().unwrap().into(),
        scope: r.body["scope"].as_str().unwrap().into(),
        holder: Holder::new(),
    };
    (client, rt)
}

/// A service token from `who`'s PDS (here) for `nsid` at this service.
async fn token(s: &TestServer, who: &SpaceClient, nsid: &str) -> Auth {
    let aud = format!("{}#atgrp", s.pds_did().await);
    let q = [("aud", aud.as_str()), ("lxm", nsid)];
    let r = s.xrpc.get("com.atproto.server.getServiceAuth", &q, &Auth::Bearer(who.session_jwt.clone())).await.ok();
    Auth::Bearer(r["token"].as_str().unwrap().to_string())
}

/// `who`, as themselves, calls a procedure here by service auth.
async fn as_person(s: &TestServer, who: &SpaceClient, nsid: &str, body: J) -> Resp {
    let auth = token(s, who, nsid).await;
    s.xrpc.post(nsid, &body, &auth).await
}

async fn as_person_get(s: &TestServer, who: &SpaceClient, nsid: &str, q: &[(&str, &str)]) -> Resp {
    let auth = token(s, who, nsid).await;
    s.xrpc.get(nsid, q, &auth).await
}

async fn join(s: &TestServer, who: &SpaceClient, g: &Group) {
    let r = as_person(s, who, REQUEST_JOIN, json!({"group": g.did})).await.ok();
    assert_eq!(r["status"], "admitted", "{r}");
}

/// The operator's updateSubjectStatus of `did`, with `attrs`.
async fn subject_status(s: &TestServer, did: &str, attrs: J) -> Resp {
    let mut b = json!({"subject": {"$type": "com.atproto.admin.defs#repoRef", "did": did}});
    b.as_object_mut().unwrap().extend(attrs.as_object().unwrap().clone());
    s.xrpc.post("com.atproto.admin.updateSubjectStatus", &b, &Auth::Admin).await
}

async fn resolve(s: &TestServer, handle: &str) -> Resp {
    s.xrpc.get("com.atproto.identity.resolveHandle", &[("handle", handle)], &Auth::None).await
}

async fn key_call(s: &TestServer, who: &SpaceClient, nsid: &str, g: &Group, key: &str) -> Resp {
    as_person(s, who, nsid, json!({"group": g.did, "key": key})).await
}

fn new_key() -> String {
    vlatproto::crypto::Keypair::generate().did_key()
}

async fn indexed(s: &TestServer, member: &str, group: &str) -> bool {
    s.app.get_private(&format!("_groups:{member}"), &format!("g:{group}")).await.ok().unwrap().is_some()
}

// --- off and on ---

/// Reference `deactivateGroup`/`activateGroup` (who holds
/// `authManageAdmin`); vivarium "a deactivated group refuses its members".
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_configurer_switches_the_group_off_and_on() {
    let s = spawn().await;
    let (alice, bob, carol) = (person(&s, "alice").await, person(&s, "bob").await, person(&s, "carol").await);
    let g = create_group(&s, &alice.did).await;
    join(&s, &bob, &g).await;
    let (as_alice, rt) = sign_in_as(&s, &alice, &g).await;
    let group = json!({"group": g.did});

    // a member without authManageAdmin may not
    as_person(&s, &bob, DEACTIVATE, group.clone()).await.err(403, "Forbidden");
    // nor anyone for a group that isn't one here
    as_person(&s, &alice, DEACTIVATE, json!({"group": bob.did})).await.err(400, "GroupNotFound");

    as_person(&s, &alice, DEACTIVATE, group.clone()).await.ok();
    as_person(&s, &alice, DEACTIVATE, group.clone()).await.err(400, "AlreadyDeactivated");
    as_person(&s, &carol, REQUEST_JOIN, group.clone()).await.err(400, "RepoDeactivated");
    // the group's sessions stop: per request, and at refresh
    as_alice.get("com.atproto.server.getSession", &[]).await.err(401, "AccountDeactivated");
    let sv = srv(&s);
    let r = refresh(&sv, &Flow::loopback(ALL, &as_alice.key), &rt, &[]).await;
    assert_eq!(r.body["error"], "invalid_grant", "{}", r.body);
    // its spaces answer for it
    let meta = space_uri(&g.did, "org.atgrp.meta", "self");
    let r = bob
        .get(
            "com.atproto.space.getRecord",
            &[("space", &meta), ("repo", &g.did), ("collection", "org.atgrp.about"), ("rkey", "self")],
        )
        .await;
    assert!(!r.is_ok(), "{r:?}");

    // switched back on by one who configures it
    as_person(&s, &bob, ACTIVATE, group.clone()).await.err(403, "Forbidden");
    as_person(&s, &alice, ACTIVATE, group.clone()).await.ok();
    as_person(&s, &alice, ACTIVATE, group.clone()).await.err(400, "NotDeactivated");
    join(&s, &carol, &g).await;
}

/// A group session acting for a configurer switches its group off; then
/// it acts for nobody, and the member switches it on as themselves.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_group_session_switches_its_group_off() {
    let s = spawn().await;
    let (alice, bob) = (person(&s, "alice").await, person(&s, "bob").await);
    let g = create_group(&s, &alice.did).await;
    join(&s, &bob, &g).await;
    let (as_bob, _) = sign_in_as(&s, &bob, &g).await;
    // bob's roles don't configure it (his app isn't granted the call either)
    let r = as_bob.post(DEACTIVATE, json!({"group": g.did})).await;
    assert_eq!(r.status, 403, "{r:?}");
    let (as_alice, _) = sign_in_as(&s, &alice, &g).await;
    // a session acts for its own group only
    let other = create_group(&s, &alice.did).await;
    as_alice.post(DEACTIVATE, json!({"group": other.did})).await.err(403, "Forbidden");
    // the group named by the session
    as_alice.post(DEACTIVATE, json!({})).await.ok();
    as_alice.post(ACTIVATE, json!({})).await.err(401, "AccountDeactivated");
    as_person(&s, &alice, ACTIVATE, json!({"group": g.did})).await.ok();
    as_alice.get("com.atproto.server.getSession", &[]).await.ok();
}

// --- deleted ---

/// Reference `deleteGroup`; vivarium "deleting a group ... leave nothing".
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn deleting_a_group_leaves_nothing_of_it() {
    let s = spawn().await;
    let (alice, bob, carol) = (person(&s, "alice").await, person(&s, "bob").await, person(&s, "carol").await);
    let g = create_group(&s, &alice.did).await;
    join(&s, &bob, &g).await;
    assert!(indexed(&s, &bob.did, &g.did).await);
    let group = json!({"group": g.did});

    as_person(&s, &bob, DELETE, group.clone()).await.err(403, "Forbidden");
    let r = as_person(&s, &alice, DELETE, group.clone()).await.ok();
    // no PLC directory here: nothing to end
    assert_eq!(r["tombstoned"], json!(false));
    as_person(&s, &carol, REQUEST_JOIN, group.clone()).await.err(400, "GroupNotFound");
    as_person(&s, &alice, DELETE, group.clone()).await.err(400, "GroupNotFound");
    s.xrpc.get("com.atproto.sync.getLatestCommit", &[("did", &g.did)], &Auth::None).await.err(400, "RepoNotFound");
    // the members' index no longer names it, and the handle is free
    assert!(!indexed(&s, &bob.did, &g.did).await);
    assert!(!indexed(&s, &alice.did, &g.did).await);
    let r = s.xrpc.get("com.atproto.identity.resolveHandle", &[("handle", &g.handle)], &Auth::None).await;
    assert!(!r.is_ok());
    // its private rows went with it
    let p = s.app.partition(&g.did).ok().unwrap();
    let gen = vlpds::groups::gen::read(&p.db.snapshot().unwrap(), &g.did).await.ok().unwrap();
    assert_eq!(gen, 0);
}

/// The operator's account methods do the right thing for a group: switch
/// off and on, takedown (`RepoTakendown`, which members can't undo),
/// deletion; and a group's session can't ask for its own deletion.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_operator_manages_a_group_as_any_account() {
    let s = spawn().await;
    let (alice, bob, carol) = (person(&s, "alice").await, person(&s, "bob").await, person(&s, "carol").await);
    let g = create_group(&s, &alice.did).await;
    join(&s, &bob, &g).await;
    let group = json!({"group": g.did});

    // no email to mail a code to, and a group session is never full access
    let (as_alice, _) = sign_in_as(&s, &alice, &g).await;
    assert!(!as_alice.post("com.atproto.server.requestAccountDelete", json!({})).await.is_ok());
    assert!(!as_alice.post("com.atproto.server.deactivateAccount", json!({})).await.is_ok());

    subject_status(&s, &g.did, json!({"deactivated": {"applied": true}})).await.ok();
    as_person(&s, &carol, REQUEST_JOIN, group.clone()).await.err(400, "RepoDeactivated");
    subject_status(&s, &g.did, json!({"deactivated": {"applied": false}})).await.ok();
    subject_status(&s, &g.did, json!({"takedown": {"applied": true, "ref": "case-1"}})).await.ok();
    as_person(&s, &carol, REQUEST_JOIN, group.clone()).await.err(400, "RepoTakendown");
    as_person(&s, &alice, DEACTIVATE, group.clone()).await.err(400, "RepoTakendown");
    as_person(&s, &alice, ACTIVATE, group.clone()).await.err(400, "RepoTakendown");
    as_person(&s, &alice, DELETE, group.clone()).await.err(400, "RepoTakendown");
    subject_status(&s, &g.did, json!({"takedown": {"applied": false}})).await.ok();
    join(&s, &carol, &g).await;

    s.xrpc.post("com.atproto.admin.deleteAccount", &json!({"did": g.did}), &Auth::Admin).await.ok();
    as_person(&s, &carol, REQUEST_JOIN, group.clone()).await.err(400, "GroupNotFound");
    for m in [&alice, &bob, &carol] {
        assert!(!indexed(&s, &m.did, &g.did).await);
    }
}

// --- handles ---

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_configurer_changes_the_group_handle() {
    let s = spawn().await;
    let (alice, bob) = (person(&s, "alice").await, person(&s, "bob").await);
    let g = create_group(&s, &alice.did).await;
    join(&s, &bob, &g).await;
    let new = format!("{}.{HANDLE_DOMAIN}", unique_name("grn"));

    let q = [("group", g.did.as_str()), ("handle", new.as_str())];
    let r = as_person_get(&s, &alice, CHECK_HANDLE, &q).await.ok();
    assert_eq!((r["handle"].as_str(), r["ready"].as_bool()), (Some(new.as_str()), Some(true)), "{r}");
    let q = [("group", g.did.as_str()), ("handle", bob.handle.as_str())];
    as_person_get(&s, &alice, CHECK_HANDLE, &q).await.err(400, "HandleNotAvailable");
    as_person(&s, &bob, UPDATE_HANDLE, json!({"group": g.did, "handle": new})).await.err(403, "Forbidden");
    let r = as_person(&s, &alice, UPDATE_HANDLE, json!({"group": g.did, "handle": new})).await.ok();
    assert_eq!(r["handle"], json!(new));
    assert_eq!(resolve(&s, &new).await.ok()["did"], json!(g.did));
    assert!(!resolve(&s, &g.handle).await.is_ok());
    // taken by someone else here
    as_person(&s, &alice, UPDATE_HANDLE, json!({"group": g.did, "handle": bob.handle}))
        .await
        .err(400, "HandleNotAvailable");

    // as the group: through the group method, never identity.updateHandle
    let renamed = Group { did: g.did.clone(), handle: new.clone() };
    let (as_alice, _) = sign_in_as(&s, &alice, &renamed).await;
    let next = format!("{}.{HANDLE_DOMAIN}", unique_name("grm"));
    let r = as_alice.post("com.atproto.identity.updateHandle", json!({"handle": next})).await;
    assert_eq!(r.status, 403, "{r:?}");
    as_alice.post(UPDATE_HANDLE, json!({"handle": next})).await.ok();
    assert_eq!(resolve(&s, &next).await.ok()["did"], json!(g.did));

    // and the operator, as for any account
    let last = format!("{}.{HANDLE_DOMAIN}", unique_name("gro"));
    let body = json!({"did": g.did, "handle": last});
    s.xrpc.post("com.atproto.admin.updateAccountHandle", &body, &Auth::Admin).await.ok();
    assert_eq!(resolve(&s, &last).await.ok()["did"], json!(g.did));
}

// --- recovery keys ---

fn rotation_keys(plc: &MockPlc, did: &str) -> Vec<String> {
    let data = plc.data(did).unwrap();
    data["rotationKeys"].as_array().unwrap().iter().map(|k| k.as_str().unwrap().to_string()).collect()
}

/// Reference `listRecoveryKeys`/`addRecoveryKey`/`removeRecoveryKey`, and
/// a deleted group's DID left to its stewards.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_configurer_adds_recovery_keys_the_group_is_recoverable_by() {
    let (s, plc) = spawn_plc().await;
    let (alice, bob) = (person(&s, "alice").await, person(&s, "bob").await);
    let g = create_group(&s, &alice.did).await;
    join(&s, &bob, &g).await;
    let server = rotation_keys(&plc, &g.did);
    assert_eq!(server.len(), 1);
    let key = new_key();

    key_call(&s, &bob, ADD_KEY, &g, &key).await.err(403, "Forbidden");
    key_call(&s, &alice, ADD_KEY, &g, "did:key:nope").await.err(400, "InvalidKey");
    key_call(&s, &alice, ADD_KEY, &g, &key).await.ok();
    // ahead of the server's: it can undo what the server does
    assert_eq!(rotation_keys(&plc, &g.did), [key.clone(), server[0].clone()]);
    key_call(&s, &alice, ADD_KEY, &g, &key).await.err(400, "AlreadyAdded");
    let r = as_person_get(&s, &alice, LIST_KEYS, &[("group", &g.did)]).await.ok();
    let keys = r["keys"].as_array().unwrap();
    assert_eq!((keys[0]["key"].as_str(), keys[0]["holder"].as_str()), (Some(key.as_str()), Some("steward")));
    assert_eq!(keys[0]["addedBy"], json!(alice.did));
    assert_eq!(keys[1]["holder"], "host");
    assert_eq!((r["hostHolds"].as_bool(), r["max"].as_u64()), (Some(true), Some(4)));
    // up to four, with the server's five
    for _ in 0..3 {
        key_call(&s, &alice, ADD_KEY, &g, &new_key()).await.ok();
    }
    key_call(&s, &alice, ADD_KEY, &g, &new_key()).await.err(400, "TooManyKeys");

    key_call(&s, &alice, REMOVE_KEY, &g, &server[0]).await.err(400, "HostKey");
    key_call(&s, &alice, REMOVE_KEY, &g, &new_key()).await.err(400, "UnknownKey");
    key_call(&s, &alice, REMOVE_KEY, &g, &key).await.ok();
    assert!(!rotation_keys(&plc, &g.did).contains(&key));
    assert_eq!(rotation_keys(&plc, &g.did).last(), Some(&server[0]));

    // deleted with stewards' keys on it, its DID is theirs to keep
    let r = as_person(&s, &alice, DELETE, json!({"group": g.did})).await.ok();
    assert_eq!(r["tombstoned"], json!(false));
    assert_ne!(plc.last_op(&g.did).unwrap()["type"], "plc_tombstone");
    // with none, it is ended
    let other = create_group(&s, &alice.did).await;
    let r = as_person(&s, &alice, DELETE, json!({"group": other.did})).await.ok();
    assert_eq!(r["tombstoned"], json!(true));
    assert_eq!(plc.last_op(&other.did).unwrap()["type"], "plc_tombstone");
}

// --- moving out ---

/// Moving a group out is the standard account migration, driven by a
/// group session of a member holding authManageAdmin and the whole repo:
/// a createAccount token for the new host, the group's spaces exported,
/// the PLC operation signed without an email code. Nothing else.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_configurer_moves_the_group_out() {
    let (s, plc) = spawn_plc().await;
    let (alice, bob) = (person(&s, "alice").await, person(&s, "bob").await);
    let g = create_group(&s, &alice.did).await;
    join(&s, &bob, &g).await;
    let (as_alice, _) = sign_in_as(&s, &alice, &g).await;
    let (as_bob, _) = sign_in_as(&s, &bob, &g).await;
    let auth = |lxm: &'static str| [("aud", "did:web:new.test"), ("lxm", lxm)];

    let r = as_alice.get("com.atproto.server.getServiceAuth", &auth("com.atproto.server.createAccount")).await.ok();
    assert!(r["token"].as_str().is_some_and(|t| t.split('.').count() == 3));
    // a token for anything else is the whole repo's (groups_sessions.rs)
    let r = as_bob.get("com.atproto.server.getServiceAuth", &auth("app.bsky.feed.getTimeline")).await;
    assert_eq!(r.status, 403, "{r:?}");
    let r = as_bob.get("com.atproto.server.getServiceAuth", &auth("com.atproto.server.createAccount")).await;
    assert_eq!(r.status, 403, "{r:?}");

    // its spaces, as the reference host's import takes them
    let members = space_uri(&g.did, "org.atgrp.members", "self");
    let (st, ctype, _) = as_alice.get_raw("com.atproto.space.exportSpaceMeta", &[("space", &members)]).await;
    assert_eq!(st, 200, "{ctype}");
    let (st, _, _) = as_alice.get_raw("com.atproto.space.getRepo", &[("space", &members), ("repo", &g.did)]).await;
    assert_eq!(st, 200);

    // the identity: no email, so no code
    as_alice.post("com.atproto.identity.requestPlcOperationSignature", json!({})).await.ok();
    let r = as_bob.post("com.atproto.identity.requestPlcOperationSignature", json!({})).await;
    assert_eq!(r.status, 403, "{r:?}");
    let moved_key = new_key();
    let body = json!({"rotationKeys": [moved_key], "services": {"atproto_pds": {"type": "AtprotoPersonalDataServer", "endpoint": "https://new.test"}}});
    let r = as_bob.post("com.atproto.identity.signPlcOperation", body.clone()).await;
    assert_eq!(r.status, 403, "{r:?}");
    let op = as_alice.post("com.atproto.identity.signPlcOperation", body).await.ok()["operation"].clone();
    assert_eq!(op["rotationKeys"], json!([moved_key]));
    assert_eq!(op["services"]["atproto_pds"]["endpoint"], "https://new.test");
    // signed, not sent: the new host submits it
    assert_ne!(plc.last_op(&g.did).unwrap()["rotationKeys"], json!([moved_key]));

    // moved: the new host sends the operation; switched off here, the
    // group can't be switched back on, and deleting the copy here leaves
    // its DID (no longer this server's) alone
    let sent = reqwest::Client::new().post(format!("{}/{}", plc.url, g.did)).json(&op).send().await.unwrap();
    assert!(sent.status().is_success(), "{}", sent.text().await.unwrap());
    as_alice.post(DEACTIVATE, json!({})).await.ok();
    as_person(&s, &alice, ACTIVATE, json!({"group": g.did})).await.err(400, "InvalidRequest");
    let r = as_person(&s, &alice, DELETE, json!({"group": g.did})).await.ok();
    assert_eq!(r["tombstoned"], json!(false));
    assert_eq!(plc.last_op(&g.did).unwrap()["rotationKeys"], json!([moved_key]));
}
