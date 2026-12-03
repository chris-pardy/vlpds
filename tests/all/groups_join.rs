//! Joining, leaving, join requests and invites (`--groups`,
//! src/groups/join.rs, src/xrpc/groups_join.rs), after vivarium's
//! "joining" and "invites" tests.
//!
//! The group's side
//! (`listJoinRequests`, `denyJoinRequest`) runs here through
//! `groups_join::call_as_member_for_test`, as a named member with what
//! their roles hold, and an invite is written with `groups::join::invite`
//! as that member.
use std::sync::Arc;

use crate::common::spaces::SpaceClient;
use crate::common::*;
use vlpds::groups::join;
use vlpds::groups::view::GroupView;
use vlpds::xrpc::groups_join::call_as_member_for_test;

const REQUEST_JOIN: &str = "org.atgrp.requestJoin";
const CANCEL: &str = "org.atgrp.cancelJoinRequest";
const LEAVE: &str = "org.atgrp.leaveGroup";
const LIST: &str = "org.atgrp.listJoinRequests";
const DENY: &str = "org.atgrp.denyJoinRequest";

trait Must<T> {
    fn must(self) -> T;
}

impl<T> Must<T> for Result<T, vlatproto::xrpc::XrpcError> {
    fn must(self) -> T {
        match self {
            Ok(v) => v,
            Err(e) => panic!("{} {}: {}", e.status, e.error, e.message),
        }
    }
}

async fn spawn() -> TestServer {
    TestServer::spawn_with(|c| {
        c.spaces = true;
        c.groups = true;
    })
    .await
}

async fn create_group(s: &TestServer, founder: &str, extra: J) -> String {
    let mut body = json!({"handle": format!("{}.{HANDLE_DOMAIN}", unique_name("grp")), "founder": founder});
    body.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
    let g = s.xrpc.post("vlpds.admin.createGroup", &body, &Auth::Admin).await.ok();
    g["did"].as_str().unwrap().to_string()
}

/// getServiceAuth at `a`'s PDS (`at`) for `aud`, `lxm`.
async fn token(at: &TestServer, a: &TestAccount, aud: &str, lxm: Option<&str>) -> String {
    let mut q = vec![("aud", aud)];
    if let Some(l) = lxm {
        q.push(("lxm", l));
    }
    let r = at.xrpc.get("com.atproto.server.getServiceAuth", &q, &a.auth()).await.ok();
    r["token"].as_str().unwrap().to_string()
}

/// A person method at `host`, by service auth from `a`'s PDS `at`.
async fn as_person_from(host: &TestServer, at: &TestServer, a: &TestAccount, nsid: &str, body: J) -> Resp {
    let aud = format!("{}#atgrp", host.pds_did().await);
    let t = token(at, a, &aud, Some(nsid)).await;
    host.xrpc.post(nsid, &body, &Auth::Bearer(t)).await
}

async fn as_person(s: &TestServer, a: &TestAccount, nsid: &str, body: J) -> Resp {
    as_person_from(s, s, a, nsid, body).await
}

/// A session call through `atproto-proxy`.
async fn proxied(s: &TestServer, a: &TestAccount, proxy: &str, nsid: &str, body: J) -> Resp {
    let rb = s.xrpc.http.post(format!("{}/xrpc/{nsid}", s.url)).bearer_auth(&a.access).header("atproto-proxy", proxy);
    s.xrpc.send(rb.json(&body)).await
}

/// The group's side, as `member`.
async fn as_group(s: &TestServer, group: &str, member: &str, nsid: &str, input: J) -> Result<J, (u16, String)> {
    call_as_member_for_test(&s.app, group, member, nsid, input).await.map_err(|e| (e.status.as_u16(), e.error))
}

async fn requests(s: &TestServer, group: &str, admin: &str) -> Vec<String> {
    let r = as_group(s, group, admin, LIST, json!({})).await.unwrap();
    r["requests"].as_array().unwrap().iter().map(|r| r["member"].as_str().unwrap().to_string()).collect()
}

async fn roles_of(s: &TestServer, group: &str, did: &str) -> Option<Vec<String>> {
    let view = GroupView::load(&s.app, group).await.must();
    view.membership(did).await.must().map(|m| m.roles)
}

/// vivarium "open admits at once with the default roles".
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn open_admits_at_once_with_the_default_roles() {
    let s = spawn().await;
    let (alice, bob) = (s.create_account("jalice").await, s.create_account("jbob").await);
    let group = create_group(&s, &alice.did, json!({"joinPolicy": "open"})).await;
    let res = as_person(&s, &bob, REQUEST_JOIN, json!({"group": group})).await.ok();
    assert_eq!(res["status"], "admitted", "{res}");
    assert_eq!(roles_of(&s, &group, &bob.did).await.unwrap(), ["member"]);
    let uri = format!("at:space/{group}/org.atgrp.members/self/{group}/org.atgrp.membership/{}", bob.did);
    assert_eq!(res["membership"]["uri"], json!(uri));
    assert!(res["membership"]["cid"].as_str().unwrap().starts_with("bafy"));
    // asking again answers the membership there is
    assert_eq!(as_person(&s, &bob, REQUEST_JOIN, json!({"group": group})).await.ok(), res);
    // the group can't join itself (it is a member implicitly)
    assert!(join::request_join(&s.app, &group, &join::RequestJoinIn { group: group.clone(), ..Default::default() })
        .await
        .is_err_and(|e| e.error == "InvalidRequest"));
}

/// vivarium "approval queues a request, which a membership approves".
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn approval_queues_a_request_which_a_membership_answers() {
    let s = spawn().await;
    let alice = s.create_account("aalice").await;
    let (bob, carol) = (s.create_account("abob").await, s.create_account("acarol").await);
    let group = create_group(&s, &alice.did, json!({})).await;
    let asked = as_person(&s, &bob, REQUEST_JOIN, json!({"group": group, "message": "hello"})).await.ok();
    assert_eq!(asked["status"], "pending");
    assert_eq!(asked["request"]["member"], json!(bob.did));
    assert_eq!(asked["request"]["message"], "hello");
    assert!(asked["request"]["createdAt"].is_string());
    as_person(&s, &carol, REQUEST_JOIN, json!({"group": group})).await.ok();
    // asked twice: the first one stands
    let again = as_person(&s, &bob, REQUEST_JOIN, json!({"group": group, "message": "again"})).await.ok();
    assert_eq!(again, asked);

    // newest first, paged
    assert_eq!(requests(&s, &group, &alice.did).await, [carol.did.as_str(), bob.did.as_str()]);
    let page = as_group(&s, &group, &alice.did, LIST, json!({"limit": "1"})).await.unwrap();
    assert_eq!(page["requests"][0]["member"], json!(carol.did));
    let cursor = page["cursor"].as_str().unwrap().to_string();
    let next = as_group(&s, &group, &alice.did, LIST, json!({"limit": "1", "cursor": cursor})).await.unwrap();
    assert_eq!(next["requests"][0]["member"], json!(bob.did));
    assert_eq!(next["requests"][0]["message"], "hello");
    let last = as_group(&s, &group, &alice.did, LIST, json!({"limit": "1", "cursor": next["cursor"]})).await.unwrap();
    assert_eq!(last, json!({"requests": []}));
    for bad in ["x", "-1", "1.5", "99999999999999999999999"] {
        let e = as_group(&s, &group, &alice.did, LIST, json!({"cursor": bad})).await.unwrap_err();
        assert_eq!(e, (400, "InvalidCursor".into()), "{bad}");
    }
    let e = as_group(&s, &group, &alice.did, LIST, json!({"limit": "101"})).await.unwrap_err();
    assert_eq!(e.1, "InvalidRequest");

    // a membership answers the request
    join::admit(&s.app, &group, &bob.did, None).await.must();
    assert_eq!(requests(&s, &group, &alice.did).await, [carol.did.as_str()]);
    as_group(&s, &group, &alice.did, DENY, json!({"member": carol.did})).await.unwrap();
    assert!(requests(&s, &group, &alice.did).await.is_empty());
    let e = as_group(&s, &group, &alice.did, DENY, json!({"member": carol.did})).await.unwrap_err();
    assert_eq!(e, (400, "JoinRequestNotFound".into()));
    let e = as_group(&s, &group, &alice.did, DENY, json!({"member": "not a did"})).await.unwrap_err();
    assert_eq!(e.1, "InvalidRequest");
    assert_eq!(as_person(&s, &bob, REQUEST_JOIN, json!({"group": group})).await.ok()["status"], "admitted");

    // the methods take authManageMembers: a plain member and a stranger hold nothing
    as_person(&s, &carol, REQUEST_JOIN, json!({"group": group})).await.ok();
    for who in [&bob.did, &carol.did] {
        assert_eq!(as_group(&s, &group, who, LIST, json!({})).await.unwrap_err(), (403, "Forbidden".into()));
        let e = as_group(&s, &group, who, DENY, json!({"member": carol.did})).await.unwrap_err();
        assert_eq!(e, (403, "Forbidden".into()));
    }
    assert_eq!(requests(&s, &group, &alice.did).await, [carol.did.as_str()]);
}

/// vivarium "a request can be withdrawn, and a group left".
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_request_can_be_withdrawn_and_a_group_left() {
    let s = spawn().await;
    let alice = s.create_account("walice").await;
    let (bob, carol, dave) =
        (s.create_account("wbob").await, s.create_account("wcarol").await, s.create_account("wdave").await);
    let group = create_group(&s, &alice.did, json!({})).await;
    join::admit(&s.app, &group, &carol.did, None).await.must();
    as_person(&s, &bob, REQUEST_JOIN, json!({"group": group})).await.ok();
    assert_eq!(as_person(&s, &bob, CANCEL, json!({"group": group})).await.ok(), json!({}));
    as_person(&s, &bob, CANCEL, json!({"group": group})).await.err(400, "JoinRequestNotFound");
    assert!(requests(&s, &group, &alice.did).await.is_empty());

    assert_eq!(as_person(&s, &carol, LEAVE, json!({"group": group})).await.ok(), json!({}));
    assert!(roles_of(&s, &group, &carol.did).await.is_none());
    as_person(&s, &carol, LEAVE, json!({"group": group})).await.err(400, "NotAMember");
    for method in [REQUEST_JOIN, CANCEL, LEAVE] {
        for not_a_group in [dave.did.as_str(), "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"] {
            as_person(&s, &bob, method, json!({"group": not_a_group})).await.err(400, "GroupNotFound");
        }
    }
}

/// The group is never left without an admin.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_last_admin_cannot_leave() {
    let s = spawn().await;
    let (alice, bob) = (s.create_account("lalice").await, s.create_account("lbob").await);
    let group = create_group(&s, &alice.did, json!({})).await;
    as_person(&s, &alice, LEAVE, json!({"group": group})).await.err(400, "LastConfigurer");
    assert!(roles_of(&s, &group, &alice.did).await.is_some());
    // with another admin, they may
    join::admit(&s.app, &group, &bob.did, Some(vec!["admin".into(), "member".into()])).await.must();
    as_person(&s, &alice, LEAVE, json!({"group": group})).await.ok();
    as_person(&s, &bob, LEAVE, json!({"group": group})).await.err(400, "LastConfigurer");
}

/// vivarium "service auth names the caller; a session of their own does
/// not", with `lxm` required and each token used once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn service_auth_names_the_caller() {
    let s = spawn().await;
    let (alice, bob) = (s.create_account("salice").await, s.create_account("sbob").await);
    let group = create_group(&s, &alice.did, json!({"joinPolicy": "open"})).await;
    let host = s.pds_did().await;
    let body = json!({"group": group});
    let ask = |auth: Auth| {
        let s = &s;
        let body = body.clone();
        async move { s.xrpc.post(REQUEST_JOIN, &body, &auth).await }
    };
    ask(Auth::None).await.err_status(401);
    ask(bob.auth()).await.err_status(401);
    ask(Auth::Bearer(token(&s, &bob, "did:web:elsewhere.example", Some(REQUEST_JOIN)).await))
        .await
        .err(401, "BadJwtAudience");
    ask(Auth::Bearer(token(&s, &bob, &host, Some(LEAVE)).await)).await.err(401, "BadJwtLexiconMethod");
    // a token for no method in particular won't do (vivarium takes one)
    ask(Auth::Bearer(token(&s, &bob, &host, None).await)).await.err(401, "BadJwtLexiconMethod");
    let t = token(&s, &bob, &format!("{host}#atgrp"), Some(REQUEST_JOIN)).await;
    assert_eq!(ask(Auth::Bearer(t.clone())).await.ok()["status"], "admitted");
    // once only
    ask(Auth::Bearer(t)).await.err(401, "BadJwt");
    // the bare service DID is an audience too
    let t = token(&s, &bob, &host, Some(REQUEST_JOIN)).await;
    assert_eq!(ask(Auth::Bearer(t)).await.ok()["status"], "admitted");

    // input is held to the lexicon
    as_person(&s, &bob, REQUEST_JOIN, json!({"group": "not-a-did"})).await.err(400, "InvalidRequest");
    as_person(&s, &bob, REQUEST_JOIN, json!({})).await.err(400, "InvalidRequest");
    let long = "x".repeat(20_001);
    as_person(&s, &bob, REQUEST_JOIN, json!({"group": group, "message": long})).await.err(400, "InvalidRequest");
    let t = token(&s, &bob, &host, Some(REQUEST_JOIN)).await;
    s.xrpc.get(REQUEST_JOIN, &[], &Auth::Bearer(t)).await.err(400, "InvalidRequest");

    // the group's methods take a group session: a person's is refused
    let r = s.xrpc.get(LIST, &[], &bob.auth()).await;
    r.err(403, "Forbidden");
    s.xrpc.post(DENY, &json!({"member": bob.did}), &bob.auth()).await.err(403, "Forbidden");
}

/// From a session here, `atproto-proxy: <this service>#atgrp` is served in
/// process, as the session's account; another host's passes on.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_session_here_proxies_to_the_host_in_process() {
    let s = spawn().await;
    let (alice, bob) = (s.create_account("palice").await, s.create_account("pbob").await);
    let group = create_group(&s, &alice.did, json!({})).await;
    let me = format!("{}#atgrp", s.pds_did().await);
    let r = proxied(&s, &bob, &me, REQUEST_JOIN, json!({"group": group, "message": "via proxy"})).await.ok();
    assert_eq!(r["status"], "pending");
    assert_eq!(r["request"]["member"], json!(bob.did));
    let r = proxied(&s, &bob, &me, REQUEST_JOIN, json!({"group": group})).await.ok();
    assert_eq!(r["request"]["message"], "via proxy");
    proxied(&s, &bob, &me, CANCEL, json!({"group": group})).await.ok();
    proxied(&s, &bob, &me, CANCEL, json!({"group": group})).await.err(400, "JoinRequestNotFound");
    proxied(&s, &alice, &me, LEAVE, json!({"group": group})).await.err(400, "LastConfigurer");
    // without a session
    let rb = s.xrpc.http.post(format!("{}/xrpc/{REQUEST_JOIN}", s.url)).header("atproto-proxy", &me);
    s.xrpc.send(rb.json(&json!({"group": group}))).await.err_status(401);
    // another host: proxied as any call (here, to nowhere)
    let r = proxied(&s, &bob, "did:web:nowhere.invalid#atgrp", REQUEST_JOIN, json!({"group": group})).await;
    assert!(!r.is_ok() && r.error_name() != Some("GroupNotFound"), "{r:?}");
    assert!(join::request(&s.app, &group, &bob.did).await.must().is_none());
}

/// Two servers sharing a PLC directory: the group's host (`here`) and a
/// person's PDS (`there`), whose service DID document lists `#atgrp`.
async fn two_servers() -> (TestServer, TestServer) {
    let plc = vlpds::plc::mock::MockPlc::start().await;
    let rot = Arc::new(vlatproto::crypto::Keypair::generate());
    let (u1, r1) = (plc.url.clone(), rot.clone());
    let here = TestServer::spawn_with(move |c| {
        crate::common::use_plc(c, u1, r1);
        c.spaces = true;
        c.groups = true;
        // resolvable over HTTP (dev mode): the person's PDS proxies here
        let port = c.public_url.rsplit(':').next().unwrap().to_string();
        c.service_did = format!("did:web:localhost%3A{port}");
    })
    .await;
    let (u2, r2) = (plc.url.clone(), rot.clone());
    let there = TestServer::spawn_with(move |c| {
        crate::common::use_plc(c, u2, r2);
        c.service_did = "did:web:there.test".into();
    })
    .await;
    std::mem::forget(plc);
    (here, there)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_person_on_another_server_joins_and_leaves() {
    let (here, there) = two_servers().await;
    let alice = here.create_account("ralice").await;
    let bob = there.create_account("rbob").await;
    let open = create_group(&here, &alice.did, json!({"joinPolicy": "open"})).await;
    let res = as_person_from(&here, &there, &bob, REQUEST_JOIN, json!({"group": open})).await.ok();
    assert_eq!(res["status"], "admitted");
    assert_eq!(roles_of(&here, &open, &bob.did).await.unwrap(), ["member"]);
    as_person_from(&here, &there, &bob, LEAVE, json!({"group": open})).await.ok();
    assert!(roles_of(&here, &open, &bob.did).await.is_none());

    // through their own PDS: atproto-proxy to the group's host, one fresh
    // token per call (each is claimed once here)
    let host = format!("{}#atgrp", here.pds_did().await);
    let approval = create_group(&here, &alice.did, json!({})).await;
    for _ in 0..2 {
        let r = proxied(&there, &bob, &host, REQUEST_JOIN, json!({"group": approval})).await.ok();
        assert_eq!(r["status"], "pending", "{r}");
    }
    assert_eq!(requests(&here, &approval, &alice.did).await, [bob.did.as_str()]);
    proxied(&there, &bob, &host, CANCEL, json!({"group": approval})).await.ok();
    proxied(&there, &bob, &host, CANCEL, json!({"group": approval})).await.err(400, "JoinRequestNotFound");
    let r = proxied(&there, &bob, &host, REQUEST_JOIN, json!({"group": open})).await.ok();
    assert_eq!(r["status"], "admitted");
}

fn inbox(did: &str) -> String {
    format!("at:space/{did}/org.atgrp.inbox/self")
}

async fn invites_in(s: &TestServer, group: &str, did: &str) -> usize {
    let view = GroupView::load(&s.app, group).await.must();
    view.records_in(&join::inbox(did), "org.atgrp.invite").await.must().len()
}

/// vivarium "an invite arrives in the inbox, admits under any policy, and
/// is spent".
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_invite_admits_under_any_policy_and_is_spent() {
    let s = spawn().await;
    let alice = s.create_account("ialice").await;
    let carol = s.create_account("icarol").await;
    // bob signs an app in that may make his inbox
    let app = SpaceClient::new(&s, "ibob", "space:org.atgrp.inbox?collection=org.atgrp.invite&manage=create").await;
    let bob = TestAccount {
        did: app.did.clone(),
        handle: app.handle.clone(),
        password: String::new(),
        email: String::new(),
        access: app.session_jwt.clone(),
        refresh: String::new(),
    };
    let group = create_group(&s, &alice.did, json!({"joinPolicy": "invite"})).await;
    as_person(&s, &bob, REQUEST_JOIN, json!({"group": group})).await.err(400, "JoinClosed");
    // bob's inbox: a memberspace anyone may write in
    let made = app
        .post(
            "com.atproto.space.createSpace",
            json!({"spaceType": "org.atgrp.inbox", "skey": "self",
                    "policy": {"$type": "com.atproto.memberspace.policy", "publicWrite": true}}),
        )
        .await
        .ok();
    assert_eq!(made["space"], json!(inbox(&bob.did)));
    let (uri, _) = join::invite(&s.app, &group, Some(&alice.did), &bob.did, json!({"message": "come in"})).await.must();
    assert!(uri.starts_with(&format!("{}/{group}/org.atgrp.invite/", inbox(&bob.did))), "{uri}");
    assert_eq!(invites_in(&s, &group, &bob.did).await, 1);
    // someone else's invite, and one that isn't there
    as_person(&s, &carol, REQUEST_JOIN, json!({"group": group, "invite": uri})).await.err(400, "InvalidInvite");
    let missing = format!("{}/{group}/org.atgrp.invite/3jzfcijpj2z2a", inbox(&bob.did));
    as_person(&s, &bob, REQUEST_JOIN, json!({"group": group, "invite": missing})).await.err(400, "InvalidInvite");
    let res = as_person(&s, &bob, REQUEST_JOIN, json!({"group": group, "invite": uri})).await.ok();
    assert_eq!(res["status"], "admitted");
    assert_eq!(roles_of(&s, &group, &bob.did).await.unwrap(), ["member"]);
    // spent: joining deletes the group's invites in the inbox
    assert_eq!(invites_in(&s, &group, &bob.did).await, 0);
    as_person(&s, &bob, LEAVE, json!({"group": group})).await.ok();
    as_person(&s, &bob, REQUEST_JOIN, json!({"group": group, "invite": uri})).await.err(400, "InvalidInvite");
    as_person(&s, &bob, REQUEST_JOIN, json!({"group": group})).await.err(400, "JoinClosed");
}

/// vivarium "deleting an invite revokes it, and an expired one admits
/// nobody"; another group's invite admits to nothing here.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn revoked_expired_and_other_groups_invites_admit_nobody() {
    let s = spawn().await;
    let alice = s.create_account("ealice").await;
    let bob = s.create_account("ebob").await;
    let group = create_group(&s, &alice.did, json!({"joinPolicy": "invite"})).await;
    let other = create_group(&s, &alice.did, json!({"joinPolicy": "invite"})).await;
    let (uri, _) = join::invite(&s.app, &group, Some(&alice.did), &bob.did, json!({})).await.must();
    let rkey = uri.rsplit('/').next().unwrap().to_string();
    join::revoke_invite(&s.app, &group, Some(&alice.did), &bob.did, &rkey).await.must();
    as_person(&s, &bob, REQUEST_JOIN, json!({"group": group})).await.err(400, "JoinClosed");
    as_person(&s, &bob, REQUEST_JOIN, json!({"group": group, "invite": uri})).await.err(400, "InvalidInvite");

    let past = (chrono::Utc::now() - chrono::Duration::seconds(1)).to_rfc3339();
    let e = join::invite(&s.app, &group, Some(&alice.did), &bob.did, json!({"expiresAt": past})).await.unwrap_err();
    assert_eq!(e.error, "InvalidRequest");
    let soon = (chrono::Utc::now() + chrono::Duration::milliseconds(1500)).to_rfc3339();
    let (soon_uri, _) =
        join::invite(&s.app, &group, Some(&alice.did), &bob.did, json!({"expiresAt": soon})).await.must();
    let (other_uri, _) = join::invite(&s.app, &other, Some(&alice.did), &bob.did, json!({})).await.must();
    as_person(&s, &bob, REQUEST_JOIN, json!({"group": group, "invite": other_uri})).await.err(400, "InvalidInvite");
    tokio::time::sleep(std::time::Duration::from_millis(1700)).await;
    as_person(&s, &bob, REQUEST_JOIN, json!({"group": group, "invite": soon_uri})).await.err(400, "InvalidInvite");
    as_person(&s, &bob, REQUEST_JOIN, json!({"group": group})).await.err(400, "JoinClosed");
    // the other group's invite admits to that group, without naming it
    assert_eq!(as_person(&s, &bob, REQUEST_JOIN, json!({"group": other})).await.ok()["status"], "admitted");
    assert_eq!(invites_in(&s, &other, &bob.did).await, 0);
    // a pending request doesn't outlive an invite either: a membership
    // written later answers it
    let carol = s.create_account("ecarol").await;
    let approval = create_group(&s, &alice.did, json!({})).await;
    as_person(&s, &carol, REQUEST_JOIN, json!({"group": approval})).await.ok();
    join::invite(&s.app, &approval, Some(&alice.did), &carol.did, json!({})).await.must();
    assert_eq!(as_person(&s, &carol, REQUEST_JOIN, json!({"group": approval})).await.ok()["status"], "admitted");
    assert!(join::request(&s.app, &approval, &carol.did).await.must().is_none());
    assert_eq!(invites_in(&s, &approval, &carol.did).await, 0);
}

/// vivarium "an invite may wait for an inbox that is not there yet", and
/// "inviting takes the permission, and an inbox takes only invites".
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn inviting_takes_the_permission_and_needs_no_inbox() {
    let s = spawn().await;
    let alice = s.create_account("nalice").await;
    let (bob, carol) = (s.create_account("nbob").await, s.create_account("ncarol").await);
    let group = create_group(&s, &alice.did, json!({"joinPolicy": "invite"})).await;
    join::admit(&s.app, &group, &carol.did, None).await.must();
    // carol holds no permission; a stranger holds nothing
    for who in [carol.did.as_str(), bob.did.as_str()] {
        let e = join::invite(&s.app, &group, Some(who), &bob.did, json!({})).await.unwrap_err();
        assert_eq!((e.status.as_u16(), e.error.as_str()), (403, "Forbidden"));
    }
    // bob has no inbox: the invite waits in the group's repo all the same
    join::invite(&s.app, &group, Some(&alice.did), &bob.did, json!({})).await.must();
    assert_eq!(as_person(&s, &bob, REQUEST_JOIN, json!({"group": group})).await.ok()["status"], "admitted");
    // an invite is written in someone else's inbox, never the group's own spaces
    let e = join::invite(&s.app, &group, None, &group, json!({})).await.unwrap_err();
    assert_eq!(e.error, "InvalidRequest");
}

/// Join requests are the group's rows: deleting the group sweeps them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn deleting_the_group_sweeps_its_join_requests() {
    let s = spawn().await;
    let (alice, bob) = (s.create_account("dalice").await, s.create_account("dbob").await);
    let group = create_group(&s, &alice.did, json!({})).await;
    as_person(&s, &bob, REQUEST_JOIN, json!({"group": group, "message": "hi"})).await.ok();
    let rows = || async {
        let p = s.app.partition(&group).ok().unwrap();
        let prefix = vlpds::state::space_did_prefix(vlpds::state::SPACE_JOIN_FAMILY, &group);
        let end = vlsync_store::keys::prefix_end(&prefix);
        let mut iter = p.db.scan(prefix..end).await.unwrap();
        let mut n = 0;
        while iter.next().await.unwrap().is_some() {
            n += 1;
        }
        n
    };
    assert_eq!(rows().await, 2, "the request and its order entry");
    s.xrpc.post("com.atproto.admin.deleteAccount", &json!({"did": group}), &Auth::Admin).await.ok();
    assert_eq!(rows().await, 0);
    as_person(&s, &bob, CANCEL, json!({"group": group})).await.err(400, "GroupNotFound");
}
