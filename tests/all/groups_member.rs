//! Accounts as members of groups anywhere (`--groups`,
//! src/xrpc/groups_member.rs): joining, acting in and leaving a group on
//! another server, the member's confirmation, invites from a group
//! elsewhere landing in the inbox here, blocking a group, appeals and the
//! self history, and the moderation queue on the account page.
//!
//! Two servers share a PLC directory: `host` runs the groups, `pds` holds
//! the member's account. Both run with `--groups`; the member's side
//! needs it on their own server only.
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::common::*;
use vlpds::groups::check::Action;
use vlpds::groups::join::{self, GroupWrite};
use vlpds::groups::view::{members_space, GroupView};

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

/// The group host (`host`, its service DID a resolvable did:web) and the
/// member's PDS (`pds`).
async fn two_servers() -> (TestServer, TestServer) {
    let plc = vlpds::plc::mock::MockPlc::start().await;
    let rot = Arc::new(vlatproto::crypto::Keypair::generate());
    let on = |c: &mut vlpds::server::Config| {
        c.spaces = true;
        c.groups = true;
        let port = c.public_url.rsplit(':').next().unwrap().to_string();
        c.service_did = format!("did:web:localhost%3A{port}");
    };
    let (u1, r1) = (plc.url.clone(), rot.clone());
    let host = TestServer::spawn_with(move |c| {
        crate::common::use_plc(c, u1, r1);
        on(c);
    })
    .await;
    let (u2, r2) = (plc.url.clone(), rot.clone());
    let pds = TestServer::spawn_with(move |c| {
        crate::common::use_plc(c, u2, r2);
        on(c);
    })
    .await;
    std::mem::forget(plc);
    (host, pds)
}

async fn create_group(s: &TestServer, founder: &str, extra: J) -> String {
    let mut body = json!({"handle": format!("{}.{HANDLE_DOMAIN}", unique_name("grp")), "founder": founder,
        "displayName": "Garden Club"});
    body.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
    let g = s.xrpc.post("vlpds.admin.createGroup", &body, &Auth::Admin).await.ok();
    g["did"].as_str().unwrap().to_string()
}

async fn post(s: &TestServer, a: &TestAccount, nsid: &str, body: J) -> Resp {
    s.xrpc.post(&format!("vlpds.groups.{nsid}"), &body, &a.auth()).await
}

async fn get(s: &TestServer, a: &TestAccount, nsid: &str, q: &[(&str, &str)]) -> Resp {
    s.xrpc.get(&format!("vlpds.groups.{nsid}"), q, &a.auth()).await
}

/// Polls `f` for up to 20 s.
async fn eventually<F, Fut>(what: &str, mut f: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let t = Instant::now();
    while !f().await {
        assert!(t.elapsed() < Duration::from_secs(20), "timed out waiting for {what}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// The writers of `group`'s members space at its host: whose
/// confirmations it has heard of.
async fn confirmed_at_host(host: &TestServer, group: &str) -> Vec<String> {
    let view = GroupView::load(&host.app, group).await.must();
    view.writers(&members_space(group)).await.must()
}

async fn roles_at_host(host: &TestServer, group: &str, did: &str) -> Option<Vec<String>> {
    let view = GroupView::load(&host.app, group).await.must();
    view.membership(did).await.must().map(|m| m.roles)
}

fn mine<'a>(list: &'a J, group: &str) -> Option<&'a J> {
    list["groups"].as_array().unwrap().iter().find(|g| g["did"] == group)
}

/// A session call through `atproto-proxy`.
async fn proxied(s: &TestServer, a: &TestAccount, proxy: &str, nsid: &str, body: J) -> Resp {
    let rb = s.xrpc.http.post(format!("{}/xrpc/{nsid}", s.url)).bearer_auth(&a.access).header("atproto-proxy", proxy);
    s.xrpc.send(rb.json(&body)).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn joining_acting_in_and_leaving_a_group_elsewhere() {
    let (host, pds) = two_servers().await;
    let alice = host.create_account("mralice").await;
    let bob = pds.create_account("mrbob").await;
    let g = create_group(&host, &alice.did, json!({"joinPolicy": "open", "description": "We grow things"})).await;
    // the founder's confirmation, written by her own server as the group was made
    eventually("alice's confirmation", || async { confirmed_at_host(&host, &g).await.contains(&alice.did) }).await;

    // bob, on another server, joins from his account page
    let r = post(&pds, &bob, "join", json!({"group": g})).await.ok();
    assert_eq!(r["status"], "admitted", "{r}");
    assert_eq!(roles_at_host(&host, &g, &bob.did).await.unwrap(), ["member"]);
    // his confirmation is his own record, in his repo on his server; the
    // host hears of it and takes him into the members space's writers
    eventually("bob's confirmation", || async { confirmed_at_host(&host, &g).await.contains(&bob.did) }).await;

    // his groups: the remote one, read from its host
    let list = get(&pds, &bob, "listMyGroups", &[]).await.ok();
    let it = mine(&list, &g).unwrap_or_else(|| panic!("{list}"));
    assert_eq!((it["remote"].clone(), it["status"].clone()), (json!(true), json!("member")), "{it}");
    assert_eq!(it["displayName"], "Garden Club");
    assert_eq!(it["roles"], json!(["member"]));
    assert_eq!(it["joinPolicy"], "open");
    assert_eq!(it["host"], json!(host.pds_did().await));
    let page = get(&pds, &bob, "getRemoteGroup", &[("group", &g)]).await.ok();
    assert_eq!(page["member"]["roles"], json!(["member"]), "{page}");
    assert_eq!((page["description"].clone(), page["confirmed"].clone()), (json!("We grow things"), json!(true)));
    // a group hosted here is getGroup's
    let local = create_group(&pds, &bob.did, json!({})).await;
    get(&pds, &bob, "getRemoteGroup", &[("group", &local)]).await.err(400, "InvalidRequest");

    // an app of his reaches the group's host by the group's own DID: each
    // call signed afresh (the host takes each token once)
    let by_group = format!("{g}#atgrp");
    for _ in 0..2 {
        let r = proxied(&pds, &bob, &by_group, "org.atgrp.requestJoin", json!({"group": g})).await.ok();
        assert_eq!(r["status"], "admitted", "{r}");
    }
    let r = proxied(&pds, &bob, "did:plc:nobodyhoststhisgroup0000#atgrp", "org.atgrp.requestJoin", json!({"group": g}));
    assert!(!r.await.is_ok());

    // leaving: the host deletes his membership, his server his confirmation
    post(&pds, &bob, "leave", json!({"group": g})).await.ok();
    assert!(roles_at_host(&host, &g, &bob.did).await.is_none());
    assert!(mine(&get(&pds, &bob, "listMyGroups", &[]).await.ok(), &g).is_none());
    post(&pds, &bob, "leave", json!({"group": g})).await.err(400, "NotAMember");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_pending_request_elsewhere_is_confirmed_once_answered() {
    let (host, pds) = two_servers().await;
    let alice = host.create_account("mpalice").await;
    let bob = pds.create_account("mpbob").await;
    let g = create_group(&host, &alice.did, json!({})).await;
    let r = post(&pds, &bob, "join", json!({"group": g, "message": "hi"})).await.ok();
    assert_eq!(r["status"], "pending", "{r}");
    let it = get(&pds, &bob, "listMyGroups", &[]).await.ok();
    assert_eq!(mine(&it, &g).unwrap()["status"], "pending", "{it}");
    let page = get(&pds, &bob, "getRemoteGroup", &[("group", &g)]).await.ok();
    assert_eq!(page["request"]["message"], "hi", "{page}");
    // withdrawn, and asked again
    post(&pds, &bob, "cancelJoinRequest", json!({"group": g})).await.ok();
    assert!(mine(&get(&pds, &bob, "listMyGroups", &[]).await.ok(), &g).is_none());
    post(&pds, &bob, "join", json!({"group": g})).await.ok();
    // the group lets him in; his page notices and confirms
    post(&host, &alice, "putMember", json!({"group": g, "member": bob.did})).await.ok();
    let it = get(&pds, &bob, "listMyGroups", &[]).await.ok();
    assert_eq!(mine(&it, &g).unwrap()["status"], "member", "{it}");
    eventually("bob's confirmation", || async { confirmed_at_host(&host, &g).await.contains(&bob.did) }).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn invites_from_a_group_elsewhere_land_in_the_inbox() {
    let (host, pds) = two_servers().await;
    let alice = host.create_account("mialice").await;
    let bob = pds.create_account("mibob").await;
    let g = create_group(&host, &alice.did, json!({"joinPolicy": "invite"})).await;
    post(&pds, &bob, "join", json!({"group": g})).await.err(400, "JoinClosed");
    let made = post(&pds, &bob, "createInbox", json!({})).await.ok();
    assert_eq!(made["space"], format!("at:space/{}/org.atgrp.inbox/self", bob.did));

    // the group's host writes the invite in its own repo and tells bob's
    // server, which takes the group in as a writer of his inbox
    let (uri, _) = join::invite(&host.app, &g, Some(&alice.did), &bob.did, json!({"message": "come in"})).await.must();
    let invites = || async { get(&pds, &bob, "listMyInvites", &[]).await.ok()["invites"].clone() };
    eventually("the invite", || async { invites().await.as_array().unwrap().len() == 1 }).await;
    let i = invites().await[0].clone();
    assert_eq!((i["uri"].clone(), i["message"].clone()), (json!(uri), json!("come in")), "{i}");
    assert_eq!(i["group"]["displayName"], "Garden Club");
    assert_eq!(i["group"]["remote"], true);
    let page = get(&pds, &bob, "getRemoteGroup", &[("group", &g)]).await.ok();
    assert_eq!(page["invites"], json!([uri]));

    // accepting is requestJoin with it, at the group's host
    let r = post(&pds, &bob, "join", json!({"group": g, "invite": uri})).await.ok();
    assert_eq!(r["status"], "admitted", "{r}");
    assert_eq!(roles_at_host(&host, &g, &bob.did).await.unwrap(), ["member"]);
    eventually("bob's confirmation", || async { confirmed_at_host(&host, &g).await.contains(&bob.did) }).await;
    // spent: the group deletes it, and a member's page lists none from it
    assert_eq!(invites().await, json!([]));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_blocked_group_writes_no_more_invites() {
    let (host, pds) = two_servers().await;
    let alice = host.create_account("mbalice").await;
    let bob = pds.create_account("mbbob").await;
    let (spammy, fine) =
        (create_group(&host, &alice.did, json!({})).await, create_group(&host, &alice.did, json!({})).await);
    post(&pds, &bob, "createInbox", json!({})).await.ok();
    let inbox_writers = || async {
        let p = pds.app.partition(&bob.did).ok().unwrap();
        let sid = vlpds::state::space_id(&format!("at:space/{}/org.atgrp.inbox/self", bob.did));
        let prefix = vlpds::state::space_prefix(vlpds::state::SPACE_WRITER_FAMILY, &bob.did, &sid);
        let mut it = p.db.scan(prefix.clone()..vlsync_store::keys::prefix_end(&prefix)).await.unwrap();
        let mut out = Vec::new();
        while let Some(kv) = it.next().await.unwrap() {
            out.push(String::from_utf8(kv.key[prefix.len()..].to_vec()).unwrap());
        }
        out
    };
    let from = |g: &str| {
        let g = g.to_string();
        let (pds, bob) = (&pds, &bob);
        async move {
            let r = get(pds, bob, "listMyInvites", &[]).await.ok();
            r["invites"].as_array().unwrap().iter().filter(|i| i["group"]["did"] == g).count()
        }
    };
    join::invite(&host.app, &spammy, Some(&alice.did), &bob.did, json!({})).await.must();
    eventually("the first invite", || async { from(&spammy).await == 1 }).await;

    // blocked: out of the inbox's writers, its invites hidden
    post(&pds, &bob, "blockGroup", json!({"group": spammy})).await.ok();
    assert!(!inbox_writers().await.contains(&spammy));
    assert_eq!(from(&spammy).await, 0);
    let listed = get(&pds, &bob, "listMyInvites", &[]).await.ok();
    assert_eq!(listed["blocked"][0]["did"], json!(spammy), "{listed}");
    // and refused as a writer from then on
    join::invite(&host.app, &spammy, Some(&alice.did), &bob.did, json!({})).await.must();
    join::invite(&host.app, &fine, Some(&alice.did), &bob.did, json!({})).await.must();
    eventually("the other group's invite", || async { from(&fine).await == 1 }).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(!inbox_writers().await.contains(&spammy));
    assert_eq!(from(&spammy).await, 0);

    // ignoring hides one invite; another from the group shows
    let r = get(&pds, &bob, "listMyInvites", &[]).await.ok();
    let uri = r["invites"][0]["uri"].as_str().unwrap().to_string();
    post(&pds, &bob, "ignoreInvite", json!({"uri": uri})).await.ok();
    assert_eq!(from(&fine).await, 0);
    post(&pds, &bob, "ignoreInvite", json!({"uri": format!("at://{}/app.bsky.feed.post/x", bob.did)}))
        .await
        .err(400, "InvalidRequest");
    join::invite(&host.app, &fine, Some(&alice.did), &bob.did, json!({})).await.must();
    eventually("a new invite", || async { from(&fine).await == 1 }).await;

    // unblocked, it may write again
    post(&pds, &bob, "unblockGroup", json!({"group": spammy})).await.ok();
    assert_eq!(get(&pds, &bob, "listMyInvites", &[]).await.ok()["blocked"], json!([]));
    join::invite(&host.app, &spammy, Some(&alice.did), &bob.did, json!({})).await.must();
    eventually("the unblocked group's invites", || async { from(&spammy).await >= 1 }).await;
}

fn label(uri: &str, val: &str) -> J {
    json!({"uri": uri, "val": val, "cts": vlatproto::events::now_rfc3339()})
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn appeals_the_self_history_and_the_queue_from_the_account_page() {
    let (host, pds) = two_servers().await;
    let alice = host.create_account("maalice").await;
    let bob = pds.create_account("mabob").await;
    let g = create_group(&host, &alice.did, json!({"joinPolicy": "open"})).await;
    post(&pds, &bob, "join", json!({"group": g})).await.ok();
    // a moderator labels bob's account, in the members space
    let w = GroupWrite {
        action: Action::Create,
        collection: "com.atproto.label.record".into(),
        rkey: "3jzfcijpj2z2a".into(),
        value: Some(label(&bob.did, "!hide")),
    };
    vlpds::groups::moderation::write_as_for_test(&host.app, &g, Some(&alice.did), &members_space(&g), vec![w])
        .await
        .must();

    // bob sees it from his own server, and appeals it there
    let h = get(&pds, &bob, "querySelfHistory", &[("group", &g)]).await.ok();
    let events = h["events"].as_array().unwrap();
    assert_eq!(events.len(), 1, "{h}");
    assert_eq!(events[0]["event"]["$type"], "org.atgrp.mod.defs#labelEvent");
    assert!(events[0].get("createdBy").is_none(), "who acted is withheld: {h}");
    post(&pds, &bob, "submitAppeal", json!({"group": g, "subject": bob.did, "note": "not me"})).await.ok();
    let r = post(&pds, &bob, "submitAppeal", json!({"group": g, "subject": alice.did}));
    r.await.err(400, "InvalidSubject");

    // alice works the queue on her account page
    let q = get(&host, &alice, "querySubjects", &[("group", &g)]).await.ok();
    let subjects = q["subjects"].as_array().unwrap();
    assert_eq!(subjects.len(), 1, "{q}");
    assert_eq!((subjects[0]["subject"].clone(), subjects[0]["status"].clone()), (json!(bob.did), json!("open")));
    let page = get(&host, &alice, "getGroup", &[("group", &g)]).await.ok();
    assert_eq!(page["can"]["moderate"], true);
    let hist = get(&host, &alice, "querySubjectHistory", &[("group", &g), ("subject", &bob.did)]).await.ok();
    let kinds: Vec<&str> =
        hist["events"].as_array().unwrap().iter().map(|e| e["event"]["$type"].as_str().unwrap()).collect();
    assert_eq!(kinds, ["org.atgrp.mod.defs#appealEvent", "org.atgrp.mod.defs#labelEvent"], "{hist}");
    assert_eq!(hist["events"][0]["createdBy"], json!(bob.did));
    let body = json!({"group": g, "subject": bob.did, "status": "resolved", "note": "upheld", "addTags": ["checked"]});
    let r = post(&host, &alice, "updateSubject", body).await.ok();
    assert_eq!((r["status"].clone(), r["tags"].clone()), (json!("resolved"), json!(["checked"])), "{r}");
    let open = get(&host, &alice, "querySubjects", &[("group", &g), ("status", "open")]).await.ok();
    assert_eq!(open["subjects"], json!([]));
    let r = post(&host, &alice, "updateSubject", json!({"group": g, "subject": bob.did, "addTags": ["Bad Tag"]}));
    r.await.err(400, "InvalidRequest");
    // bob holds no moderation role
    let carol = host.create_account("macarol").await;
    post(&host, &carol, "join", json!({"group": g})).await.ok();
    get(&host, &carol, "querySubjects", &[("group", &g)]).await.err(403, "Forbidden");
    assert_eq!(get(&host, &carol, "getGroup", &[("group", &g)]).await.ok()["can"]["moderate"], false);
    // his history now shows the status change, not the note
    let h = get(&pds, &bob, "querySelfHistory", &[("group", &g)]).await.ok();
    assert!(!h.to_string().contains("upheld"), "{h}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn confirmations_for_groups_hosted_here() {
    let s = TestServer::spawn_with(|c| {
        c.spaces = true;
        c.groups = true;
    })
    .await;
    let (alice, bob) = (s.create_account("mlalice").await, s.create_account("mlbob").await);
    // made on the account page: the founder is confirmed
    let r = post(&s, &alice, "createGroup", json!({"handle": unique_name("grp"), "joinPolicy": "open"})).await.ok();
    let g = r["did"].as_str().unwrap().to_string();
    eventually("alice's confirmation", || async { confirmed_at_host(&s, &g).await.contains(&alice.did) }).await;
    post(&s, &bob, "join", json!({"group": g})).await.ok();
    eventually("bob's confirmation", || async { confirmed_at_host(&s, &g).await.contains(&bob.did) }).await;
    // local groups list once, as before
    let list = get(&s, &bob, "listMyGroups", &[]).await.ok();
    assert_eq!(list["groups"].as_array().unwrap().len(), 1, "{list}");
    assert!(list["groups"][0].get("remote").is_none(), "{list}");
    // leaving deletes the record (his repo in the space stays, empty)
    post(&s, &bob, "leave", json!({"group": g})).await.ok();
    let p = s.app.partition(&bob.did).ok().unwrap();
    let sid = vlpds::state::space_id(&members_space(&g).uri());
    let k = vlpds::state::space_record_key(&bob.did, &sid, "org.atgrp.confirmation/self");
    assert!(p.db.get(k).await.unwrap().is_none());
    // the self history works for a group here too
    let h = get(&s, &bob, "querySelfHistory", &[("group", &g)]).await.ok();
    assert_eq!(h["events"], json!([]));
    // joining by link confirms too
    let carol = s.create_account("mlcarol").await;
    let link = post(&s, &alice, "createJoinLink", json!({"group": g})).await.ok();
    let code = link["code"].as_str().unwrap();
    post(&s, &carol, "joinByLink", json!({"group": g, "code": code})).await.ok();
    eventually("carol's confirmation", || async { confirmed_at_host(&s, &g).await.contains(&carol.did) }).await;
}
