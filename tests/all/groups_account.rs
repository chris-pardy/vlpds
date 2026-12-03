//! The account page's Groups screens' server side (`--groups`,
//! src/xrpc/groups_account.rs, ui/src/pages/account/Groups.tsx): who may
//! call them, the member's roles bounding every write as they bound a
//! group session's, making a group, the listings, inviting and accepting.
use crate::common::*;

async fn spawn() -> TestServer {
    TestServer::spawn_with(|c| {
        c.spaces = true;
        c.groups = true;
    })
    .await
}

async fn post(s: &TestServer, a: &TestAccount, nsid: &str, body: J) -> Resp {
    s.xrpc.post(&format!("vlpds.groups.{nsid}"), &body, &a.auth()).await
}

async fn get(s: &TestServer, a: &TestAccount, nsid: &str, q: &[(&str, &str)]) -> Resp {
    s.xrpc.get(&format!("vlpds.groups.{nsid}"), q, &a.auth()).await
}

/// A group `founder` makes on the account page: its DID.
async fn make(s: &TestServer, founder: &TestAccount, extra: J) -> String {
    let mut body = json!({"handle": unique_name("grp"), "displayName": "Garden Club"});
    body.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
    let r = post(s, founder, "createGroup", body).await.ok();
    assert!(r["handle"].as_str().unwrap().ends_with(HANDLE_DOMAIN), "{r}");
    r["did"].as_str().unwrap().to_string()
}

async fn group(s: &TestServer, a: &TestAccount, g: &str) -> J {
    get(s, a, "getGroup", &[("group", g)]).await.ok()
}

fn roles_of(g: &J, did: &str) -> Option<Vec<String>> {
    let m = g["members"].as_array()?.iter().find(|m| m["did"] == did)?;
    Some(m["roles"].as_array().unwrap().iter().map(|r| r.as_str().unwrap().to_string()).collect())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_the_account_s_own_full_session() {
    let s = spawn().await;
    let alice = s.create_account("gaalice").await;
    s.xrpc.get("vlpds.groups.listMyGroups", &[], &Auth::None).await.err_status(401);
    s.xrpc.get("vlpds.groups.listMyGroups", &[], &Auth::Admin).await.err_status(401);
    // an app password is no account page session
    let ap = s.xrpc.post("com.atproto.server.createAppPassword", &json!({"name": "groups"}), &alice.auth()).await.ok();
    let login = s
        .xrpc
        .post(
            "com.atproto.server.createSession",
            &json!({"identifier": alice.handle, "password": ap["password"]}),
            &Auth::None,
        )
        .await
        .ok();
    let app_auth = Auth::Bearer(login["accessJwt"].as_str().unwrap().to_string());
    let r = s.xrpc.get("vlpds.groups.listMyGroups", &[], &app_auth).await;
    assert!(r.status == 400 || r.status == 403, "{}", r.text());
    let r = s.xrpc.post("vlpds.groups.createGroup", &json!({"handle": unique_name("grp")}), &app_auth).await;
    assert!(r.status == 400 || r.status == 403, "{}", r.text());
    assert_eq!(get(&s, &alice, "listMyGroups", &[]).await.ok()["groups"], json!([]));

    // without --groups the methods aren't served
    let off = TestServer::spawn_with(|c| c.spaces = true).await;
    let bob = off.create_account("gabob").await;
    let r = off.xrpc.get("vlpds.groups.listMyGroups", &[], &bob.auth()).await;
    assert!(r.status >= 400 && r.status != 500, "{}", r.text());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn creating_a_group_and_listing_it() {
    let s = spawn().await;
    let (alice, bob) = (s.create_account("gcalice").await, s.create_account("gcbob").await);
    let g = make(&s, &alice, json!({"joinPolicy": "open", "description": "We grow things"})).await;

    let mine = get(&s, &alice, "listMyGroups", &[]).await.ok();
    let gs = mine["groups"].as_array().unwrap();
    assert_eq!(gs.len(), 1, "{mine}");
    assert_eq!(gs[0]["did"], json!(g));
    assert_eq!(gs[0]["displayName"], "Garden Club");
    assert_eq!(gs[0]["roles"], json!(["admin", "member"]));
    assert_eq!((gs[0]["admin"].clone(), gs[0]["canManage"].clone()), (json!(true), json!(true)));
    assert_eq!((gs[0]["joinPolicy"].clone(), gs[0]["public"].clone()), (json!("open"), json!(true)));
    assert_eq!(get(&s, &bob, "listMyGroups", &[]).await.ok()["groups"], json!([]));

    let full = group(&s, &alice, &g).await;
    assert_eq!(full["description"], "We grow things");
    for k in ["members", "removeMembers", "roles", "about", "config", "invite", "requests"] {
        assert_eq!(full["can"][k], true, "{k}: {full}");
    }
    assert_eq!(roles_of(&full, &alice.did).unwrap(), ["admin", "member"]);
    assert_eq!(full["members"][0]["handle"], json!(alice.handle));
    let ids: Vec<&str> = full["roles"].as_array().unwrap().iter().map(|r| r["id"].as_str().unwrap()).collect();
    assert_eq!(ids, ["admin", "member"]);
    assert_eq!(full["permissionSets"].as_array().unwrap().len(), 4);

    // a stranger sees a public group's face, never its members
    let outside = group(&s, &bob, &g).await;
    assert_eq!((outside["displayName"].clone(), outside["member"].clone()), (json!("Garden Club"), J::Null));
    assert!(outside.get("members").is_none() && outside.get("roles").is_none(), "{outside}");
    assert_eq!(outside["can"]["members"], false);
    // a private group shows a stranger only its handle
    let private = make(&s, &alice, json!({"publicRead": false})).await;
    let hidden = group(&s, &bob, &private).await;
    assert_eq!(hidden["public"], false);
    assert!(hidden.get("displayName").is_none() && hidden.get("members").is_none(), "{hidden}");
    // not a group, or not here
    get(&s, &bob, "getGroup", &[("group", &alice.did)]).await.err(400, "GroupNotFound");

    // a bad join policy or a taken handle is refused before anything is made
    let r = post(&s, &alice, "createGroup", json!({"handle": unique_name("grp"), "joinPolicy": "maybe"})).await;
    r.err(400, "InvalidRequest");
    let r = post(&s, &alice, "createGroup", json!({"handle": alice.handle})).await;
    assert_eq!(r.status, 400, "{}", r.text());
    assert_eq!(get(&s, &alice, "listMyGroups", &[]).await.ok()["groups"].as_array().unwrap().len(), 2);

    // the founder renames it and closes it
    post(&s, &alice, "updateGroup", json!({"group": g, "displayName": "Allotment", "joinPolicy": "invite"})).await.ok();
    let after = group(&s, &alice, &g).await;
    assert_eq!((after["displayName"].clone(), after["joinPolicy"].clone()), (json!("Allotment"), json!("invite")));
    assert_eq!(after["description"], "We grow things", "the about's other fields are kept");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_does_only_what_their_roles_allow() {
    let s = spawn().await;
    let (alice, bob, carol) =
        (s.create_account("gralice").await, s.create_account("grbob").await, s.create_account("grcarol").await);
    let g = make(&s, &alice, json!({"joinPolicy": "open"})).await;
    for p in [&bob, &carol] {
        assert_eq!(post(&s, p, "join", json!({"group": g})).await.ok()["status"], "admitted");
    }
    assert_eq!(get(&s, &bob, "listMyGroups", &[]).await.ok()["groups"][0]["canManage"], false);

    // a plain member reads the roster and changes nothing
    let seen = group(&s, &bob, &g).await;
    assert_eq!(roles_of(&seen, &bob.did).unwrap(), ["member"]);
    assert!(seen["can"].as_object().unwrap().iter().all(|(k, v)| k == "assign" || v == false), "{seen}");
    let refusals = [
        ("putMember", json!({"group": g, "member": bob.did, "roles": ["admin", "member"]})),
        ("putMember", json!({"group": g, "member": carol.did, "roles": []})),
        ("removeMember", json!({"group": g, "member": carol.did})),
        ("putRole", json!({"group": g, "id": "mods", "permissions": []})),
        ("deleteRole", json!({"group": g, "id": "member"})),
        ("updateGroup", json!({"group": g, "displayName": "Mine now"})),
        ("invite", json!({"group": g, "invitee": s.create_account("grdave").await.did})),
        ("denyJoinRequest", json!({"group": g, "member": carol.did})),
    ];
    for (nsid, body) in refusals {
        let r = post(&s, &bob, nsid, body).await;
        assert_eq!(r.status, 403, "{nsid}: {}", r.text());
        assert!(!r.json["message"].as_str().unwrap_or_default().is_empty(), "{nsid}: a reason is given");
    }
    get(&s, &bob, "listJoinRequests", &[("group", &g)]).await.err(403, "Forbidden");
    get(&s, &bob, "listInvites", &[("group", &g)]).await.err(403, "Forbidden");
    let after = group(&s, &alice, &g).await;
    assert_eq!(roles_of(&after, &bob.did).unwrap(), ["member"]);
    assert_eq!(roles_of(&after, &carol.did).unwrap(), ["member"]);

    // a role that manages members and assigns only `member`
    let role = json!({"group": g, "id": "greeter", "displayName": "Greeter",
        "permissions": ["include:org.atgrp.authManageMembers"], "canAssign": ["member"]});
    post(&s, &alice, "putRole", role).await.ok();
    post(&s, &alice, "putMember", json!({"group": g, "member": bob.handle, "roles": ["member", "greeter"]})).await.ok();
    let seen = group(&s, &bob, &g).await;
    assert_eq!((seen["can"]["members"].clone(), seen["can"]["roles"].clone()), (json!(true), json!(false)));
    assert_eq!(seen["can"]["assign"], json!(["member"]));
    // bob assigns `member`, never `admin`, and can't touch an admin
    let r = post(&s, &bob, "putMember", json!({"group": g, "member": carol.did, "roles": ["member", "admin"]})).await;
    r.err(403, "NotAssignable");
    let r =
        post(&s, &bob, "putMember", json!({"group": g, "member": bob.did, "roles": ["member", "greeter", "admin"]}));
    r.await.err(403, "NotAssignable");
    post(&s, &bob, "removeMember", json!({"group": g, "member": alice.did})).await.err(403, "NotAssignable");
    // nor give a role more than he holds
    let r = post(
        &s,
        &bob,
        "putRole",
        json!({"group": g, "id": "boss", "permissions": ["include:org.atgrp.authManageAdmin"]}),
    );
    assert_eq!(r.await.status, 403);
    // but he may put a plain member out
    post(&s, &bob, "removeMember", json!({"group": g, "member": carol.did})).await.ok();
    assert!(roles_of(&group(&s, &alice, &g).await, &carol.did).is_none());

    // the last admin can't step down
    let r = post(&s, &alice, "putMember", json!({"group": g, "member": alice.did, "roles": ["member"]})).await;
    r.err(400, "LastConfigurer");
    post(&s, &alice, "leave", json!({"group": g})).await.err(400, "LastConfigurer");
    // roles are edited and deleted by those who may
    post(&s, &alice, "putRole", json!({"group": g, "id": "Bad Id"})).await.err(400, "InvalidRequest");
    post(&s, &alice, "deleteRole", json!({"group": g, "id": "greeter"})).await.ok();
    let roles = group(&s, &alice, &g).await["roles"].clone();
    assert!(roles.as_array().unwrap().iter().all(|r| r["id"] != "greeter"), "{roles}");
    assert_eq!(group(&s, &bob, &g).await["can"]["members"], false, "losing a role takes effect at once");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn requests_invites_and_the_inbox() {
    let s = spawn().await;
    let alice = s.create_account("gialice").await;
    let (carol, dave, erin, frank) = (
        s.create_account("gicarol").await,
        s.create_account("gidave").await,
        s.create_account("gierin").await,
        s.create_account("gifrank").await,
    );
    let g = make(&s, &alice, json!({})).await;

    // asking to join an approval group: approved by writing the membership
    let r = post(&s, &carol, "join", json!({"group": g, "message": "hello"})).await.ok();
    assert_eq!(r["status"], "pending");
    assert_eq!(group(&s, &carol, &g).await["request"]["message"], "hello");
    post(&s, &dave, "join", json!({"group": g})).await.ok();
    let reqs = get(&s, &alice, "listJoinRequests", &[("group", &g)]).await.ok();
    let who: Vec<&str> = reqs["requests"].as_array().unwrap().iter().map(|r| r["member"].as_str().unwrap()).collect();
    assert_eq!(who, [dave.did.as_str(), carol.did.as_str()]);
    assert_eq!(reqs["requests"][1]["handle"], json!(carol.handle));
    post(&s, &alice, "putMember", json!({"group": g, "member": carol.did})).await.ok();
    assert_eq!(roles_of(&group(&s, &alice, &g).await, &carol.did).unwrap(), ["member"]);
    post(&s, &alice, "denyJoinRequest", json!({"group": g, "member": dave.did})).await.ok();
    assert_eq!(get(&s, &alice, "listJoinRequests", &[("group", &g)]).await.ok()["requests"], json!([]));
    post(&s, &dave, "cancelJoinRequest", json!({"group": g})).await.err(400, "JoinRequestNotFound");
    post(&s, &dave, "join", json!({"group": g})).await.ok();
    post(&s, &dave, "cancelJoinRequest", json!({"group": g})).await.ok();

    // an invite by handle waits in the group's repo, and shows in the inbox
    let inv = post(&s, &alice, "invite", json!({"group": g, "invitee": erin.handle, "message": "come in"})).await.ok();
    assert_eq!(inv["invitee"], json!(erin.did));
    let mine = get(&s, &erin, "listMyInvites", &[]).await.ok();
    assert_eq!(mine["inbox"]["exists"], false);
    assert_eq!(mine["invites"].as_array().unwrap().len(), 1, "{mine}");
    assert_eq!(mine["invites"][0]["uri"], inv["uri"]);
    assert_eq!(mine["invites"][0]["group"]["displayName"], "Garden Club");
    assert_eq!(mine["invites"][0]["message"], "come in");
    assert_eq!(group(&s, &erin, &g).await["invites"], json!([inv["uri"]]));
    assert_eq!(get(&s, &alice, "listInvites", &[("group", &g)]).await.ok()["invites"].as_array().unwrap().len(), 1);
    post(&s, &alice, "invite", json!({"group": g, "invitee": carol.did})).await.err(400, "InvalidRequest");

    // the inbox: a memberspace anyone may write in, made once
    let made = post(&s, &erin, "createInbox", json!({})).await.ok();
    assert_eq!(made["space"], format!("at:space/{}/org.atgrp.inbox/self", erin.did));
    post(&s, &erin, "createInbox", json!({})).await.ok();
    assert_eq!(get(&s, &erin, "listMyInvites", &[]).await.ok()["inbox"]["exists"], true);

    // accepting is requestJoin with the invite, which spends it
    let r = post(&s, &erin, "join", json!({"group": g, "invite": inv["uri"]})).await.ok();
    assert_eq!(r["status"], "admitted");
    assert_eq!(roles_of(&group(&s, &alice, &g).await, &erin.did).unwrap(), ["member"]);
    assert_eq!(get(&s, &erin, "listMyInvites", &[]).await.ok()["invites"], json!([]));
    assert_eq!(get(&s, &alice, "listInvites", &[("group", &g)]).await.ok()["invites"], json!([]));
    assert_eq!(get(&s, &erin, "listMyGroups", &[]).await.ok()["groups"][0]["did"], json!(g));
    post(&s, &erin, "leave", json!({"group": g})).await.ok();
    assert_eq!(get(&s, &erin, "listMyGroups", &[]).await.ok()["groups"], json!([]));
    post(&s, &erin, "leave", json!({"group": g})).await.err(400, "NotAMember");

    // revoking takes an invite back; another group's URI is refused
    let soon = (chrono::Utc::now() + chrono::Duration::days(1)).to_rfc3339();
    let inv = post(&s, &alice, "invite", json!({"group": g, "invitee": frank.did, "expiresAt": soon})).await.ok();
    let listed = get(&s, &alice, "listInvites", &[("group", &g)]).await.ok();
    assert_eq!(listed["invites"][0]["handle"], json!(frank.handle));
    assert_eq!(listed["invites"][0]["live"], true);
    let other = make(&s, &alice, json!({})).await;
    post(&s, &alice, "revokeInvite", json!({"group": other, "uri": inv["uri"]})).await.err(400, "InvalidRequest");
    post(&s, &alice, "revokeInvite", json!({"group": g, "uri": inv["uri"]})).await.ok();
    assert_eq!(get(&s, &frank, "listMyInvites", &[]).await.ok()["invites"], json!([]));
    post(&s, &frank, "join", json!({"group": g, "invite": inv["uri"]})).await.err(400, "InvalidInvite");
    let past = (chrono::Utc::now() - chrono::Duration::seconds(5)).to_rfc3339();
    post(&s, &alice, "invite", json!({"group": g, "invitee": frank.did, "expiresAt": past}))
        .await
        .err(400, "InvalidRequest");
}
