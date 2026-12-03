//! Join links, invites by email, email notices and the moderation history
//! export (`--groups`, src/groups/links.rs, src/xrpc/groups_links.rs): who
//! may make and revoke links, a link admitting whatever the join policy,
//! running out (expired, used up, revoked, its maker's rights taken away),
//! mail that doesn't tell whether an address has an account here, the
//! throttles, and turning notices off.
use std::sync::Arc;

use crate::common::*;
use vlpds::mail::SharedMailer;

/// A mailer that sends nothing: dev mode keeps each mail for getDevMail.
struct Quiet;

impl vlpds::xrpc::Mailer for Quiet {
    fn send(&self, _: &vlpds::xrpc::Mail) {}
}

async fn spawn() -> TestServer {
    TestServer::spawn_with(|c| {
        c.spaces = true;
        c.groups = true;
    })
    .await
}

/// With a mailer configured, as notices and invites by email need.
async fn spawn_mailing(rate_limits: bool) -> TestServer {
    TestServer::spawn_with(move |c| {
        c.spaces = true;
        c.groups = true;
        c.mailer = Some(SharedMailer(Arc::new(Quiet)));
        c.rate_limits_enabled = rate_limits;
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
    let mut body = json!({"handle": unique_name("grp"), "displayName": "Garden Club", "description": "We grow things"});
    body.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
    post(s, founder, "createGroup", body).await.ok()["did"].as_str().unwrap().to_string()
}

async fn group(s: &TestServer, a: &TestAccount, g: &str) -> J {
    get(s, a, "getGroup", &[("group", g)]).await.ok()
}

async fn link(s: &TestServer, a: &TestAccount, g: &str, extra: J) -> J {
    let mut body = json!({"group": g});
    body.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
    post(s, a, "createJoinLink", body).await.ok()
}

async fn peek(s: &TestServer, g: &str, code: &str) -> J {
    s.xrpc.get("vlpds.groups.getJoinLink", &[("group", g), ("code", code)], &Auth::None).await.ok()
}

async fn redeem(s: &TestServer, a: &TestAccount, g: &str, code: &str) -> Resp {
    post(s, a, "joinByLink", json!({"group": g, "code": code})).await
}

fn roles(g: &J) -> Vec<String> {
    let mut r: Vec<String> =
        g["member"]["roles"].as_array().unwrap().iter().map(|r| r.as_str().unwrap().to_string()).collect();
    r.sort();
    r
}

async fn confirm_email(s: &TestServer, a: &TestAccount) {
    let (tok, _, _) =
        mailed(s, &a.email, s.xrpc.post_empty("com.atproto.server.requestEmailConfirmation", &a.auth())).await;
    s.xrpc.post("com.atproto.server.confirmEmail", &json!({"email": a.email, "token": tok}), &a.auth()).await.ok();
}

/// Mail to `email` for `purpose`, oldest first.
async fn mail_for(s: &TestServer, email: &str, purpose: &str) -> Vec<J> {
    mails(s, email).await.into_iter().filter(|m| m["purpose"] == purpose).collect()
}

/// The join page link in a mail: (group, code).
fn join_link_in(mail: &J) -> (String, String) {
    let body = mail["body"].as_str().unwrap();
    let at = body.find("/groups/join/").unwrap_or_else(|| panic!("no join link in {body}"));
    let rest: String = body[at + "/groups/join/".len()..].chars().take_while(|c| !c.is_whitespace()).collect();
    let (g, code) = rest.rsplit_once('/').unwrap();
    (g.to_string(), code.to_string())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_link_joins_whatever_the_join_policy() {
    let s = spawn().await;
    let alice = s.create_account("glalice").await;
    let (bob, carol, dave) =
        (s.create_account("glbob").await, s.create_account("glcarol").await, s.create_account("gldave").await);
    let g = make(&s, &alice, json!({"joinPolicy": "invite", "publicRead": false})).await;
    // an invite-only group: asking is refused
    post(&s, &bob, "join", json!({"group": g})).await.err(400, "JoinClosed");

    let made = link(&s, &alice, &g, json!({"maxUses": 2})).await;
    let code = made["code"].as_str().unwrap().to_string();
    assert!(made["url"].as_str().unwrap().ends_with(&format!("/groups/join/{g}/{code}")), "{made}");
    assert_eq!(made["link"]["uses"], 0);
    assert_eq!(made["link"]["state"], "live");
    assert!(code.ends_with(made["link"]["hint"].as_str().unwrap()), "{made}");

    // the join page, signed out: a private group shows itself for a live code only
    let p = peek(&s, &g, &code).await;
    assert_eq!((p["state"].as_str(), p["group"]["displayName"].as_str()), (Some("live"), Some("Garden Club")), "{p}");
    assert_eq!(p["group"]["joinPolicy"], "invite");
    let wrong = peek(&s, &g, "aaaa-bbbb-cccc-dddd").await;
    assert_eq!(wrong["state"], "notFound");
    assert!(wrong["group"].get("displayName").is_none() && wrong["group"].get("description").is_none(), "{wrong}");
    assert_eq!(wrong["group"]["did"], g);
    // the code as typed: case, spaces and dashes don't matter
    let typed = code.to_ascii_uppercase().replace('-', " ");
    assert_eq!(peek(&s, &g, &typed).await["state"], "live");

    let joined = redeem(&s, &bob, &g, &code).await.ok();
    assert_eq!(joined["status"], "admitted", "{joined}");
    assert_eq!(roles(&group(&s, &bob, &g).await), ["member"]);
    redeem(&s, &carol, &g, &typed).await.ok();
    // spent
    redeem(&s, &dave, &g, &code).await.err(400, "JoinLinkUsedUp");
    let p = peek(&s, &g, &code).await;
    assert_eq!(p["state"], "usedUp");
    assert!(p["group"].get("displayName").is_none(), "a private group tells nothing for a spent code: {p}");
    // a member already in spends nothing and stays as they are
    assert_eq!(redeem(&s, &bob, &g, &code).await.ok()["status"], "admitted");

    let listed = get(&s, &alice, "listJoinLinks", &[("group", &g)]).await.ok();
    let l = &listed["links"][0];
    assert_eq!((l["uses"].as_u64(), l["maxUses"].as_u64(), l["state"].as_str()), (Some(2), Some(2), Some("usedUp")));
    assert_eq!(l["createdBy"], alice.did);
    assert_eq!(l["createdByHandle"], alice.handle);
    assert!(!listed.to_string().contains(&code), "the code is shown once: {listed}");

    // unknown and revoked codes
    redeem(&s, &dave, &g, "aaaa-bbbb-cccc-dddd").await.err(400, "JoinLinkNotFound");
    redeem(&s, &dave, &g, "not a code").await.err(400, "JoinLinkNotFound");
    let open = link(&s, &alice, &g, json!({})).await;
    let open_code = open["code"].as_str().unwrap();
    post(&s, &alice, "revokeJoinLink", json!({"group": g, "id": open["link"]["id"]})).await.ok();
    redeem(&s, &dave, &g, open_code).await.err(400, "JoinLinkNotFound");
    assert_eq!(peek(&s, &g, open_code).await["state"], "notFound");
    post(&s, &alice, "revokeJoinLink", json!({"group": g, "id": open["link"]["id"]}))
        .await
        .err(400, "JoinLinkNotFound");

    // a public group shows its about whatever the code
    let pubg = make(&s, &alice, json!({"joinPolicy": "approval"})).await;
    let p = peek(&s, &pubg, "aaaa-bbbb-cccc-dddd").await;
    assert_eq!((p["state"].as_str(), p["group"]["displayName"].as_str()), (Some("notFound"), Some("Garden Club")));
    // and a link skips its approval
    let c = link(&s, &alice, &pubg, json!({})).await["code"].as_str().unwrap().to_string();
    assert_eq!(redeem(&s, &dave, &pubg, &c).await.ok()["status"], "admitted");
    // not a group here
    s.xrpc
        .get("vlpds.groups.getJoinLink", &[("group", &bob.did), ("code", &c)], &Auth::None)
        .await
        .err(400, "GroupNotFound");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_link_grants_its_roles_and_lives_by_its_maker_s() {
    let s = spawn().await;
    let alice = s.create_account("gralice").await;
    let (bob, carol, dave, erin) = (
        s.create_account("grbob").await,
        s.create_account("grcarol").await,
        s.create_account("grdave").await,
        s.create_account("grerin").await,
    );
    let g = make(&s, &alice, json!({"joinPolicy": "approval"})).await;
    post(&s, &alice, "putRole", json!({"group": g, "id": "helper", "displayName": "Helper"})).await.ok();
    // a lead manages members but assigns only member and helper
    let lead = json!({"group": g, "id": "lead", "permissions": ["include:org.atgrp.authManageMembers"],
                      "canAssign": ["member", "helper"]});
    post(&s, &alice, "putRole", lead).await.ok();
    post(&s, &alice, "putMember", json!({"group": g, "member": bob.did, "roles": ["member", "lead"]})).await.ok();
    post(&s, &alice, "putMember", json!({"group": g, "member": carol.did})).await.ok();

    // a plain member may not make, list or revoke links
    post(&s, &carol, "createJoinLink", json!({"group": g})).await.err(403, "Forbidden");
    get(&s, &carol, "listJoinLinks", &[("group", &g)]).await.err(403, "Forbidden");
    post(&s, &carol, "revokeJoinLink", json!({"group": g, "id": "x"})).await.err(403, "Forbidden");
    // nor may someone outside
    post(&s, &dave, "createJoinLink", json!({"group": g})).await.err(403, "Forbidden");
    // a lead gives out only what they may assign
    post(&s, &bob, "createJoinLink", json!({"group": g, "roles": ["admin"]})).await.err(403, "NotAssignable");
    post(&s, &bob, "createJoinLink", json!({"group": g, "roles": ["nosuch"]})).await.err(400, "InvalidRequest");
    for bad in [
        json!({"maxUses": 0}),
        json!({"maxUses": 10_001}),
        json!({"expiresAt": "2020-01-01T00:00:00Z"}),
        json!({"expiresAt": "soon"}),
    ] {
        let mut body = json!({"group": g});
        body.as_object_mut().unwrap().extend(bad.as_object().unwrap().clone());
        post(&s, &bob, "createJoinLink", body).await.err(400, "InvalidRequest");
    }
    let code = link(&s, &bob, &g, json!({"roles": ["helper"]})).await["code"].as_str().unwrap().to_string();
    assert_eq!(peek(&s, &g, &code).await["roles"], json!(["helper"]));
    redeem(&s, &dave, &g, &code).await.ok();
    assert_eq!(roles(&group(&s, &dave, &g).await), ["helper", "member"], "the default roles and the link's");

    // bob loses the lead role: his links stop working
    post(&s, &alice, "putMember", json!({"group": g, "member": bob.did, "roles": ["member"]})).await.ok();
    assert_eq!(peek(&s, &g, &code).await["state"], "notFound");
    redeem(&s, &erin, &g, &code).await.err(400, "JoinLinkNotFound");
    // alice still lists and revokes them
    let listed = get(&s, &alice, "listJoinLinks", &[("group", &g)]).await.ok();
    let id = listed["links"][0]["id"].clone();
    post(&s, &alice, "revokeJoinLink", json!({"group": g, "id": id})).await.ok();
    assert_eq!(get(&s, &alice, "listJoinLinks", &[("group", &g)]).await.ok()["links"], json!([]));

    // an expired link
    let soon = (chrono::Utc::now() + chrono::Duration::milliseconds(1500)).to_rfc3339();
    let code = link(&s, &alice, &g, json!({"expiresAt": soon})).await["code"].as_str().unwrap().to_string();
    assert_eq!(peek(&s, &g, &code).await["state"], "live");
    tokio::time::sleep(std::time::Duration::from_millis(1700)).await;
    assert_eq!(peek(&s, &g, &code).await["state"], "expired");
    redeem(&s, &erin, &g, &code).await.err(400, "JoinLinkExpired");

    // signed out, or as an app password: no joining
    let c = link(&s, &alice, &g, json!({})).await["code"].as_str().unwrap().to_string();
    s.xrpc.post("vlpds.groups.joinByLink", &json!({"group": g, "code": c}), &Auth::None).await.err_status(401);
    // a DID that isn't a group here
    redeem(&s, &erin, &alice.did, &c).await.err(400, "GroupNotFound");

    // deleting the group sweeps its links
    let rows =
        || async { vlpds::xrpc::internal::scan_private_anywhere(&s.app, &g, "grplink/").await.ok().unwrap().len() };
    assert!(rows().await > 0);
    s.xrpc.post("com.atproto.admin.deleteAccount", &json!({"did": g}), &Auth::Admin).await.ok();
    assert_eq!(rows().await, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn links_are_off_without_groups() {
    let s = TestServer::spawn_with(|c| c.spaces = true).await;
    let r = s.xrpc.get("vlpds.groups.getJoinLink", &[("group", "did:plc:x"), ("code", "x")], &Auth::None).await;
    assert!(r.status >= 400 && r.status != 500, "{}", r.text());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_invite_by_email_tells_nothing_about_the_address() {
    let s = spawn_mailing(false).await;
    let alice = s.create_account("gealice").await;
    let (bob, carol, dave) =
        (s.create_account("gebob").await, s.create_account("gecarol").await, s.create_account("gedave").await);
    let g = make(&s, &alice, json!({"joinPolicy": "invite"})).await;
    assert_eq!(group(&s, &alice, &g).await["mail"], true);

    // bob has an account here; nobody has stranger@example.com
    let stranger = format!("{}@example.com", unique_name("stranger"));
    let mut answers = Vec::new();
    for to in [&bob.email, &stranger] {
        let body = json!({"group": g, "email": to, "message": "come grow things"});
        answers.push(post(&s, &alice, "inviteByEmail", body).await.ok());
    }
    let keys = |j: &J| j.as_object().unwrap().keys().cloned().collect::<Vec<_>>();
    assert_eq!(keys(&answers[0]), keys(&answers[1]));
    assert_eq!(answers[1]["email"], stranger.as_str());
    let (to_bob, to_stranger) =
        (mail_for(&s, &bob.email, "group_invite").await, mail_for(&s, &stranger, "group_invite").await);
    assert_eq!((to_bob.len(), to_stranger.len()), (1, 1));
    let (_, bob_code) = join_link_in(&to_bob[0]);
    let (_, stranger_code) = join_link_in(&to_stranger[0]);
    // the same mail but for its code: nothing says whether the address has an account here
    assert_eq!(to_bob[0]["subject"], to_stranger[0]["subject"]);
    assert_eq!(
        to_bob[0]["body"].as_str().unwrap().replace(&bob_code, "CODE"),
        to_stranger[0]["body"].as_str().unwrap().replace(&stranger_code, "CODE")
    );
    assert!(to_bob[0].get("did").is_none_or(|d| d.is_null()), "not filed under bob's account: {}", to_bob[0]);
    let text = to_bob[0]["body"].as_str().unwrap();
    assert!(text.contains(&format!("@{}", alice.handle)) && text.contains("Garden Club"), "{text}");
    assert!(text.contains("come grow things"), "{text}");

    // the link joins whoever redeems it signed in, once: here carol
    let (lg, code) = join_link_in(&to_stranger[0]);
    assert_eq!(lg, g);
    let p = peek(&s, &g, &code).await;
    assert_eq!((p["state"].as_str(), p["single"].as_bool()), (Some("live"), Some(true)));
    redeem(&s, &carol, &g, &code).await.ok();
    redeem(&s, &dave, &g, &code).await.err(400, "JoinLinkUsedUp");
    let listed = get(&s, &alice, "listJoinLinks", &[("group", &g)]).await.ok();
    let emails: Vec<&str> = listed["links"].as_array().unwrap().iter().filter_map(|l| l["email"].as_str()).collect();
    assert!(emails.contains(&stranger.as_str()) && emails.contains(&bob.email.as_str()), "{listed}");

    // refusals: not an address, no rights, and no mailer
    post(&s, &alice, "inviteByEmail", json!({"group": g, "email": "nope"})).await.err(400, "InvalidEmail");
    post(&s, &carol, "inviteByEmail", json!({"group": g, "email": stranger})).await.err(403, "Forbidden");
    let quiet = spawn().await;
    let erin = quiet.create_account("geerin").await;
    let g2 = make(&quiet, &erin, json!({})).await;
    assert_eq!(group(&quiet, &erin, &g2).await["mail"], false);
    post(&quiet, &erin, "inviteByEmail", json!({"group": g2, "email": stranger})).await.err(400, "InvalidRequest");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn invites_by_email_spend_the_inviter_s_bucket_and_the_mail_budgets() {
    let s = spawn_mailing(true).await;
    let alice = s.create_account("gbalice").await;
    let g = make(&s, &alice, json!({})).await;
    let base = unique_name("many");
    for i in 0..20 {
        let body = json!({"group": g, "email": format!("{base}{i}@example.com")});
        post(&s, &alice, "inviteByEmail", body).await.ok();
    }
    let r = post(&s, &alice, "inviteByEmail", json!({"group": g, "email": format!("{base}x@example.com")})).await;
    r.err(429, "RateLimitExceeded");
    assert!(mail_for(&s, &format!("{base}x@example.com"), "group_invite").await.is_empty());

    // one address gets at most mail-recipient-hour's 10 an hour, whoever invites
    let s = spawn_mailing(true).await;
    let to = format!("{}@example.com", unique_name("popular"));
    let mut refused = 0;
    for i in 0..11 {
        let a = s.create_account(&format!("gbinv{i}")).await;
        let g = make(&s, &a, json!({})).await;
        let r = post(&s, &a, "inviteByEmail", json!({"group": g, "email": to})).await;
        if r.status == 429 {
            refused += 1;
        } else {
            r.ok();
        }
    }
    assert_eq!(refused, 1);
    assert_eq!(mail_for(&s, &to, "group_invite").await.len(), 10);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn join_requests_mail_those_who_answer_them_once_an_hour() {
    let s = spawn_mailing(false).await;
    let alice = s.create_account("gnalice").await;
    let (erin, frank, bob, carol, dave) = (
        s.create_account("gnerin").await,
        s.create_account("gnfrank").await,
        s.create_account("gnbob").await,
        s.create_account("gncarol").await,
        s.create_account("gndave").await,
    );
    confirm_email(&s, &alice).await;
    confirm_email(&s, &frank).await;
    let g = make(&s, &alice, json!({"joinPolicy": "approval"})).await;
    // erin is an admin with no confirmed email; frank a plain member with one
    post(&s, &alice, "putMember", json!({"group": g, "member": erin.did, "roles": ["member", "admin"]})).await.ok();
    post(&s, &alice, "putMember", json!({"group": g, "member": frank.did})).await.ok();
    let mine = group(&s, &alice, &g).await;
    assert_eq!(mine["notices"], json!({"joinRequests": true, "reports": true}), "{mine}");
    assert_eq!(mine["can"]["moderate"], true);
    assert_eq!(group(&s, &frank, &g).await["notices"], json!({}), "a plain member answers neither");

    assert_eq!(post(&s, &bob, "join", json!({"group": g})).await.ok()["status"], "pending");
    let sent = mail_for(&s, &alice.email, "group_notice").await;
    assert_eq!(sent.len(), 1, "{sent:?}");
    let text = sent[0]["body"].as_str().unwrap();
    assert!(text.contains(&format!("@{} asked to join.", bob.handle)) && text.contains("Garden Club"), "{text}");
    assert!(text.contains(&format!("/account/groups/{}", g.replace(':', "%3A"))), "{text}");
    assert_eq!(sent[0]["did"], alice.did);
    assert!(mail_for(&s, &erin.email, "group_notice").await.is_empty(), "no confirmed email");
    assert!(mail_for(&s, &frank.email, "group_notice").await.is_empty(), "doesn't answer requests");

    // asking again is no new request; a second one inside the hour isn't mailed
    post(&s, &bob, "join", json!({"group": g})).await.ok();
    post(&s, &carol, "join", json!({"group": g})).await.ok();
    assert_eq!(mail_for(&s, &alice.email, "group_notice").await.len(), 1);
    // an hour on, the next one is
    let row = format!("grpnotice/{}", alice.did);
    let stored: J = serde_json::from_slice(&s.app.get_private(&g, &row).await.ok().unwrap().unwrap()).unwrap();
    let aged = json!({"sent": {"joinRequests": stored["sent"]["joinRequests"].as_i64().unwrap() - 3_600_001}});
    let m = vlsync_store::segment::Mutation {
        key: vlpds::state::private_key(&g, &row).into(),
        val: Some(serde_json::to_vec(&aged).unwrap().into()),
    };
    assert!(s.app.put_private(&g, vec![m]).await.is_ok());
    post(&s, &dave, "join", json!({"group": g})).await.ok();
    let sent = mail_for(&s, &alice.email, "group_notice").await;
    assert_eq!(sent.len(), 2);

    // the mail's link turns them off for this group, for this member
    let body = sent[1]["body"].as_str().unwrap();
    let at = body.find("/groups/notices?").unwrap();
    let query: String = body[at + "/groups/notices?".len()..].chars().take_while(|c| !c.is_whitespace()).collect();
    let mut q: std::collections::BTreeMap<String, String> = query
        .split('&')
        .map(|kv| {
            let (k, v) = kv.split_once('=').unwrap();
            (k.to_string(), v.replace("%3A", ":"))
        })
        .collect();
    assert_eq!(
        (q["group"].as_str(), q["member"].as_str(), q["kind"].as_str()),
        (g.as_str(), alice.did.as_str(), "joinRequests")
    );
    let forged = json!({"group": g, "member": erin.did, "kind": "joinRequests", "sig": q["sig"]});
    s.xrpc.post("vlpds.groups.turnOffNotices", &forged, &Auth::None).await.err(400, "InvalidToken");
    let off = s.xrpc.post("vlpds.groups.turnOffNotices", &serde_json::to_value(&q).unwrap(), &Auth::None).await.ok();
    assert_eq!(off["group"]["displayName"], "Garden Club");
    assert_eq!(group(&s, &alice, &g).await["notices"], json!({"joinRequests": false, "reports": true}));
    q.insert("kind".into(), "everything".into());
    s.xrpc
        .post("vlpds.groups.turnOffNotices", &serde_json::to_value(&q).unwrap(), &Auth::None)
        .await
        .err(400, "InvalidRequest");

    // off: nothing, even after the hour; on again from the group's page
    let gone = json!({"off": ["joinRequests"]});
    let m = vlsync_store::segment::Mutation {
        key: vlpds::state::private_key(&g, &row).into(),
        val: Some(serde_json::to_vec(&gone).unwrap().into()),
    };
    assert!(s.app.put_private(&g, vec![m]).await.is_ok());
    let ida = s.create_account("gnida").await;
    post(&s, &ida, "join", json!({"group": g})).await.ok();
    assert_eq!(mail_for(&s, &alice.email, "group_notice").await.len(), 2);
    let on = post(&s, &alice, "setNotices", json!({"group": g, "joinRequests": true})).await.ok();
    assert_eq!(on["notices"]["joinRequests"], true);
    let jo = s.create_account("gnjo").await;
    post(&s, &jo, "join", json!({"group": g})).await.ok();
    assert_eq!(mail_for(&s, &alice.email, "group_notice").await.len(), 3);
    // not a member: no notices to set
    post(&s, &bob, "setNotices", json!({"group": g, "joinRequests": false})).await.err(400, "NotAMember");

    // without a mailer, nothing is mailed
    let quiet = spawn().await;
    let (kim, lee) = (quiet.create_account("gnkim").await, quiet.create_account("gnlee").await);
    confirm_email(&quiet, &kim).await;
    let g2 = make(&quiet, &kim, json!({"joinPolicy": "approval"})).await;
    post(&quiet, &lee, "join", json!({"group": g2})).await.ok();
    assert!(mail_for(&quiet, &kim.email, "group_notice").await.is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reports_mail_moderators_and_moderators_export_the_history() {
    let s = spawn_mailing(false).await;
    let alice = s.create_account("gmalice").await;
    let (bob, carol) = (s.create_account("gmbob").await, s.create_account("gmcarol").await);
    confirm_email(&s, &alice).await;
    let g = make(&s, &alice, json!({"joinPolicy": "open"})).await;
    post(&s, &bob, "join", json!({"group": g})).await.ok();
    post(&s, &carol, "join", json!({"group": g})).await.ok();
    // an open group: joining asks nobody
    assert!(mail_for(&s, &alice.email, "group_notice").await.is_empty());

    let me = format!("{}#atgrp", s.pds_did().await);
    let report = |who: &TestAccount, reason: &str| {
        let body =
            json!({"group": g, "subject": carol.did, "reasonType": format!("org.atgrp.mod.defs#reason{reason}")});
        let rb = s.xrpc.http.post(format!("{}/xrpc/org.atgrp.mod.submitReport", s.url)).bearer_auth(&who.access);
        s.xrpc.send(rb.header("atproto-proxy", &me).json(&body))
    };
    report(&bob, "Rude").await.ok();
    let sent = mail_for(&s, &alice.email, "group_notice").await;
    assert_eq!(sent.len(), 1);
    let text = sent[0]["body"].as_str().unwrap();
    assert!(text.contains("A report about an account is waiting in the moderation queue (reason: rude)."), "{text}");
    assert!(!text.contains(&bob.handle) && !text.contains(&bob.did), "the reporter isn't named: {text}");
    assert!(text.contains("kind=reports"), "{text}");
    report(&bob, "Spam").await.ok();
    assert_eq!(mail_for(&s, &alice.email, "group_notice").await.len(), 1, "once an hour");
    // the two kinds are throttled apart
    post(&s, &alice, "updateGroup", json!({"group": g, "joinPolicy": "approval"})).await.ok();
    let dave = s.create_account("gmdave").await;
    post(&s, &dave, "join", json!({"group": g})).await.ok();
    assert_eq!(mail_for(&s, &alice.email, "group_notice").await.len(), 2);

    // the export: every event, oldest first, naming who acted
    let r = get(&s, &alice, "exportModeration", &[("group", &g)]).await;
    assert_eq!(r.status, 200, "{}", r.text());
    let ct = r.headers.get("content-type").unwrap().to_str().unwrap();
    assert!(ct.starts_with("application/jsonl"), "{ct}");
    assert!(r.headers.get("content-disposition").unwrap().to_str().unwrap().contains(".jsonl"));
    let lines: Vec<J> = r.text().lines().map(|l| serde_json::from_str(l).unwrap()).collect();
    assert_eq!(lines.len(), 2, "{}", r.text());
    assert_eq!(lines[0]["event"]["reasonType"], "org.atgrp.mod.defs#reasonRude");
    assert_eq!(lines[1]["event"]["reasonType"], "org.atgrp.mod.defs#reasonSpam");
    for l in &lines {
        assert_eq!(
            (l["subject"].as_str(), l["createdBy"].as_str()),
            (Some(carol.did.as_str()), Some(bob.did.as_str()))
        );
        assert_eq!(l["event"]["$type"], "org.atgrp.mod.defs#reportEvent");
    }
    assert!(lines[0]["eventId"].as_str() < lines[1]["eventId"].as_str());
    // a member whose roles don't query the queue, and someone outside
    get(&s, &bob, "exportModeration", &[("group", &g)]).await.err(403, "Forbidden");
    get(&s, &dave, "exportModeration", &[("group", &g)]).await.err(403, "Forbidden");
    s.xrpc.get("vlpds.groups.exportModeration", &[("group", &g)], &Auth::None).await.err_status(401);
}
