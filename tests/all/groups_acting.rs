//! Atmosphere Groups (`--groups`): signing an app in as a group over OAuth,
//! and what a member does as the group, as far as their roles allow
//! (vivarium groups.test.ts "acting as the group", "roles", "policies",
//! "OAuth").
use crate::common::spaces::{space_uri, Holder, SpaceClient};
use crate::common::*;
use crate::oauth::{
    self, client_assertion, client_key, confidential_metadata, csrf_of, exchange, location_params, pkce, refresh,
    serve_metadata, tokens, Browser, DpopKey, Flow, Srv, JWT_BEARER, PASSWORD,
};

/// What every app asks for here: everything a group may hold, and the
/// whole-repo transition scope. A member gets only what their roles hold.
const ALL: &str = "atproto transition:generic repo:* space:*?collection=*&action=read&action=create&action=update&action=delete&manage=create&manage=update&manage=delete";
const MEMBERS: &str = "org.atgrp.members";
const META: &str = "org.atgrp.meta";
const FORUM: &str = "com.example.forum";

async fn spawn_groups() -> TestServer {
    TestServer::spawn_with(|c| {
        c.spaces = true;
        c.groups = true;
    })
    .await
}

fn now() -> String {
    chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
}

fn srv(s: &TestServer) -> Srv {
    Srv {
        app: s.app.clone(),
        base: s.url.clone(),
        http: reqwest::Client::builder().redirect(reqwest::redirect::Policy::none()).build().unwrap(),
    }
}

/// A person on `s` (password [`PASSWORD`]) with a plain session of their own.
async fn person(s: &TestServer, name: &str) -> SpaceClient {
    SpaceClient::new(s, name, "atproto").await
}

struct Group {
    did: String,
    handle: String,
}

impl Group {
    fn meta(&self) -> String {
        space_uri(&self.did, META, "self")
    }
    fn members(&self) -> String {
        space_uri(&self.did, MEMBERS, "self")
    }
}

async fn create_group(s: &TestServer, founder: &str) -> Group {
    let handle = format!("{}.{HANDLE_DOMAIN}", unique_name("grp"));
    let body = json!({"handle": handle, "founder": founder, "displayName": "Garden"});
    let g = s.xrpc.post("vlpds.admin.createGroup", &body, &Auth::Admin).await.ok();
    Group { did: g["did"].as_str().unwrap().into(), handle: g["handle"].as_str().unwrap().into() }
}

/// A session as the group for `who`: the result of the whole OAuth flow.
struct Signed {
    client: SpaceClient,
    consent: String,
    token: J,
}

/// `who` signs a loopback app asking `scope` in as `group` (login_hint),
/// on a fresh browser.
async fn sign_in_as(s: &TestServer, who: &SpaceClient, group: &Group, scope: &str) -> Signed {
    let sv = srv(s);
    let key = DpopKey::new();
    let (consent, token) = {
        let f = Flow::loopback(scope, &key).with("login_hint", &group.handle);
        let p = pkce();
        let ru = f.request_uri(&sv, &p, "s").await;
        let mut b = Browser::default();
        let (st, _, html) = b.authorize(&sv, &f, &ru).await;
        assert_eq!(st, 200, "{html}");
        assert!(html.contains("name=\"password\""), "{html}");
        // the group has no password: its own handle is not filled in
        assert!(!html.contains(&format!("value=\"{}\"", group.handle)), "{html}");
        let (st, _, html) = b.sign_in(&sv, &ru, &csrf_of(&html), &who.handle, PASSWORD).await;
        assert_eq!(st, 200, "{html}");
        assert!(html.contains("acting for the group"), "{html}");
        let consent = html.clone();
        let (st, h, body) = b
            .post(
                &sv,
                "/oauth/authorize/consent",
                &[("request_uri", &ru), ("csrf", &csrf_of(&html)), ("did", &group.did), ("action", "allow")],
            )
            .await;
        assert_eq!(st, 303, "{body}");
        let code = location_params(&h).1["code"].clone();
        let r = exchange(&sv, &f, &code, &p, &[]).await;
        assert_eq!(r.status, 200, "{}", r.body);
        (consent, r.body)
    };
    let client = SpaceClient {
        srv: sv,
        did: group.did.clone(),
        handle: group.handle.clone(),
        session_jwt: String::new(),
        key,
        access: token["access_token"].as_str().unwrap().into(),
        scope: token["scope"].as_str().unwrap().into(),
        holder: Holder::new(),
    };
    Signed { client, consent, token }
}

async fn as_member(s: &TestServer, who: &SpaceClient, group: &Group) -> SpaceClient {
    sign_in_as(s, who, group, ALL).await.client
}

fn policy(grants: J, extra: J) -> J {
    let mut p = json!({"$type": "org.atgrp.policy", "grants": grants});
    for (k, v) in extra.as_object().unwrap() {
        p[k] = v.clone();
    }
    p
}

async fn create_forum(c: &SpaceClient, p: J, skey: &str) -> Resp {
    c.post("com.atproto.space.createSpace", json!({"spaceType": FORUM, "skey": skey, "policy": p})).await
}

async fn role(c: &SpaceClient, g: &Group, rkey: &str, record: J) -> Resp {
    c.put_record(&g.members(), "org.atgrp.role", rkey, record).await
}

async fn membership(c: &SpaceClient, g: &Group, who: &str, roles: &[&str]) -> Resp {
    c.put_record(&g.members(), "org.atgrp.membership", who, json!({"roles": roles, "createdAt": now()})).await
}

async fn about(c: &SpaceClient, g: &Group, name: &str) -> Resp {
    c.put_record(&g.meta(), "org.atgrp.about", "self", json!({"displayName": name})).await
}

/// The group's own records of `collection` in `space`, read through the
/// app's store (`(rkey, value)`).
async fn listed(s: &TestServer, c: &SpaceClient, space: &str, collection: &str) -> Vec<(String, J)> {
    let _ = s;
    let r =
        c.get("com.atproto.space.listRecords", &[("space", space), ("repo", &c.did), ("collection", collection)]).await;
    r.ok()["records"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| (r["rkey"].as_str().unwrap().to_string(), r["value"].clone()))
        .collect()
}

// --- signing in ---

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_signs_an_app_in_as_the_group() {
    let s = spawn_groups().await;
    let alice = person(&s, "alice").await;
    let g = create_group(&s, &alice.did).await;

    let signed = sign_in_as(&s, &alice, &g, ALL).await;
    // the founder (admin) holds the whole repo: nothing withheld
    assert!(!signed.consent.contains("Not granted"), "{}", signed.consent);
    assert!(signed.consent.contains(&alice.handle) && signed.consent.contains(&g.handle));
    assert_eq!(signed.token["sub"], json!(g.did));
    assert_eq!(signed.token["member"], json!(alice.did));
    let c = signed.client;

    // the session is the group's
    let r = c.get("com.atproto.server.getSession", &[]).await.ok();
    assert_eq!(r["did"], json!(g.did));
    about(&c, &g, "Mine").await.ok();
    let rec = json!({"$type": "app.bsky.feed.post", "text": "hello", "createdAt": now()});
    let body = json!({"repo": g.did, "collection": "app.bsky.feed.post", "record": rec});
    c.post("com.atproto.repo.createRecord", body).await.ok();
    // and never its member's
    let body = json!({"repo": alice.did, "collection": "app.bsky.feed.post", "record": rec});
    assert!(!c.post("com.atproto.repo.createRecord", body).await.is_ok());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_chooser_lists_the_groups_of_the_signed_in_account() {
    let s = spawn_groups().await;
    let alice = person(&s, "alice").await;
    let g = create_group(&s, &alice.did).await;
    // the founder's membership is indexed when the group is made
    let sv = srv(&s);
    let key = DpopKey::new();
    let f = Flow::loopback("atproto", &key);
    let p = pkce();
    let ru = f.request_uri(&sv, &p, "s").await;
    let mut b = Browser::default();
    let (_, _, html) = b.authorize(&sv, &f, &ru).await;
    let csrf = csrf_of(&html);
    let (st, _, html) = b.sign_in(&sv, &ru, &csrf, &alice.handle, PASSWORD).await;
    assert_eq!(st, 200, "{html}");
    assert!(html.contains("Continue as") && html.contains(&g.handle), "{}", text(&html));
    assert!(html.contains("A group you&#39;re a member of"), "{}", text(&html));
    let (st, _, html) =
        b.post(&sv, "/oauth/authorize/act-as", &[("request_uri", &ru), ("csrf", &csrf), ("did", &g.did)]).await;
    assert_eq!(st, 200, "{html}");
    assert!(html.contains("acting for the group"), "{html}");
    let (st, h, _) = b
        .post(
            &sv,
            "/oauth/authorize/consent",
            &[("request_uri", &ru), ("csrf", &csrf_of(&html)), ("did", &g.did), ("action", "allow")],
        )
        .await;
    assert_eq!(st, 303);
    let r = exchange(&sv, &f, &location_params(&h).1["code"], &p, &[]).await;
    assert_eq!(r.body["sub"], json!(g.did), "{}", r.body);
    assert_eq!(r.body["member"], json!(alice.did));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_non_member_cannot_sign_in_as_the_group() {
    let s = spawn_groups().await;
    let alice = person(&s, "alice").await;
    let dave = person(&s, "dave").await;
    let g = create_group(&s, &alice.did).await;
    let sv = srv(&s);
    let key = DpopKey::new();
    let f = Flow::loopback("atproto", &key).with("login_hint", &g.handle);
    let ru = f.request_uri(&sv, &pkce(), "s").await;
    let mut b = Browser::default();
    let (_, _, html) = b.authorize(&sv, &f, &ru).await;
    let csrf = csrf_of(&html);
    // the hint names a group dave isn't in: refused, not dave's own token
    let (st, _, html) = b.sign_in(&sv, &ru, &csrf, &dave.handle, PASSWORD).await;
    assert_eq!(st, 403, "{}", text(&html));
    assert!(html.contains("aren&#39;t a member"), "{}", text(&html));
    // nor by choosing it
    let (st, _, html) =
        b.post(&sv, "/oauth/authorize/act-as", &[("request_uri", &ru), ("csrf", &csrf), ("did", &g.did)]).await;
    assert!(!html.contains("acting for the group"), "{st} {html}");
    // nor by posting the consent for it
    let (st, _, html) = b
        .post(
            &sv,
            "/oauth/authorize/consent",
            &[("request_uri", &ru), ("csrf", &csrf), ("did", &g.did), ("action", "allow")],
        )
        .await;
    assert_ne!(st, 303, "{html}");
}

/// T37: the consent screen and the token carry only what the member's roles
/// hold; the rest is shown as not granted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_plain_member_gets_only_what_their_roles_hold() {
    let s = spawn_groups().await;
    let alice = person(&s, "alice").await;
    let bob = person(&s, "bob").await;
    let g = create_group(&s, &alice.did).await;
    let boss = as_member(&s, &alice, &g).await;
    membership(&boss, &g, &bob.did, &["member"]).await.ok();

    let signed = sign_in_as(&s, &bob, &g, ALL).await;
    assert!(signed.consent.contains("Not granted"), "{}", signed.consent);
    assert!(signed.consent.contains("repo:*") && signed.consent.contains("transition:generic"));
    let scope = signed.token["scope"].as_str().unwrap();
    assert!(!scope.contains("repo:") && !scope.contains("transition:generic"), "{scope}");
    let c = signed.client;
    // a member without permissions may do nothing as the group
    about(&c, &g, "Mine").await.err_status(403);
    role(&c, &g, "admin", json!({"permissions": ["repo:*"], "canAssign": ["*"]})).await.err_status(403);
    let rec = json!({"$type": "app.bsky.feed.post", "text": "hi", "createdAt": now()});
    c.post("com.atproto.repo.createRecord", json!({"repo": g.did, "collection": "app.bsky.feed.post", "record": rec}))
        .await
        .err_status(403);
    create_forum(&c, policy(json!([]), json!({})), "x").await.err_status(403);
}

/// Remembered consent is the member's: another member of the group signing
/// the same app in is asked again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn remembered_consent_does_not_pass_between_members() {
    let s = spawn_groups().await;
    let alice = person(&s, "alice").await;
    let bob = person(&s, "bob").await;
    let g = create_group(&s, &alice.did).await;
    let boss = as_member(&s, &alice, &g).await;
    membership(&boss, &g, &bob.did, &["admin", "member"]).await.ok();
    let sv = srv(&s);

    let (client_sk, jwk) = client_key();
    let redirect = "https://app.example.com/callback";
    let client_id = serve_metadata(|id| confidential_metadata(id, redirect, &jwk)).await;
    let assertion = || client_assertion(&client_sk, &client_id, &s.url);
    let key = DpopKey::new();
    let flow = |extra: &[(&str, &str)]| {
        let mut f = Flow::new(&client_id, redirect, "atproto transition:generic", &key)
            .with("client_assertion_type", JWT_BEARER)
            .with("client_assertion", &assertion())
            .with("login_hint", &g.handle);
        for (k, v) in extra {
            f = f.with(k, v);
        }
        f
    };
    // alice approves the app for the group on her browser
    let mut ab = Browser::default();
    let f = flow(&[]);
    let ru = f.request_uri(&sv, &pkce(), "a").await;
    let (_, _, html) = ab.authorize(&sv, &f, &ru).await;
    let (st, _, html) = ab.sign_in(&sv, &ru, &csrf_of(&html), &alice.handle, PASSWORD).await;
    assert_eq!(st, 200, "{html}");
    let csrf = csrf_of(&html);
    let (st, _, _) = ab
        .post(
            &sv,
            "/oauth/authorize/consent",
            &[("request_uri", &ru), ("csrf", &csrf), ("did", &g.did), ("action", "allow")],
        )
        .await;
    assert_eq!(st, 303);
    // remembered for her: prompt=none issues a code
    let f = flow(&[("prompt", "none")]);
    let ru = f.request_uri(&sv, &pkce(), "a2").await;
    let (st, h, _) = ab.authorize(&sv, &f, &ru).await;
    assert_eq!(st, 303);
    assert!(location_params(&h).1.contains_key("code"), "{h:?}");

    // bob, signed in on his own browser: asked again
    let mut bb = Browser::default();
    let f = flow(&[]);
    let ru = f.request_uri(&sv, &pkce(), "b").await;
    let (_, _, html) = bb.authorize(&sv, &f, &ru).await;
    let (st, _, html) = bb.sign_in(&sv, &ru, &csrf_of(&html), &bob.handle, PASSWORD).await;
    assert_eq!(st, 200);
    assert!(html.contains("acting for the group") && html.contains("Authorize access"), "{html}");
    let f = flow(&[("prompt", "none")]);
    let ru = f.request_uri(&sv, &pkce(), "b2").await;
    let (st, h, _) = bb.authorize(&sv, &f, &ru).await;
    assert_eq!(st, 303);
    assert_eq!(location_params(&h).1["error"], "consent_required");
}

/// A session narrows as its member's roles do, at once; a refresh after the
/// member is put out ends it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn roles_narrow_a_session_at_once_and_removal_ends_it() {
    let s = spawn_groups().await;
    let alice = person(&s, "alice").await;
    let bob = person(&s, "bob").await;
    let g = create_group(&s, &alice.did).await;
    let boss = as_member(&s, &alice, &g).await;
    membership(&boss, &g, &bob.did, &["admin", "member"]).await.ok();

    let sv = srv(&s);
    let key = DpopKey::new();
    let f = Flow::loopback(ALL, &key).with("login_hint", &g.handle);
    let p = pkce();
    let ru = f.request_uri(&sv, &p, "s").await;
    let mut b = Browser::default();
    let (_, _, html) = b.authorize(&sv, &f, &ru).await;
    let (_, _, html) = b.sign_in(&sv, &ru, &csrf_of(&html), &bob.handle, PASSWORD).await;
    let (_, h, _) = b
        .post(
            &sv,
            "/oauth/authorize/consent",
            &[("request_uri", &ru), ("csrf", &csrf_of(&html)), ("did", &g.did), ("action", "allow")],
        )
        .await;
    let t = tokens(&exchange(&sv, &f, &location_params(&h).1["code"], &p, &[]).await);
    let mut access = t.access.clone();
    let put_about = |access: String, name: &'static str| {
        let body = json!({"space": g.meta(), "repo": g.did, "collection": "org.atgrp.about", "rkey": "self", "record": {"displayName": name}});
        let (sv, key) = (&sv, &key);
        async move { oauth::xrpc_dpop(sv, key, &access, "POST", "com.atproto.space.putRecord", Some(body)).await }
    };
    assert_eq!(put_about(access.clone(), "One").await.status, 200);
    membership(&boss, &g, &bob.did, &["member"]).await.ok();
    let r = put_about(access.clone(), "Two").await;
    assert_eq!((r.status, r.body["error"].as_str()), (403, Some("Forbidden")), "{}", r.body);
    assert_eq!(r.body["message"], "Your roles in the group do not allow this operation");
    membership(&boss, &g, &bob.did, &["admin", "member"]).await.ok();
    assert_eq!(put_about(access.clone(), "Three").await.status, 200);
    // still a member: the session refreshes
    let r = refresh(&sv, &f, t.refresh.as_deref().unwrap(), &[]).await;
    assert_eq!(r.status, 200, "{}", r.body);
    let rt = r.body["refresh_token"].as_str().unwrap().to_string();
    access = r.body["access_token"].as_str().unwrap().to_string();
    assert_eq!(put_about(access.clone(), "Three").await.status, 200);
    boss.delete_record(&g.members(), "org.atgrp.membership", &bob.did).await.ok();
    // put out: the follow-up ends the session (groups_sessions.rs)
    let r = put_about(access.clone(), "Four").await;
    assert_eq!((r.status, r.body["error"].as_str()), (401, Some("invalid_token")), "{}", r.body);
    // put out: the refresh ends the session
    let r = refresh(&sv, &f, &rt, &[]).await;
    assert_eq!(r.body["error"], "invalid_grant", "{}", r.body);
}

/// A group's session is never full access, whatever it was granted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_group_session_is_never_full_access() {
    let s = spawn_groups().await;
    let alice = person(&s, "alice").await;
    let g = create_group(&s, &alice.did).await;
    let c = as_member(&s, &alice, &g).await;

    let refused = [
        c.post("com.atproto.server.createAppPassword", json!({"name": "x"})).await,
        c.post("vlpds.server.setupTotp", json!({})).await,
        c.post("com.atproto.server.updateEmail", json!({"email": "g@example.com"})).await,
        c.post("com.atproto.server.requestAccountDelete", json!({})).await,
        c.post("com.atproto.server.deleteAccount", json!({"did": g.did, "password": "x", "token": "x"})).await,
        // (a service auth token as the group is the whole repo's, which an
        // admin has: groups_sessions.rs)
        c.get(
            "com.atproto.server.getServiceAuth",
            &[("aud", "did:web:example.com"), ("lxm", "com.atproto.server.createAppPassword")],
        )
        .await,
        c.get("app.bsky.actor.getPreferences", &[]).await,
        c.get("app.bsky.feed.getTimeline", &[]).await,
    ];
    for (i, r) in refused.iter().enumerate() {
        assert!(matches!(r.status, 400 | 401 | 403), "#{i}: {} {}", r.status, r.json);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_group_token_without_a_member_is_no_token() {
    let s = spawn_groups().await;
    let alice = person(&s, "alice").await;
    let g = create_group(&s, &alice.did).await;
    let c = as_member(&s, &alice, &g).await;
    // drop the member from the stored session: the token stops working
    let app = s.app.clone();
    let sessions = vlpds::oauth::store::list_sessions(&app, &g.did).await.unwrap();
    assert_eq!(sessions.len(), 1);
    let id = sessions[0].id.clone();
    let (mut ses, raw) = vlpds::oauth::store::get_session_raw(&app, &g.did, &id).await.unwrap().unwrap();
    ses.member = None;
    let guard = vlpds::oauth::store::SessionGuard::Row(raw);
    assert!(vlpds::oauth::store::put_session_if(&app, &ses, guard).await.unwrap());
    c.get("com.atproto.server.getSession", &[]).await.err(401, "InvalidToken");
}

// --- writing as the group ---

/// T16 placement, keys and shapes, and the methods a group's session refuses.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn each_record_type_has_its_place_key_and_shape() {
    let s = spawn_groups().await;
    let alice = person(&s, "alice").await;
    let dave = person(&s, "dave").await;
    let g = create_group(&s, &alice.did).await;
    let boss = as_member(&s, &alice, &g).await;
    let tid = "3jzfcijpj2z2a";
    let (meta, members) = (g.meta(), g.members());
    let refused = vec![
        boss.put_record(&members, "org.atgrp.about", "self", json!({"displayName": "x"})).await,
        boss.put_record(&meta, "org.atgrp.about", "other", json!({"displayName": "x"})).await,
        boss.put_record(&meta, "org.atgrp.config", "self", json!({"joinPolicy": "whenever"})).await,
        boss.put_record(&meta, "org.atgrp.rule", tid, json!({"title": "a", "text": "b"})).await,
        boss.put_record(&members, "org.atgrp.rule", "not-a-tid", json!({"title": "a", "text": "b"})).await,
        boss.put_record(&members, "org.atgrp.rule", tid, json!({"title": "a"})).await,
        role(&boss, &g, "ab", json!({})).await,
        role(&boss, &g, "Mods", json!({})).await,
        role(&boss, &g, "mods", json!({"permissions": ["not a permission"]})).await,
        membership(&boss, &g, &dave.did, &["ghost"]).await,
        membership(&boss, &g, &g.did, &["member"]).await,
        boss.put_record(&members, "org.atgrp.membership", "dave", json!({"roles": [], "createdAt": now()})).await,
        boss.delete_record(&meta, "org.atgrp.about", "self").await,
        boss.delete_record(&meta, "org.atgrp.config", "self").await,
        boss.post("com.atproto.space.clearRecords", json!({"space": members, "repo": g.did})).await,
        boss.post(
            "com.atproto.repo.putRecord",
            json!({"repo": g.did, "collection": "org.atgrp.role", "rkey": "mods", "record": {}}),
        )
        .await,
        // validate: false doesn't get around the host's own lexicons
        boss.post(
            "com.atproto.space.putRecord",
            json!({"space": members, "repo": g.did, "collection": "org.atgrp.labeler", "rkey": "self", "record": {}, "validate": false}),
        )
        .await,
        // the space index and the published policy are the host's
        boss.put_record(&members, "org.atgrp.space", tid, json!({"space": meta, "createdAt": now()})).await,
        boss.put_record(&meta, "com.atproto.space.policy", "self", json!({"policy": {}})).await,
    ];
    for (i, r) in refused.iter().enumerate() {
        assert_eq!((i, r.status, r.json["error"].as_str()), (i, 400, Some("InvalidRequest")), "{}", r.json);
    }
    // apps may keep their own records about the group in meta
    boss.put_record(&meta, "com.example.theme", "self", json!({"color": "green"})).await.ok();
    boss.put_record(&members, "org.atgrp.rule", tid, json!({"title": "a", "text": "b"})).await.ok();
    // no member lists of its own
    let body = json!({"space": members, "members": [{"did": dave.did, "read": true}]});
    boss.post("com.atproto.memberspace.putMembers", body).await.err(400, "InvalidRequest");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn groups_use_their_policy_and_the_meta_and_members_spaces_come_with_them() {
    let s = spawn_groups().await;
    let alice = person(&s, "alice").await;
    let g = create_group(&s, &alice.did).await;
    let boss = as_member(&s, &alice, &g).await;
    let memberspace = json!({"$type": "com.atproto.memberspace.policy"});
    create_forum(&boss, memberspace, "a").await.err(400, "UnsupportedPolicy");
    let bad = [
        json!([{"role": "ghost", "read": true}]),
        json!([{"role": "member"}, {"role": "member"}]),
        json!([{"role": "member", "permissions": ["repo:*"]}]),
        json!([{"role": "member", "read": "yes"}]),
    ];
    for grants in bad {
        create_forum(&boss, policy(grants, json!({})), "b").await.err(400, "InvalidRequest");
    }
    let create = |t: &'static str, k: &'static str| {
        boss.post(
            "com.atproto.space.createSpace",
            json!({"spaceType": t, "skey": k, "policy": policy(json!([]), json!({}))}),
        )
    };
    assert!(!create(META, "self").await.is_ok());
    create(MEMBERS, "other").await.err_status(400);
    for space in [g.meta(), g.members()] {
        assert!(!boss.post("com.atproto.space.deleteSpace", json!({"space": space})).await.is_ok());
    }
}

/// T20: the host keeps the space index in step with the group's listed
/// spaces.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_host_keeps_the_space_index_in_step() {
    let s = spawn_groups().await;
    let alice = person(&s, "alice").await;
    let g = create_group(&s, &alice.did).await;
    let boss = as_member(&s, &alice, &g).await;
    let index = || async {
        let mut v: Vec<String> = listed(&s, &boss, &g.members(), "org.atgrp.space")
            .await
            .into_iter()
            .map(|(_, v)| v["space"].as_str().unwrap().to_string())
            .collect();
        v.sort();
        v
    };
    let listed_space = create_forum(&boss, policy(json!([{"role": "member", "read": true}]), json!({})), "general")
        .await
        .ok()["space"]
        .as_str()
        .unwrap()
        .to_string();
    let hidden = create_forum(&boss, policy(json!([]), json!({"unlisted": true})), "staff").await.ok()["space"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(index().await, vec![listed_space.clone()]);
    let update = |space: String, p: J| boss.post("com.atproto.space.updateSpace", json!({"space": space, "policy": p}));
    update(hidden.clone(), policy(json!([]), json!({}))).await.ok();
    let mut both = vec![listed_space.clone(), hidden.clone()];
    both.sort();
    assert_eq!(index().await, both);
    update(listed_space.clone(), policy(json!([]), json!({"unlisted": true}))).await.ok();
    assert_eq!(index().await, vec![hidden.clone()]);
    boss.post("com.atproto.space.deleteSpace", json!({"space": hidden})).await.ok();
    assert_eq!(index().await, Vec::<String>::new());
}

/// A policy grant's permissions apply only in its space.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_policy_grant_applies_only_in_its_space() {
    let s = spawn_groups().await;
    let alice = person(&s, "alice").await;
    let bob = person(&s, "bob").await;
    let g = create_group(&s, &alice.did).await;
    let boss = as_member(&s, &alice, &g).await;
    membership(&boss, &g, &bob.did, &["member"]).await.ok();
    let pin = json!({"role": "member", "read": true, "permissions": ["space:*?collection=com.example.pin"]});
    let one =
        create_forum(&boss, policy(json!([pin]), json!({})), "one").await.ok()["space"].as_str().unwrap().to_string();
    let two = create_forum(&boss, policy(json!([{"role": "member", "read": true}]), json!({})), "two").await.ok()
        ["space"]
        .as_str()
        .unwrap()
        .to_string();
    let c = as_member(&s, &bob, &g).await;
    c.put_record(&one, "com.example.pin", "a", json!({"text": "pinned"})).await.ok();
    c.put_record(&one, "com.example.other", "a", json!({"text": "x"})).await.err_status(403);
    c.put_record(&two, "com.example.pin", "a", json!({"text": "pinned"})).await.err_status(403);
}

/// A group whose `lead` role manages members but assigns only `member` and
/// `helper`; bob leads, carol is a member.
async fn with_lead(s: &TestServer) -> (Group, SpaceClient, SpaceClient, [SpaceClient; 3]) {
    let alice = person(s, "alice").await;
    let bob = person(s, "bob").await;
    let carol = person(s, "carol").await;
    let g = create_group(s, &alice.did).await;
    let boss = as_member(s, &alice, &g).await;
    role(&boss, &g, "helper", json!({"displayName": "Helper"})).await.ok();
    let lead = json!({
        "permissions": [
            "include:org.atgrp.authManageMembers",
            "space:org.atgrp.members?skey=self&collection=org.atgrp.role",
            "space:*?manage=update",
        ],
        "canAssign": ["member", "helper"],
    });
    role(&boss, &g, "lead", lead).await.ok();
    membership(&boss, &g, &bob.did, &["lead", "member"]).await.ok();
    membership(&boss, &g, &carol.did, &["member"]).await.ok();
    let lead = as_member(s, &bob, &g).await;
    (g, boss, lead, [alice, bob, carol])
}

/// T18: canAssign bounds whom a member may promote, demote or put out.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn can_assign_bounds_whom_a_member_may_promote_demote_or_put_out() {
    let s = spawn_groups().await;
    let (g, _boss, lead, [alice, bob, carol]) = with_lead(&s).await;
    membership(&lead, &g, &carol.did, &["member", "helper"]).await.ok();
    membership(&lead, &g, &carol.did, &["member"]).await.ok();
    membership(&lead, &g, &carol.did, &["member", "admin"]).await.err(403, "NotAssignable");
    membership(&lead, &g, &carol.did, &["member", "lead"]).await.err(403, "NotAssignable");
    membership(&lead, &g, &alice.did, &["member"]).await.err(403, "NotAssignable");
    lead.delete_record(&g.members(), "org.atgrp.membership", &alice.did).await.err(403, "NotAssignable");
    lead.delete_record(&g.members(), "org.atgrp.membership", &bob.did).await.err(403, "NotAssignable");
    membership(&lead, &g, &bob.did, &["lead", "member", "helper"]).await.ok();
    lead.delete_record(&g.members(), "org.atgrp.membership", &carol.did).await.ok();
}

/// T19: nobody grants more than they hold.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nobody_grants_more_than_they_hold() {
    let s = spawn_groups().await;
    let (g, boss, lead, _) = with_lead(&s).await;
    role(&lead, &g, "lead", json!({"permissions": ["repo:*"], "canAssign": ["*"]})).await.err(403, "NotAssignable");
    role(&lead, &g, "fresh", json!({"canAssign": ["member"]})).await.err(403, "NotAssignable");
    lead.delete_record(&g.members(), "org.atgrp.role", "admin").await.err(403, "NotAssignable");
    role(&lead, &g, "helper", json!({"permissions": ["repo:*"]})).await.err(403, "ScopeNotHeld");
    role(&lead, &g, "helper", json!({"canAssign": ["lead"]})).await.err(403, "NotAssignable");
    role(&lead, &g, "helper", json!({"canAssign": ["*"]})).await.err(403, "NotAssignable");
    role(&lead, &g, "helper", json!({"permissions": ["space:*?action=read&manage=update"], "canAssign": ["member"]}))
        .await
        .ok();
    role(&lead, &g, "flair", json!({"displayName": "Green thumb"})).await.ok();

    // a policy update grants no more than its maker holds
    let admin = json!({"role": "admin", "read": true, "write": true});
    let member = json!({"role": "member", "read": true});
    let forum = create_forum(&boss, policy(json!([admin, member]), json!({})), "f").await.ok()["space"]
        .as_str()
        .unwrap()
        .to_string();
    let update = |grants: J| {
        lead.post("com.atproto.space.updateSpace", json!({"space": forum, "policy": policy(grants, json!({}))}))
    };
    update(json!([admin, member, {"role": "helper", "read": true}])).await.ok();
    update(json!([admin, member, {"role": "helper", "write": true}])).await.err(403, "NotAuthorized");
    update(json!([admin, member, {"role": "lead", "read": true}])).await.err(403, "NotAuthorized");
    update(json!([member])).await.err(403, "NotAuthorized");
}

/// T21/T22: the group is never left without an admin; a batch lands whole
/// or not at all, judged by the roles before it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_group_keeps_an_admin_and_batches_land_whole() {
    let s = spawn_groups().await;
    let (g, boss, lead, [alice, bob, carol]) = with_lead(&s).await;
    membership(&boss, &g, &alice.did, &["member"]).await.err(400, "LastConfigurer");
    boss.delete_record(&g.members(), "org.atgrp.membership", &alice.did).await.err(400, "LastConfigurer");
    boss.delete_record(&g.members(), "org.atgrp.role", "admin").await.err(400, "LastConfigurer");
    role(&boss, &g, "admin", json!({"displayName": "Admin"})).await.err(400, "LastConfigurer");

    let update = |rkey: &str, roles: J| json!({"$type": "com.atproto.space.applyWrites#update", "collection": "org.atgrp.membership", "rkey": rkey, "value": {"roles": roles, "createdAt": now()}});
    // judged by the roles before it: the lead can't make themself admin
    let w =
        json!([update(&carol.did, json!(["member", "helper"])), update(&bob.did, json!(["member", "lead", "admin"]))]);
    lead.apply_writes(&g.members(), w).await.err(403, "NotAssignable");
    let held = listed(&s, &boss, &g.members(), "org.atgrp.membership").await;
    let carols = held.iter().find(|(k, _)| *k == carol.did).unwrap();
    assert_eq!(carols.1["roles"], json!(["member"]));
    // a handover in one batch is fine
    let w = json!([update(&alice.did, json!(["member"])), update(&bob.did, json!(["admin", "member"]))]);
    boss.apply_writes(&g.members(), w).await.ok();
}

/// A write to the members space moves the group's generation (a check made
/// before it is made again).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn writes_to_the_members_space_move_the_generation() {
    let s = spawn_groups().await;
    let alice = person(&s, "alice").await;
    let bob = person(&s, "bob").await;
    let g = create_group(&s, &alice.did).await;
    let boss = as_member(&s, &alice, &g).await;
    let gen = || async { vlpds::groups::view::GroupView::load(&s.app, &g.did).await.ok().unwrap().gen };
    let before = gen().await;
    membership(&boss, &g, &bob.did, &["member"]).await.ok();
    let after = gen().await;
    assert!(after > before, "{before} -> {after}");
    about(&boss, &g, "Garden").await.ok();
    assert_eq!(gen().await, after, "a meta write leaves it");
}

/// Follow-up: a member who loses write access to a space the group made is
/// no longer one of its writers.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn losing_write_access_removes_a_writer() {
    let s = spawn_groups().await;
    let alice = person(&s, "alice").await;
    let bob = SpaceClient::new(&s, "bob", "space:*?authority=*&collection=*&action=read&action=create").await;
    let g = create_group(&s, &alice.did).await;
    let boss = as_member(&s, &alice, &g).await;
    membership(&boss, &g, &bob.did, &["member"]).await.ok();
    let forum = create_forum(&boss, policy(json!([{"role": "member", "read": true, "write": true}]), json!({})), "w")
        .await
        .ok()["space"]
        .as_str()
        .unwrap()
        .to_string();
    // bob writes in it as himself
    bob.create_record(&forum, "com.example.post", None, json!({"text": "hi"})).await.ok();
    let writers = || async {
        let view = vlpds::groups::view::GroupView::load(&s.app, &g.did).await.ok().unwrap();
        let sref = vlpds::groups::model::SpaceRef::new(&g.did, FORUM, "w");
        view.writers(&sref).await.ok().unwrap()
    };
    // the host sequences his commit (the space's outbox): wait for it
    let t = std::time::Instant::now();
    while writers().await.is_empty() && t.elapsed() < std::time::Duration::from_secs(20) {
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert_eq!(writers().await, vec![bob.did.clone()]);
    // his membership goes: so does his place among the writers
    boss.delete_record(&g.members(), "org.atgrp.membership", &bob.did).await.ok();
    assert_eq!(writers().await, Vec::<String>::new());
}

/// `prompt=create` asking to act as a group: the signed-in account makes one
/// as its founder, then approves the app for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn prompt_create_makes_a_group_with_the_member_as_founder() {
    let s = spawn_groups().await;
    let alice = person(&s, "alice").await;
    let sv = srv(&s);
    let key = DpopKey::new();
    let scope = "atproto space:org.atgrp.meta?collection=org.atgrp.about";
    let f = Flow::loopback(scope, &key).with("prompt", "create");
    let p = pkce();
    let ru = f.request_uri(&sv, &p, "s").await;
    let mut b = Browser::default();
    let (st, _, html) = b.authorize(&sv, &f, &ru).await;
    assert_eq!(st, 200, "{html}");
    assert!(html.contains("name=\"password\""), "{html}");
    let (st, _, html) = b.sign_in(&sv, &ru, &csrf_of(&html), &alice.handle, PASSWORD).await;
    assert_eq!(st, 200, "{html}");
    assert!(html.contains("/oauth/authorize/create-group"), "{html}");
    let name = unique_name("made");
    let (st, _, html) = b
        .post(
            &sv,
            "/oauth/authorize/create-group",
            &[
                ("request_uri", &ru),
                ("csrf", &csrf_of(&html)),
                ("creator", &alice.did),
                ("handle", &name),
                ("display_name", "Made Here"),
                ("action", "create"),
            ],
        )
        .await;
    assert_eq!(st, 200, "{html}");
    assert!(html.contains("acting for the group"), "{html}");
    let group = hidden_did(&html);
    let (st, h, _) = b
        .post(
            &sv,
            "/oauth/authorize/consent",
            &[("request_uri", &ru), ("csrf", &csrf_of(&html)), ("did", &group), ("action", "allow")],
        )
        .await;
    assert_eq!(st, 303);
    let r = exchange(&sv, &f, &location_params(&h).1["code"], &p, &[]).await;
    assert_eq!(
        (r.body["sub"].as_str(), r.body["member"].as_str()),
        (Some(group.as_str()), Some(alice.did.as_str())),
        "{}",
        r.body
    );
    let g = Group { did: group, handle: format!("{name}.{HANDLE_DOMAIN}") };
    let c = SpaceClient {
        srv: sv,
        did: g.did.clone(),
        handle: g.handle.clone(),
        session_jwt: String::new(),
        key,
        access: r.body["access_token"].as_str().unwrap().into(),
        scope: r.body["scope"].as_str().unwrap().into(),
        holder: Holder::new(),
    };
    about(&c, &g, "Renamed").await.ok();
}

fn hidden_did(html: &str) -> String {
    oauth::hidden_field(html, "did").expect("did field")
}

/// A page's text, without its styles and markup (for failure messages).
fn text(html: &str) -> String {
    let body = html.split("</style>").last().unwrap_or(html);
    let mut out = String::new();
    let mut tag = false;
    for c in body.chars() {
        match c {
            '<' => tag = true,
            '>' => {
                tag = false;
                out.push(' ');
            }
            _ if !tag => out.push(c),
            _ => {}
        }
    }
    out.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// The group-side join methods over a real group session: an admin signed in
/// as the group lists and denies a join request; a plain member can't, and
/// the scope must hold the method for this service's `#atgrp`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_admin_answers_join_requests_as_the_group() {
    let s = spawn_groups().await;
    let alice = person(&s, "jralice").await;
    let carol = person(&s, "jrcarol").await;
    let dave = person(&s, "jrdave").await;
    let g = create_group(&s, &alice.did).await;
    let boss = as_member(&s, &alice, &g).await;
    membership(&boss, &g, &carol.did, &["member"]).await.ok();
    let input = vlpds::groups::join::RequestJoinIn { group: g.did.clone(), invite: None, message: None };
    assert!(vlpds::groups::join::request_join(&s.app, &dave.did, &input).await.is_ok());

    let aud = format!("{}%23atgrp", s.pds_did().await);
    let rpc = |m: &str| format!("rpc:org.atgrp.{m}?aud={aud}");
    let scope = format!("{ALL} {} {}", rpc("listJoinRequests"), rpc("denyJoinRequest"));
    let admin = sign_in_as(&s, &alice, &g, &scope).await.client;
    let list = admin.get("org.atgrp.listJoinRequests", &[]).await.ok();
    assert_eq!(list["requests"][0]["member"], json!(dave.did), "{list}");

    // without the method in its scope, or without the roles
    // (ALL's transition:generic holds every method)
    let narrow = sign_in_as(&s, &alice, &g, "atproto repo:*").await.client;
    narrow.get("org.atgrp.listJoinRequests", &[]).await.err(403, "ScopeMissingError");
    let plain = sign_in_as(&s, &carol, &g, &scope).await.client;
    // her roles hold neither method, so consent withheld them from the token
    assert!(!plain.scope.contains("listJoinRequests"), "{}", plain.scope);
    plain.get("org.atgrp.listJoinRequests", &[]).await.err(403, "ScopeMissingError");

    admin.post("org.atgrp.denyJoinRequest", json!({"member": dave.did})).await.ok();
    let list = admin.get("org.atgrp.listJoinRequests", &[]).await.ok();
    assert_eq!(list["requests"], json!([]));
}

/// A moderator works the moderation queue through a group session (src/groups/moderation.rs):
/// labels and an ejection they write as the group go in the history,
/// under their name, and the queue methods take both the `rpc:` scope and
/// the roles (vivarium "moderation" with OAuth).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_moderator_works_the_queue_as_the_group() {
    let s = spawn_groups().await;
    let alice = person(&s, "mqalice").await;
    let bob = person(&s, "mqbob").await;
    let carol = person(&s, "mqcarol").await;
    let dave = person(&s, "mqdave").await;
    let g = create_group(&s, &alice.did).await;
    let boss = as_member(&s, &alice, &g).await;
    let moderator = json!({
        "permissions": ["include:org.atgrp.authModerate", "space:*?collection=com.atproto.label.record"],
        "canAssign": ["member"],
    });
    role(&boss, &g, "moderator", moderator).await.ok();
    membership(&boss, &g, &carol.did, &["moderator", "member"]).await.ok();
    membership(&boss, &g, &bob.did, &["member"]).await.ok();
    membership(&boss, &g, &dave.did, &["member"]).await.ok();

    let aud = format!("{}%23atgrp", s.pds_did().await);
    let rpc = |m: &str| format!("rpc:org.atgrp.mod.{m}?aud={aud}");
    let scope = format!("{ALL} {} {} {}", rpc("querySubjects"), rpc("querySubjectHistory"), rpc("updateSubject"));
    let m = sign_in_as(&s, &carol, &g, &scope).await.client;
    assert!(m.scope.contains("org.atgrp.mod.querySubjects"), "{}", m.scope);

    // a label on bob's account, then his ejection, as the group
    let label = json!({"uri": bob.did, "val": "!warn", "cts": now()});
    let made = m.put_record(&g.members(), "com.atproto.label.record", "3jzfcijpj2z2a", label).await.ok();
    assert!(made["uri"].as_str().unwrap().ends_with("/com.atproto.label.record/3jzfcijpj2z2a"), "{made}");
    m.delete_record(&g.members(), "org.atgrp.membership", &bob.did).await.ok();
    let input = vlpds::groups::moderation::ReportIn {
        group: g.did.clone(),
        subject: bob.did.clone(),
        reason_type: "org.atgrp.mod.defs#reasonRude".into(),
        ..Default::default()
    };
    vlpds::groups::moderation::submit_report(&s.app, &alice.did, &input).await.map_err(|e| e.message).unwrap();

    let queue = m.get("org.atgrp.mod.querySubjects", &[]).await.ok();
    assert_eq!(queue["subjects"][0]["subject"], json!(bob.did), "{queue}");
    assert_eq!(queue["subjects"][0]["status"], "open");
    let h = m.get("org.atgrp.mod.querySubjectHistory", &[("subject", &bob.did), ("sort", "oldest")]).await.ok();
    let events = h["events"].as_array().unwrap();
    let kinds: Vec<&str> = events.iter().map(|e| e["event"]["$type"].as_str().unwrap()).collect();
    assert_eq!(
        kinds,
        ["org.atgrp.mod.defs#labelEvent", "org.atgrp.mod.defs#ejectEvent", "org.atgrp.mod.defs#reportEvent"]
    );
    let by: Vec<&J> = events.iter().map(|e| &e["createdBy"]).collect();
    assert_eq!(by, [&json!(carol.did), &json!(carol.did), &json!(alice.did)]);
    let done = m.post("org.atgrp.mod.updateSubject", json!({"subject": bob.did, "status": "resolved"})).await.ok();
    assert_eq!(done["status"], "resolved");

    // without the methods in its scope, or without the roles; a person's own session
    let narrow = sign_in_as(&s, &carol, &g, "atproto repo:*").await.client;
    narrow.get("org.atgrp.mod.querySubjects", &[]).await.err(403, "ScopeMissingError");
    let plain = sign_in_as(&s, &dave, &g, &scope).await.client;
    assert!(!plain.scope.contains("querySubjects"), "{}", plain.scope);
    plain.get("org.atgrp.mod.querySubjects", &[]).await.err(403, "ScopeMissingError");
    carol.get("org.atgrp.mod.querySubjects", &[]).await.err(403, "Forbidden");
}
