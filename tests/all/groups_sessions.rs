//! A group's sessions (`--groups`, src/xrpc/group_acting.rs,
//! src/xrpc/groups_account.rs): speaking as the group elsewhere
//! (getServiceAuth, `atproto-proxy`) only for a member who may do anything
//! as it; app passwords a member makes for the group, held to their roles
//! and ended with their membership; the group's sessions listed and ended
//! by their members and its admins; space credentials revoked at the
//! writers' hosts too; and what a group's session lists of its spaces.
//! After the reference group host's `proxy.rs`, `app_passwords.rs`,
//! `group_tokens.rs` and `authority.rs` (`revoke_issued`).
use std::sync::Arc;

use crate::common::spaces::{space_uri, Holder, SpaceClient};
use crate::common::*;
use crate::oauth::{self, csrf_of, exchange, location_params, pkce, Browser, DpopKey, Flow, Srv, PASSWORD};
use crate::spaces_side::ref_net::{self, Cred, Net, W};
use parking_lot::Mutex;

/// Everything a group may hold, and the whole-repo transition scope.
const ALL: &str = "atproto transition:generic repo:* space:*?collection=*&action=read&action=create&action=update&action=delete&manage=create&manage=update&manage=delete";
const SERVICE_AUTH: &str = "com.atproto.server.getServiceAuth";
const TIMELINE: &str = "app.bsky.feed.getTimeline";
const FORUM: &str = "com.example.forum";

fn configure(c: &mut vlpds::server::Config) {
    c.spaces = true;
    c.groups = true;
}

async fn spawn() -> TestServer {
    TestServer::spawn_with(configure).await
}

fn srv(s: &TestServer) -> Srv {
    Srv {
        app: s.app.clone(),
        base: s.url.clone(),
        http: reqwest::Client::builder().redirect(reqwest::redirect::Policy::none()).build().unwrap(),
    }
}

fn now() -> String {
    chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
}

async fn person(s: &TestServer, name: &str) -> SpaceClient {
    SpaceClient::new(s, name, "atproto").await
}

struct Group {
    did: String,
    handle: String,
}

impl Group {
    fn members(&self) -> String {
        space_uri(&self.did, "org.atgrp.members", "self")
    }
}

async fn create_group(s: &TestServer, founder: &str) -> Group {
    let handle = format!("{}.{HANDLE_DOMAIN}", unique_name("grp"));
    let body = json!({"handle": handle, "founder": founder, "joinPolicy": "open"});
    let g = s.xrpc.post("vlpds.admin.createGroup", &body, &Auth::Admin).await.ok();
    Group { did: g["did"].as_str().unwrap().into(), handle: g["handle"].as_str().unwrap().into() }
}

/// `who`'s session as `group` for an app asking `scope`.
async fn sign_in_as(s: &TestServer, who: &SpaceClient, group: &Group, scope: &str) -> SpaceClient {
    let sv = srv(s);
    let key = DpopKey::new();
    let f = Flow::loopback(scope, &key).with("login_hint", &group.handle);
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
    SpaceClient {
        srv: sv,
        did: group.did.clone(),
        handle: group.handle.clone(),
        session_jwt: String::new(),
        key,
        access: r.body["access_token"].as_str().unwrap().into(),
        scope: r.body["scope"].as_str().unwrap().into(),
        holder: Holder::new(),
    }
}

/// `who`'s own full session calls an account page method (`vlpds.groups.*`).
async fn page(s: &TestServer, who: &SpaceClient, nsid: &str, body: J) -> Resp {
    s.xrpc.post(&format!("vlpds.groups.{nsid}"), &body, &Auth::Bearer(who.session_jwt.clone())).await
}

async fn page_get(s: &TestServer, who: &SpaceClient, nsid: &str, g: &Group) -> Resp {
    s.xrpc.get(&format!("vlpds.groups.{nsid}"), &[("group", &g.did)], &Auth::Bearer(who.session_jwt.clone())).await
}

async fn join(s: &TestServer, who: &SpaceClient, g: &Group) {
    let r = page(s, who, "join", json!({"group": g.did})).await.ok();
    assert_eq!(r["status"], "admitted", "{r}");
}

async fn put_member(s: &TestServer, by: &SpaceClient, g: &Group, member: &str, roles: &[&str]) {
    page(s, by, "putMember", json!({"group": g.did, "member": member, "roles": roles})).await.ok();
}

/// `who` makes an app password for the group (`extra`: privileged, scopes).
async fn make_app_password(s: &TestServer, who: &SpaceClient, g: &Group, name: &str, extra: J) -> Resp {
    let mut body = json!({"group": g.did, "name": name});
    body.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
    page(s, who, "createAppPassword", body).await
}

/// A session signed in with one of the group's app passwords: its access
/// and refresh tokens.
async fn sign_in_with(s: &TestServer, g: &Group, password: &J) -> (Auth, String) {
    let body = json!({"identifier": g.handle, "password": password});
    let r = s.xrpc.post("com.atproto.server.createSession", &body, &Auth::None).await.ok();
    assert_eq!(r["did"], json!(g.did), "{r}");
    (Auth::Bearer(r["accessJwt"].as_str().unwrap().into()), r["refreshJwt"].as_str().unwrap().into())
}

fn post_record(g: &Group, text: &str) -> J {
    let record = json!({"$type": "app.bsky.feed.post", "text": text, "createdAt": now()});
    json!({"repo": g.did, "collection": "app.bsky.feed.post", "record": record})
}

fn names(r: &J, key: &str) -> Vec<String> {
    let mut v: Vec<String> = r[key].as_array().unwrap().iter().map(|p| p["name"].as_str().unwrap().into()).collect();
    v.sort();
    v
}

fn policy(grants: J, extra: J) -> J {
    let mut p = json!({"$type": "org.atgrp.policy", "grants": grants});
    for (k, v) in extra.as_object().unwrap() {
        p[k] = v.clone();
    }
    p
}

async fn create_forum(c: &SpaceClient, p: J, skey: &str) -> String {
    let r = c.post("com.atproto.space.createSpace", json!({"spaceType": FORUM, "skey": skey, "policy": p})).await;
    r.ok()["space"].as_str().unwrap().to_string()
}

// --- F5: service auth and proxying as the group ---

/// Reference `getServiceAuth` / `may_call`: a token the group signs goes
/// only to a member whose roles may do anything as it (`repo:*`), with the
/// method in the session's scope; never for the host's own space methods
/// or the protected ones.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn service_auth_as_the_group_takes_the_whole_repo() {
    let s = spawn().await;
    let (alice, bob) = (person(&s, "alice").await, person(&s, "bob").await);
    let g = create_group(&s, &alice.did).await;
    join(&s, &bob, &g).await;
    let q = |lxm: &'static str| [("aud", "did:web:example.com"), ("lxm", lxm)];

    let as_alice = sign_in_as(&s, &alice, &g, ALL).await;
    let token = as_alice.get(SERVICE_AUTH, &q(TIMELINE)).await.ok()["token"].as_str().unwrap().to_string();
    let claims = jwt_claims(&token);
    assert_eq!((claims["iss"].as_str(), claims["lxm"].as_str()), (Some(g.did.as_str()), Some(TIMELINE)), "{claims}");
    assert_eq!(claims["aud"], "did:web:example.com");
    // a token for any method, for a minute
    as_alice.get(SERVICE_AUTH, &[("aud", "did:web:example.com")]).await.ok();
    // never the host's space methods, nor the protected ones
    as_alice.get(SERVICE_AUTH, &q("com.atproto.space.notifyRepoUpdate")).await.err(400, "InvalidRequest");
    as_alice.get(SERVICE_AUTH, &q("com.atproto.server.createAppPassword")).await.err(400, "InvalidRequest");

    // a plain member: consent withheld transition:generic from the token
    let as_bob = sign_in_as(&s, &bob, &g, ALL).await;
    as_bob.get(SERVICE_AUTH, &q(TIMELINE)).await.err(403, "ScopeMissingError");
    // an admin's token outlives their roles: refused at the next request,
    // ahead of what an org.atgrp method's own grant would allow
    put_member(&s, &alice, &g, &bob.did, &["admin", "member"]).await;
    let as_boss = sign_in_as(&s, &bob, &g, ALL).await;
    as_boss.get(SERVICE_AUTH, &q(TIMELINE)).await.ok();
    as_boss.get(SERVICE_AUTH, &q("org.atgrp.requestJoin")).await.ok();
    put_member(&s, &alice, &g, &bob.did, &["member"]).await;
    let r = as_boss.get(SERVICE_AUTH, &q(TIMELINE)).await;
    r.err(403, "Forbidden");
    assert!(r.text().contains("repo:*"), "{}", r.text());
    as_boss.get(SERVICE_AUTH, &q("org.atgrp.requestJoin")).await.err(403, "Forbidden");
    // and the session's scope must hold the method
    let narrow = sign_in_as(&s, &alice, &g, "atproto repo:*").await;
    narrow.get(SERVICE_AUTH, &q(TIMELINE)).await.err(403, "ScopeMissingError");
}

/// A service on loopback that records each call's path and authorization.
#[derive(Default)]
struct Upstream {
    did: String,
    seen: Mutex<Vec<(String, String)>>,
}

async fn upstream() -> (Arc<Upstream>, String) {
    use axum::body::Body;
    use axum::extract::Request;
    use axum::response::Response;
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let base = format!("http://{addr}");
    let up = Arc::new(Upstream { did: format!("did:web:127.0.0.1%3A{}", addr.port()), ..Default::default() });
    let (u, b) = (up.clone(), base.clone());
    let router = axum::Router::new().fallback(move |req: Request| {
        let (u, b) = (u.clone(), b.clone());
        async move {
            let json = |v: J| {
                Response::builder().header("content-type", "application/json").body(Body::from(v.to_string())).unwrap()
            };
            if req.uri().path() == "/.well-known/did.json" {
                let service = [json!({"id": "#atproto_test", "type": "TestAtprotoService", "serviceEndpoint": b})];
                return json(json!({"id": u.did, "service": service}));
            }
            let auth = req.headers().get("authorization").and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
            u.seen.lock().push((req.uri().path().to_string(), auth));
            json(json!({"foo": "ok"}))
        }
    });
    tokio::spawn(async move { axum::serve(l, router).await.unwrap() });
    (up, base)
}

/// A GET of `com.example.ok` from `c`, sent on to `to` (`atproto-proxy`).
async fn proxied(c: &SpaceClient, to: &str) -> oauth::Resp {
    let url = format!("{}/xrpc/com.example.ok", c.srv.base);
    oauth::dpop_send(&c.srv, &c.key, reqwest::Method::GET, &url, Some(&c.access), |rb| rb.header("atproto-proxy", to))
        .await
}

/// Reference `proxy`: a call another service answers, sent on as the
/// group where `atproto-proxy` names it, for a member who may do anything
/// as the group; never to a default service the app didn't name.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn proxying_as_the_group_takes_the_whole_repo() {
    let (up, base) = upstream().await;
    let s = TestServer::spawn_with(|c| {
        configure(c);
        c.appview = Some((base, "did:web:appview.test".into()));
    })
    .await;
    let (alice, bob) = (person(&s, "alice").await, person(&s, "bob").await);
    let g = create_group(&s, &alice.did).await;
    join(&s, &bob, &g).await;
    let to = format!("{}#atproto_test", up.did);

    let as_alice = sign_in_as(&s, &alice, &g, ALL).await;
    let r = proxied(&as_alice, &to).await;
    assert_eq!((r.status, r.body["foo"].as_str()), (200, Some("ok")), "{}", r.body);
    let (path, auth) = up.seen.lock().last().cloned().unwrap();
    assert_eq!(path, "/xrpc/com.example.ok");
    let claims = jwt_claims(auth.strip_prefix("Bearer ").unwrap());
    assert_eq!(claims["iss"], json!(g.did), "{claims}");
    assert_eq!((claims["aud"].as_str(), claims["lxm"].as_str()), (Some(up.did.as_str()), Some("com.example.ok")));
    // the AppView, unnamed: no
    as_alice.get(TIMELINE, &[]).await.err(403, "Forbidden");

    // an admin demoted: refused at the next call, and nothing sent
    put_member(&s, &alice, &g, &bob.did, &["admin", "member"]).await;
    let as_bob = sign_in_as(&s, &bob, &g, ALL).await;
    assert_eq!(proxied(&as_bob, &to).await.status, 200);
    let n = up.seen.lock().len();
    put_member(&s, &alice, &g, &bob.did, &["member"]).await;
    let r = proxied(&as_bob, &to).await;
    assert_eq!((r.status, r.body["error"].as_str()), (403, Some("Forbidden")), "{}", r.body);
    assert_eq!(up.seen.lock().len(), n);
}

// --- F6: app passwords a member makes for the group ---

/// A member's app password for the group acts for them: their roles at
/// each request, narrowed by its scopes; never full access; listed and
/// revoked by them and by admins; over once they leave.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_app_password_acts_for_its_member_and_dies_with_the_membership() {
    let s = spawn().await;
    let (alice, bob, carol, dave) =
        (person(&s, "alice").await, person(&s, "bob").await, person(&s, "carol").await, person(&s, "dave").await);
    let g = create_group(&s, &alice.did).await;
    join(&s, &bob, &g).await;
    join(&s, &carol, &g).await;

    let bots = make_app_password(&s, &bob, &g, "bot", json!({})).await.ok();
    assert_eq!(bots["name"], "bot");
    make_app_password(&s, &bob, &g, "bot", json!({})).await.err(400, "DuplicateName");
    make_app_password(&s, &bob, &g, " ", json!({})).await.err(400, "InvalidName");
    make_app_password(&s, &dave, &g, "mine", json!({})).await.err(403, "Forbidden");
    // a group has no password of its own
    let body = json!({"identifier": g.handle, "password": "nope-nope-nope-nope"});
    s.xrpc.post("com.atproto.server.createSession", &body, &Auth::None).await.err_status(401);

    // bob's: as far as a plain member's roles go
    let (bob_ap, bob_refresh) = sign_in_with(&s, &g, &bots["password"]).await;
    assert_eq!(s.xrpc.get("com.atproto.server.getSession", &[], &bob_ap).await.ok()["did"], json!(g.did));
    s.xrpc.post("com.atproto.repo.createRecord", &post_record(&g, "hi"), &bob_ap).await.err(403, "Forbidden");
    let q = [("aud", "did:web:example.com"), ("lxm", TIMELINE)];
    s.xrpc.get(SERVICE_AUTH, &q, &bob_ap).await.err(403, "Forbidden");
    // never full access
    let refused = [
        s.xrpc.post("com.atproto.server.createAppPassword", &json!({"name": "x"}), &bob_ap).await,
        s.xrpc.get("com.atproto.server.listAppPasswords", &[], &bob_ap).await,
        s.xrpc.get("vlpds.groups.listMyGroups", &[], &bob_ap).await,
        s.xrpc.get("vlpds.groups.listAppPasswords", &[("group", &g.did)], &bob_ap).await,
        s.xrpc.post("com.atproto.server.updateEmail", &json!({"email": "g@example.com"}), &bob_ap).await,
    ];
    for (i, r) in refused.iter().enumerate() {
        assert!(matches!(r.status, 400 | 401 | 403), "#{i}: {r:?}");
    }

    // alice's: whatever an admin may do, and only what its scopes allow
    let alices = make_app_password(&s, &alice, &g, "alice-bot", json!({})).await.ok();
    let (alice_ap, _) = sign_in_with(&s, &g, &alices["password"]).await;
    let r = s.xrpc.post("com.atproto.repo.createRecord", &post_record(&g, "hello"), &alice_ap).await.ok();
    assert!(r["uri"].as_str().unwrap().starts_with(&format!("at://{}/", g.did)), "{r}");
    s.xrpc.get(SERVICE_AUTH, &q, &alice_ap).await.ok();
    let likes = make_app_password(&s, &alice, &g, "likes", json!({"scopes": "atproto repo:app.bsky.feed.like"})).await;
    let (likes_ap, _) = sign_in_with(&s, &g, &likes.ok()["password"]).await;
    s.xrpc.post("com.atproto.repo.createRecord", &post_record(&g, "no"), &likes_ap).await.err_status(403);

    // listed: each member their own, an admin everyone's
    let own = page_get(&s, &bob, "listAppPasswords", &g).await.ok();
    assert_eq!((names(&own, "passwords"), own["all"].clone()), (vec!["bot".to_string()], json!(false)));
    let every = page_get(&s, &alice, "listAppPasswords", &g).await.ok();
    assert_eq!(names(&every, "passwords"), ["alice-bot", "bot", "likes"]);
    assert_eq!(every["all"], true);
    let bot = every["passwords"].as_array().unwrap().iter().find(|p| p["name"] == "bot").unwrap();
    assert_eq!((bot["member"].as_str(), bot["handle"].as_str()), (Some(bob.did.as_str()), Some(bob.handle.as_str())));
    page_get(&s, &dave, "listAppPasswords", &g).await.err(403, "Forbidden");

    // revoked: by its maker, or an admin; not by another member
    let carols = make_app_password(&s, &carol, &g, "c", json!({})).await.ok();
    let (carol_ap, _) = sign_in_with(&s, &g, &carols["password"]).await;
    page(&s, &bob, "revokeAppPassword", json!({"group": g.did, "name": "c"})).await.err(403, "Forbidden");
    page(&s, &bob, "revokeAppPassword", json!({"group": g.did, "name": "nope"})).await.err(400, "NotFound");
    page(&s, &alice, "revokeAppPassword", json!({"group": g.did, "name": "c"})).await.ok();
    s.xrpc.get("com.atproto.server.getSession", &[], &carol_ap).await.client_err();

    // a member still: the session refreshes
    let r = s.xrpc.post_empty("com.atproto.server.refreshSession", &Auth::Bearer(bob_refresh)).await.ok();
    let bob_ap = Auth::Bearer(r["accessJwt"].as_str().unwrap().into());
    let bob_refresh = r["refreshJwt"].as_str().unwrap().to_string();
    s.xrpc.get("com.atproto.server.getSession", &[], &bob_ap).await.ok();
    // bob leaves: his app password and its sessions end with him
    page(&s, &bob, "leave", json!({"group": g.did})).await.ok();
    s.xrpc.get("com.atproto.server.getSession", &[], &bob_ap).await.client_err();
    s.xrpc.post_empty("com.atproto.server.refreshSession", &Auth::Bearer(bob_refresh)).await.err_status(400);
    let body = json!({"identifier": g.handle, "password": bots["password"]});
    s.xrpc.post("com.atproto.server.createSession", &body, &Auth::None).await.err_status(401);
    let every = page_get(&s, &alice, "listAppPasswords", &g).await.ok();
    assert_eq!(names(&every, "passwords"), ["alice-bot", "likes"]);
}

/// An app password's session is judged at each request by its member's
/// roles then, and by the group's standing: no new sign-in for a promotion,
/// none of the group's name once it is switched off.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_app_password_session_is_judged_at_every_request() {
    let s = spawn().await;
    let (alice, bob) = (person(&s, "alice").await, person(&s, "bob").await);
    let g = create_group(&s, &alice.did).await;
    join(&s, &bob, &g).await;
    let made = make_app_password(&s, &bob, &g, "bot", json!({})).await.ok();
    let (ap, _) = sign_in_with(&s, &g, &made["password"]).await;
    s.xrpc.post("com.atproto.repo.createRecord", &post_record(&g, "a"), &ap).await.err(403, "Forbidden");
    put_member(&s, &alice, &g, &bob.did, &["admin", "member"]).await;
    s.xrpc.post("com.atproto.repo.createRecord", &post_record(&g, "b"), &ap).await.ok();
    put_member(&s, &alice, &g, &bob.did, &["member"]).await;
    s.xrpc.post("com.atproto.repo.createRecord", &post_record(&g, "c"), &ap).await.err(403, "Forbidden");

    // the group switched off: no session acts for it
    let status = |on: bool| {
        let subject = json!({"$type": "com.atproto.admin.defs#repoRef", "did": g.did});
        json!({"subject": subject, "deactivated": {"applied": !on}})
    };
    s.xrpc.post("com.atproto.admin.updateSubjectStatus", &status(false), &Auth::Admin).await.ok();
    s.xrpc.get("com.atproto.server.getSession", &[], &ap).await.client_err();
    s.xrpc.post("com.atproto.admin.updateSubjectStatus", &status(true), &Auth::Admin).await.ok();
    s.xrpc.get("com.atproto.server.getSession", &[], &ap).await.ok();
}

// --- F7: the group's connected apps ---

/// Reference `listGroupTokens` / `revokeGroupToken`: a member sees and ends
/// their own sessions as the group; an admin everyone's, with whose each
/// is. Putting a member out ends theirs.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_group_s_sessions_listed_and_ended() {
    let s = spawn().await;
    let (alice, bob, carol) = (person(&s, "alice").await, person(&s, "bob").await, person(&s, "carol").await);
    let g = create_group(&s, &alice.did).await;
    join(&s, &bob, &g).await;
    let as_alice = sign_in_as(&s, &alice, &g, ALL).await;
    let as_bob = sign_in_as(&s, &bob, &g, ALL).await;
    let made = make_app_password(&s, &bob, &g, "bot", json!({})).await.ok();
    let (bob_ap, _) = sign_in_with(&s, &g, &made["password"]).await;

    let kinds = |r: &J| {
        let mut v: Vec<(String, String)> = r["sessions"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| (x["member"].as_str().unwrap().into(), x["kind"].as_str().unwrap().into()))
            .collect();
        v.sort();
        v
    };
    let pair = |did: &str, kind: &str| (did.to_string(), kind.to_string());
    let bobs = page_get(&s, &bob, "listSessions", &g).await.ok();
    assert_eq!(bobs["all"], false);
    let mut want = vec![pair(&bob.did, "appPassword"), pair(&bob.did, "oauth")];
    want.sort();
    assert_eq!(kinds(&bobs), want);
    let every = page_get(&s, &alice, "listSessions", &g).await.ok();
    assert_eq!(every["all"], true);
    want.push(pair(&alice.did, "oauth"));
    want.sort();
    assert_eq!(kinds(&every), want);
    let row = every["sessions"].as_array().unwrap().iter().find(|x| x["kind"] == "appPassword").unwrap().clone();
    assert_eq!((row["appPassword"].as_str(), row["handle"].as_str()), (Some("bot"), Some(bob.handle.as_str())));
    page_get(&s, &carol, "listSessions", &g).await.err(403, "Forbidden");

    let id_of = |member: &str, kind: &str| {
        let s = every["sessions"].as_array().unwrap().iter().find(|x| x["member"] == member && x["kind"] == kind);
        s.unwrap()["id"].as_str().unwrap().to_string()
    };
    let end = |id: String| json!({"group": g.did, "id": id});
    page(&s, &bob, "revokeSession", end(id_of(&alice.did, "oauth"))).await.err(403, "Forbidden");
    page(&s, &bob, "revokeSession", end("oauth:nope".into())).await.err(400, "NotFound");
    page(&s, &bob, "revokeSession", end("nope".into())).await.err(400, "NotFound");
    // an admin ends bob's app
    page(&s, &alice, "revokeSession", end(id_of(&bob.did, "oauth"))).await.ok();
    as_bob.get("com.atproto.server.getSession", &[]).await.client_err();
    // bob ends his app password's session; the app password stays
    page(&s, &bob, "revokeSession", end(id_of(&bob.did, "appPassword"))).await.ok();
    s.xrpc.get("com.atproto.server.getSession", &[], &bob_ap).await.client_err();
    assert_eq!(names(&page_get(&s, &bob, "listAppPasswords", &g).await.ok(), "passwords"), ["bot"]);
    sign_in_with(&s, &g, &made["password"]).await;

    // put out: whatever bob signed in as the group ends with him
    let as_bob = sign_in_as(&s, &bob, &g, ALL).await;
    page(&s, &alice, "removeMember", json!({"group": g.did, "member": bob.did})).await.ok();
    as_bob.get("com.atproto.server.getSession", &[]).await.client_err();
    let every = page_get(&s, &alice, "listSessions", &g).await.ok();
    assert_eq!(kinds(&every), vec![pair(&alice.did, "oauth")]);
    assert!(names(&page_get(&s, &alice, "listAppPasswords", &g).await.ok(), "passwords").is_empty());
    as_alice.get("com.atproto.server.getSession", &[]).await.ok();
}

// --- D6: credentials revoked at the writers' hosts ---

/// The live writer set of a space whose authority is on `s`.
async fn writers(s: &TestServer, authority: &str, space: &str) -> Vec<String> {
    use vlpds::state;
    let p = s.app.partitions.for_key(authority).expect("the authority's shard");
    let prefix = state::space_prefix(state::SPACE_WRITER_FAMILY, authority, &state::space_id(space));
    let mut it = p.db.scan(prefix.clone()..vlsync_store::keys::prefix_end(&prefix)).await.unwrap();
    let mut dids = Vec::new();
    while let Some(kv) = it.next().await.unwrap() {
        if !vlpds::space::rows::WriterRow::decode(&kv.value).unwrap().removed {
            dids.push(String::from_utf8_lossy(&kv.key[prefix.len()..]).into_owned());
        }
    }
    dids
}

/// Reference `revoke_issued` (proposal 0016 "Revocation"): a member who
/// loses read has the group's credentials revoked here and, by
/// `notifyCredentialsRevoked` as the group, at the PDS of each writer
/// elsewhere, whose repo they'd read with it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lost_reader_s_credential_is_revoked_at_the_writers_hosts() {
    let net = Net::new_with(1, |i, c| {
        if i == 0 {
            configure(c)
        }
    })
    .await;
    let host = &net.pds[0];
    let alice = net.actor("alice", 0).await;
    let carol = net.actor("carol", 0).await;
    let bob = net.actor("bob", 1).await;
    let g = create_group(host, &alice.did).await;
    let boss = sign_in_as(host, &alice, &g, ALL).await;
    for who in [&bob.did, &carol.did] {
        let m = json!({"roles": ["member"], "createdAt": now()});
        boss.put_record(&g.members(), "org.atgrp.membership", who, m).await.ok();
    }
    let grants =
        json!([{"role": "admin", "read": true, "write": true}, {"role": "member", "read": true, "write": true}]);
    let forum = create_forum(&boss, policy(grants, json!({})), "f").await;
    // bob writes in it from his own PDS, and joins its writer set
    ref_net::write(&bob, &forum, W::new()).await.ok();
    let mut joined = false;
    for _ in 0..100 {
        if writers(host, &g.did, &forum).await.contains(&bob.did) {
            joined = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert!(joined, "bob never joined the writer set");

    // carol, a member, reads the space with a credential from the group
    let token = ref_net::delegation_token(&carol, &forum).await;
    let holder = Holder::new();
    let r = ref_net::exchange(&reqwest::Client::new(), &holder, &host.url, &forum, &token, None).await;
    let cred = Cred { credential: r.ok()["credential"].as_str().unwrap().into(), holder, http: reqwest::Client::new() };
    let at_bob = [("space", forum.as_str()), ("repo", bob.did.as_str())];
    let at_group = [("space", forum.as_str()), ("repo", g.did.as_str())];
    cred.get(&net.pds[1].url, "com.atproto.space.listRecords", &at_bob).await.ok();
    cred.get(&host.url, "com.atproto.space.listRecords", &at_group).await.ok();

    // carol is put out: revoked here at once, at bob's PDS once it's told
    boss.delete_record(&g.members(), "org.atgrp.membership", &carol.did).await.ok();
    cred.get(&host.url, "com.atproto.space.listRecords", &at_group).await.err(401, "CredentialRevoked");
    let mut last = None;
    for _ in 0..100 {
        let r = cred.get(&net.pds[1].url, "com.atproto.space.listRecords", &at_bob).await;
        if r.error_name() == Some("CredentialRevoked") {
            last = None;
            break;
        }
        last = Some(r);
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert!(last.is_none(), "bob's PDS still serves the credential: {last:?}");
}

// --- D gaps: what a group's session lists, and opening a space ---

async fn listed_spaces(c: &SpaceClient, q: &[(&str, &str)]) -> Vec<String> {
    let r = c.get("com.atproto.space.listSpaces", q).await.ok();
    let mut v: Vec<String> =
        r["spaces"].as_array().unwrap().iter().map(|x| x["space"].as_str().unwrap().into()).collect();
    v.sort();
    v
}

/// vivarium listSpaces: a group's session lists only the spaces its
/// member's roles read, so an `unlisted` space stays unknown to the rest.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_group_session_lists_only_the_spaces_its_member_reads() {
    let s = spawn().await;
    let (alice, bob) = (person(&s, "alice").await, person(&s, "bob").await);
    let g = create_group(&s, &alice.did).await;
    join(&s, &bob, &g).await;
    let boss = sign_in_as(&s, &alice, &g, ALL).await;
    let admin = json!({"role": "admin", "read": true, "write": true});
    let open = create_forum(&boss, policy(json!([admin, {"role": "member", "read": true}]), json!({})), "open").await;
    let secret = create_forum(&boss, policy(json!([admin]), json!({"unlisted": true})), "secret").await;
    let staff = create_forum(&boss, policy(json!([admin]), json!({})), "staff").await;
    let everything = listed_spaces(&boss, &[]).await;
    for sp in [&open, &secret, &staff, &g.members()] {
        assert!(everything.contains(sp), "{sp} not in {everything:?}");
    }
    let as_bob = sign_in_as(&s, &bob, &g, ALL).await;
    let readable: Vec<String> = everything.iter().filter(|u| **u != secret && **u != staff).cloned().collect();
    assert_eq!(listed_spaces(&as_bob, &[]).await, readable);
    assert_eq!(listed_spaces(&as_bob, &[("spaceType", FORUM)]).await, vec![open]);
    // and the same for a session narrowed to one space type
    let narrow = sign_in_as(&s, &bob, &g, &format!("atproto space:{FORUM}?action=read")).await;
    let forums: Vec<String> = readable.iter().filter(|u| u.contains(FORUM)).cloned().collect();
    assert_eq!(listed_spaces(&narrow, &[]).await, forums);
}

/// vivarium `assertPolicyChange` (T19's last rule): opening a space to
/// anyone (`publicRead`) takes reading it under the policy it replaces,
/// even for a member who may update every space's policy.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn opening_a_space_to_anyone_takes_reading_it() {
    let s = spawn().await;
    let (alice, bob) = (person(&s, "alice").await, person(&s, "bob").await);
    let g = create_group(&s, &alice.did).await;
    join(&s, &bob, &g).await;
    let boss = sign_in_as(&s, &alice, &g, ALL).await;
    let lead = json!({"permissions": ["space:*?manage=update"], "canAssign": []});
    boss.put_record(&g.members(), "org.atgrp.role", "lead", lead).await.ok();
    put_member(&s, &alice, &g, &bob.did, &["lead", "member"]).await;
    let admin = json!({"role": "admin", "read": true, "write": true});
    let member = json!({"role": "member", "read": true});
    let read = create_forum(&boss, policy(json!([admin, member]), json!({})), "read").await;
    let staff = create_forum(&boss, policy(json!([admin]), json!({})), "staff").await;
    let as_bob = sign_in_as(&s, &bob, &g, ALL).await;
    let update = |space: String, grants: J, extra: J| {
        as_bob.post("com.atproto.space.updateSpace", json!({"space": space, "policy": policy(grants, extra)}))
    };
    let r = update(staff.clone(), json!([admin]), json!({"publicRead": true})).await;
    r.err(403, "NotAuthorized");
    assert!(r.text().contains("open it to anyone"), "{}", r.text());
    // the same update without opening it goes through: the rule is the refusal
    update(staff, json!([admin]), json!({})).await.ok();
    update(read.clone(), json!([admin, member]), json!({"publicRead": true})).await.ok();
    // and closing it again needs nothing more
    update(read, json!([admin, member]), json!({})).await.ok();
}
