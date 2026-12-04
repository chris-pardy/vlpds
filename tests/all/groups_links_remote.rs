//! Join links for people whose account is on another server (`--groups`,
//! 0032; src/xrpc/owner_signin.rs, src/xrpc/groups_links.rs): signing in at
//! their own server from the join page, the link redeemed for their DID, the
//! confirmation written at their server before the token is revoked, the
//! visitor session (refused everywhere but the join page's two methods),
//! leaving the same way, a callback that can't be replayed, and the
//! fallbacks: a server refusing the space scope, or without Spaces.
//!
//! Two servers share a PLC directory: `host` runs the groups (with
//! `--groups` alone, not `--controlled-accounts`), `there` holds the
//! person's account. `there` is reached only through a [`Proxy`] (its
//! public URL), which logs each call and can refuse a sign-in's space scope
//! the way a server without them would.
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::response::IntoResponse;

use crate::common::*;
use crate::oauth::{csrf_of, enc, hidden_field, Browser, Srv};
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

/// The person's server as the world sees it: every call logged (`METHOD
/// path status`), each pushed request's (client_id, scope) kept, and, with
/// `refuse` set, a pushed request naming a space scope (in its scope or its
/// client's) refused with that error.
#[derive(Clone)]
struct Proxy {
    url: String,
    log: Arc<parking_lot::Mutex<Vec<String>>>,
    pars: Arc<parking_lot::Mutex<Vec<(String, String)>>>,
    refuse: Arc<parking_lot::Mutex<Option<&'static str>>>,
}

impl Proxy {
    async fn bind() -> (Proxy, tokio::net::TcpListener) {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", l.local_addr().unwrap());
        (Proxy { url, log: Default::default(), pars: Default::default(), refuse: Default::default() }, l)
    }

    fn serve(&self, l: tokio::net::TcpListener, to: String) {
        use axum::extract::Request;
        let http = reqwest::Client::builder().redirect(reqwest::redirect::Policy::none()).build().unwrap();
        let me = self.clone();
        let router = axum::Router::new().fallback(move |req: Request| {
            let (http, me, to) = (http.clone(), me.clone(), to.clone());
            async move {
                let (parts, body) = req.into_parts();
                let bytes = axum::body::to_bytes(body, 64 << 20).await.unwrap();
                let path = parts.uri.path().to_string();
                let pq = parts.uri.path_and_query().map(|p| p.as_str().to_string()).unwrap_or(path.clone());
                if path == "/oauth/par" {
                    let form = vlpds::oauth::util::parse_form(std::str::from_utf8(&bytes).unwrap());
                    let get = |k: &str| form.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone()).unwrap_or_default();
                    let (cid, scope) = (get("client_id"), get("scope"));
                    me.pars.lock().push((cid.clone(), scope.clone()));
                    let refuse = *me.refuse.lock();
                    if let Some(code) = refuse.filter(|_| cid.contains("space:") || scope.contains("space:")) {
                        me.log.lock().push(format!("{} {path} 400", parts.method));
                        let b = json!({"error": code, "error_description": "Unsupported scope"});
                        return (axum::http::StatusCode::BAD_REQUEST, axum::Json(b)).into_response();
                    }
                }
                let mut rb = http.request(parts.method.clone(), format!("{to}{pq}")).body(bytes.to_vec());
                for (k, v) in &parts.headers {
                    if !matches!(k.as_str(), "host" | "content-length" | "accept-encoding") {
                        rb = rb.header(k, v);
                    }
                }
                let r = rb.send().await.unwrap();
                me.log.lock().push(format!("{} {path} {}", parts.method, r.status().as_u16()));
                let mut out = axum::http::Response::builder().status(r.status().as_u16());
                for (k, v) in r.headers() {
                    if !matches!(k.as_str(), "content-length" | "transfer-encoding" | "connection") {
                        out = out.header(k, v);
                    }
                }
                out.body(axum::body::Body::from(r.bytes().await.unwrap())).unwrap()
            }
        });
        tokio::spawn(async move { axum::serve(l, router).await.unwrap() });
    }

    /// The pushed requests since `from`, as (client_id, scope), each once
    /// (a DPoP nonce asked for sends one twice).
    fn pars_since(&self, from: usize) -> Vec<(String, String)> {
        let mut v = self.pars.lock()[from..].to_vec();
        v.dedup();
        v
    }

    /// The calls logged since `from`, as `METHOD path status`.
    fn since(&self, from: usize) -> Vec<String> {
        self.log.lock()[from..].to_vec()
    }

    fn len(&self) -> usize {
        self.log.lock().len()
    }
}

/// The group host and the person's PDS (`spaces_there`: whether it runs
/// Spaces), behind its proxy.
async fn two_servers(spaces_there: bool) -> (TestServer, TestServer, Proxy) {
    let plc = vlpds::plc::mock::MockPlc::start().await;
    let rot = Arc::new(vlatproto::crypto::Keypair::generate());
    let did_web = |c: &mut vlpds::server::Config| {
        let port = c.public_url.rsplit(':').next().unwrap().to_string();
        c.service_did = format!("did:web:localhost%3A{port}");
    };
    let (u1, r1) = (plc.url.clone(), rot.clone());
    let host = TestServer::spawn_with(move |c| {
        crate::common::use_plc(c, u1, r1);
        c.spaces = true;
        c.groups = true;
        did_web(c);
    })
    .await;
    assert!(!host.app.config.controlled_accounts, "--groups alone");
    let (proxy, l) = Proxy::bind().await;
    let (u2, r2, public) = (plc.url.clone(), rot.clone(), proxy.url.clone());
    let there = TestServer::spawn_with(move |c| {
        crate::common::use_plc(c, u2, r2);
        c.public_url = public;
        c.spaces = spaces_there;
        did_web(c);
    })
    .await;
    proxy.serve(l, there.url.clone());
    std::mem::forget(plc);
    (host, there, proxy)
}

fn srv(t: &TestServer) -> Srv {
    let http = reqwest::Client::builder().redirect(reqwest::redirect::Policy::none()).build().unwrap();
    Srv { app: t.app.clone(), base: t.url.clone(), http }
}

/// `there` as a browser reaches it: through the proxy.
fn srv_via(t: &TestServer, p: &Proxy) -> Srv {
    Srv { base: p.url.clone(), ..srv(t) }
}

fn location(h: &reqwest::header::HeaderMap) -> String {
    h.get("location").expect("location").to_str().unwrap().to_string()
}

/// A browser at the group host: every cookie it's given.
#[derive(Default, Clone)]
struct Jar(BTreeMap<String, String>);

impl Jar {
    fn header(&self) -> String {
        self.0.iter().map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>().join("; ")
    }

    async fn send(&mut self, rb: reqwest::RequestBuilder) -> (u16, reqwest::header::HeaderMap, String) {
        let r = rb.header("cookie", self.header()).send().await.unwrap();
        let h = r.headers().clone();
        for sc in h.get_all("set-cookie") {
            let (k, v) = sc.to_str().unwrap().split(';').next().unwrap().split_once('=').unwrap();
            self.0.insert(k.to_string(), v.to_string());
        }
        (r.status().as_u16(), h, r.text().await.unwrap())
    }

    async fn get(&mut self, s: &TestServer, path: &str) -> (u16, reqwest::header::HeaderMap, String) {
        let url = if path.starts_with("http") { path.to_string() } else { format!("{}{path}", s.url) };
        self.send(srv(s).http.get(url)).await
    }

    /// An XRPC call from the host's own page (Fetch-Metadata) with `csrf`.
    async fn xrpc(&mut self, s: &TestServer, nsid: &str, body: Option<J>, csrf: Option<&str>) -> (u16, J) {
        let url = format!("{}/xrpc/{nsid}", s.url);
        let http = srv(s).http;
        let mut rb = match &body {
            Some(b) => http.post(url).json(b),
            None => http.get(url),
        };
        rb = rb.header("sec-fetch-site", "same-origin");
        if let Some(c) = csrf {
            rb = rb.header("x-vlpds-visit", c);
        }
        let (st, _, text) = self.send(rb).await;
        (st, serde_json::from_str(&text).unwrap_or(J::Null))
    }

    async fn peek(&mut self, s: &TestServer, g: &str, code: &str) -> J {
        let (st, j) =
            self.xrpc(s, &format!("vlpds.groups.getJoinLink?group={}&code={}", enc(g), enc(code)), None, None).await;
        assert_eq!(st, 200, "{j}");
        j
    }
}

fn join_query(g: &str, code: &str) -> String {
    format!("purpose=join&group={}&code={}", enc(g), enc(code))
}

fn leave_query(g: &str) -> String {
    format!("purpose=leave&group={}", enc(g))
}

/// Starts the sign-in at `host` for `query` (the join or leave page's),
/// signs `person` in at `there` and allows it: the way back to the host.
/// The page's field takes a handle; a DID is what resolves between these
/// two test servers.
async fn sign_in_there(host: &TestServer, there: &Srv, jar: &mut Jar, person: &TestAccount, query: &str) -> String {
    let (st, h, body) = jar.get(host, &format!("/oauth/owner/start?identifier={}&{query}", enc(&person.did))).await;
    assert_eq!(st, 303, "{body}");
    let to = location(&h);
    assert!(to.starts_with(&format!("{}/oauth/authorize?", there.base)), "{to}");
    let mut b2 = Browser::default();
    let (st, _, html) = b2.get(there, &to).await;
    assert_eq!(st, 200, "{html}");
    let ru = hidden_field(&html, "request_uri").unwrap();
    let (st, _, html) = b2.sign_in(there, &ru, &csrf_of(&html), &person.did, PASSWORD).await;
    assert_eq!(st, 200, "{html}");
    assert!(html.contains("Authorize access"), "{html}");
    let consent = [("request_uri", ru.as_str()), ("csrf", &csrf_of(&html)), ("did", &person.did), ("action", "allow")];
    let (st, h, body) = b2.post(there, "/oauth/authorize/consent", &consent).await;
    assert_eq!(st, 303, "{body}");
    let back = location(&h);
    assert!(back.starts_with(&format!("{}/oauth/owner/callback?", host.url)), "{back}");
    back
}

/// Signs in at `there` for `query` and comes back: where the browser lands.
async fn round_trip(host: &TestServer, there: &Srv, jar: &mut Jar, who: &TestAccount, query: &str) -> String {
    let back = sign_in_there(host, there, jar, who, query).await;
    let (st, h, body) = jar.get(host, &back).await;
    assert_eq!(st, 303, "{body}");
    location(&h)
}

async fn post(s: &TestServer, a: &TestAccount, nsid: &str, body: J) -> Resp {
    s.xrpc.post(&format!("vlpds.groups.{nsid}"), &body, &a.auth()).await
}

/// A group `founder` makes on the account page: its DID.
async fn make(s: &TestServer, founder: &TestAccount, extra: J) -> String {
    let mut body = json!({"handle": unique_name("grp"), "displayName": "Garden Club"});
    body.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
    post(s, founder, "createGroup", body).await.ok()["did"].as_str().unwrap().to_string()
}

async fn link(s: &TestServer, a: &TestAccount, g: &str, extra: J) -> (String, String) {
    let mut body = json!({"group": g});
    body.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
    let l = post(s, a, "createJoinLink", body).await.ok();
    (l["code"].as_str().unwrap().to_string(), l["link"]["id"].as_str().unwrap().to_string())
}

async fn uses(s: &TestServer, a: &TestAccount, g: &str, id: &str) -> u64 {
    let l = s.xrpc.get("vlpds.groups.listJoinLinks", &[("group", g)], &a.auth()).await.ok();
    l["links"].as_array().unwrap().iter().find(|l| l["id"] == id).unwrap()["uses"].as_u64().unwrap()
}

async fn roles_at(host: &TestServer, g: &str, did: &str) -> Option<Vec<String>> {
    let view = GroupView::load(&host.app, g).await.must();
    view.membership(did).await.must().map(|m| {
        let mut r = m.roles;
        r.sort();
        r
    })
}

/// Whose confirmation the group's host has heard of.
async fn confirmed_at_host(host: &TestServer, g: &str) -> std::collections::BTreeSet<String> {
    let view = GroupView::load(&host.app, g).await.must();
    view.writers_with_records(&members_space(g)).await.must()
}

/// Whether `did`'s confirmation for `g` is in their repo at `there`.
async fn confirmation_there(there: &TestServer, did: &str, g: &str) -> bool {
    let p = there.app.partition(did).ok().unwrap();
    let sid = vlpds::state::space_id(&members_space(g).uri());
    let k = vlpds::state::space_record_key(did, &sid, "org.atgrp.confirmation/self");
    p.db.get(k).await.unwrap().is_some()
}

/// The getGroup row of `did`, as `as_` sees it.
async fn member_row(host: &TestServer, as_: &TestAccount, g: &str, did: &str) -> J {
    let gg = host.xrpc.get("vlpds.groups.getGroup", &[("group", g)], &as_.auth()).await.ok();
    gg["members"].as_array().unwrap().iter().find(|m| m["did"] == json!(did)).unwrap_or_else(|| panic!("{gg}")).clone()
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

fn position(log: &[String], prefix: &str) -> usize {
    log.iter().position(|l| l.starts_with(prefix)).unwrap_or_else(|| panic!("no {prefix} in {log:#?}"))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_person_elsewhere_joins_with_a_link_and_leaves() {
    let (host, there, proxy) = two_servers(true).await;
    let t = srv_via(&there, &proxy);
    let alice = host.create_account("rlalice").await;
    let bob = there.create_account("rlbob").await;
    // an approval group: the link lets him in all the same
    let g = make(&host, &alice, json!({"joinPolicy": "approval"})).await;
    post(&host, &alice, "putRole", json!({"group": g, "id": "helper", "displayName": "Helper"})).await.ok();
    let (code, id) = link(&host, &alice, &g, json!({"roles": ["helper"], "maxUses": 5})).await;

    // the join page's "Join with an account on another server"
    let mut jar = Jar::default();
    let from = proxy.len();
    let back = sign_in_there(&host, &t, &mut jar, &bob, &join_query(&g, &code)).await;
    let (st, h, body) = jar.get(&host, &back).await;
    assert_eq!(st, 303, "{body}");
    let to = location(&h);
    assert!(to.starts_with(&format!("/groups/join/{}/", enc(&g))) && to.ends_with("?joined=1"), "{to}");
    let visit = h.get_all("set-cookie").iter().map(|v| v.to_str().unwrap()).find(|c| c.starts_with("vlpds-visit="));
    let visit = visit.expect("a visitor session");
    assert!(visit.contains("HttpOnly") && visit.contains("SameSite=Strict") && visit.contains("Path=/xrpc"), "{visit}");

    // the confirmation written with the token, and the token revoked after
    let log = proxy.since(from);
    let par = position(&log, "POST /oauth/par 201");
    let put = position(&log, "POST /xrpc/com.atproto.space.putRecord 200");
    let revoke = position(&log, "POST /oauth/revoke 200");
    assert!(par < put && put < revoke, "{log:#?}");

    // admitted with the default roles and the link's; a use spent
    assert_eq!(roles_at(&host, &g, &bob.did).await.unwrap(), ["helper", "member"]);
    assert_eq!(uses(&host, &alice, &g, &id).await, 1);
    // his confirmation, written at his server with his token, and heard of here
    assert!(confirmation_there(&there, &bob.did, &g).await);
    eventually("bob's confirmation at the host", || async { confirmed_at_host(&host, &g).await.contains(&bob.did) })
        .await;
    assert_eq!(member_row(&host, &alice, &g, &bob.did).await["confirmed"], json!(true));

    // the replayed callback does nothing
    let (st, _, body) = jar.get(&host, &back).await;
    assert_eq!(st, 400, "{body}");
    assert!(body.contains("expired or was already used"), "{body}");
    assert_eq!(uses(&host, &alice, &g, &id).await, 1);

    // the join page as him: in, confirmed
    let p = jar.peek(&host, &g, &code).await;
    assert_eq!(p["viewer"]["did"], json!(bob.did), "{p}");
    assert_eq!((p["viewer"]["member"].clone(), p["viewer"]["confirmed"].clone()), (json!(true), json!(true)));
    // without the visitor session, no viewer
    let anon = host.xrpc.get("vlpds.groups.getJoinLink", &[("group", &g), ("code", &code)], &Auth::None).await.ok();
    assert!(anon.get("viewer").is_none(), "{anon}");

    // signing in again with the same link: already in, no use spent
    let to = round_trip(&host, &t, &mut jar, &bob, &join_query(&g, &code)).await;
    assert!(to.ends_with("?joined=1"), "{to}");
    assert_eq!(uses(&host, &alice, &g, &id).await, 1);

    // leaving: the same sign-in from the leave page; the confirmation
    // deleted with the token, and the token revoked after
    let from = proxy.len();
    let to = round_trip(&host, &t, &mut jar, &bob, &leave_query(&g)).await;
    assert_eq!(to, format!("/groups/leave/{}?left=1", enc(&g)));
    let log = proxy.since(from);
    let del = position(&log, "POST /xrpc/com.atproto.space.deleteRecord 200");
    assert!(del < position(&log, "POST /oauth/revoke 200"), "{log:#?}");
    assert!(roles_at(&host, &g, &bob.did).await.is_none());
    assert!(!confirmation_there(&there, &bob.did, &g).await, "his confirmation is deleted at his server");
    let p = jar.peek(&host, &g, &code).await;
    assert_eq!(p["viewer"]["member"], json!(false), "{p}");
    // leaving again: not a member
    let to = round_trip(&host, &t, &mut jar, &bob, &leave_query(&g)).await;
    assert_eq!(to, format!("/groups/leave/{}?error=NotAMember", enc(&g)));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn links_that_dont_work_and_the_visitor_session_elsewhere() {
    let (host, there, proxy) = two_servers(true).await;
    let t = srv_via(&there, &proxy);
    let alice = host.create_account("rvalice").await;
    let bob = there.create_account("rvbob").await;
    let g = make(&host, &alice, json!({"joinPolicy": "invite"})).await;

    // a link someone else used up, and a revoked one: back to the page
    // before any sign-in, nothing spent
    let (single, single_id) = link(&host, &alice, &g, json!({"maxUses": 1})).await;
    let carol = host.create_account("rvcarol").await;
    post(&host, &carol, "joinByLink", json!({"group": g, "code": single})).await.ok();
    let (revoked, revoked_id) = link(&host, &alice, &g, json!({})).await;
    post(&host, &alice, "revokeJoinLink", json!({"group": g, "id": revoked_id})).await.ok();
    let mut jar = Jar::default();
    for (c, err) in [(&single, "JoinLinkUsedUp"), (&revoked, "JoinLinkNotFound")] {
        let start = format!("/oauth/owner/start?identifier={}&{}", enc(&bob.did), join_query(&g, c));
        let (st, h, _) = jar.get(&host, &start).await;
        assert_eq!(st, 303);
        assert!(location(&h).ends_with(&format!("?error={err}")), "{}", location(&h));
    }
    assert!(proxy.pars.lock().is_empty());
    assert_eq!(uses(&host, &alice, &g, &single_id).await, 1);

    // a link that expires while he's signing in: refused on the way back
    let soon = (chrono::Utc::now() + chrono::Duration::milliseconds(2500)).to_rfc3339();
    let (expiring, _) = link(&host, &alice, &g, json!({"expiresAt": soon})).await;
    let back = sign_in_there(&host, &t, &mut jar, &bob, &join_query(&g, &expiring)).await;
    tokio::time::sleep(Duration::from_millis(2700)).await;
    let (_, h, _) = jar.get(&host, &back).await;
    assert!(location(&h).ends_with("?error=JoinLinkExpired"), "{}", location(&h));
    assert!(roles_at(&host, &g, &bob.did).await.is_none());
    assert!(!confirmation_there(&there, &bob.did, &g).await);

    // the visitor session: the join page's state as him, with a CSRF token
    let p = jar.peek(&host, &g, &single).await;
    assert_eq!(p["viewer"]["member"], json!(false), "{p}");
    let csrf = p["viewer"]["csrf"].as_str().unwrap().to_string();

    // refused by everything else, with its cookie and token
    for (nsid, body) in [
        ("com.atproto.server.getSession", None),
        ("vlpds.groups.listMyGroups", None),
        (
            "com.atproto.repo.createRecord",
            Some(json!({"repo": bob.did, "collection": "app.bsky.feed.post",
                "record": {"$type": "app.bsky.feed.post", "text": "hi", "createdAt": "2026-01-01T00:00:00Z"}})),
        ),
        ("vlpds.groups.leave", Some(json!({"group": g}))),
        ("vlpds.groups.createJoinLink", Some(json!({"group": g}))),
        ("vlpds.groups.getGroup?group=x", None),
    ] {
        let (st, j) = jar.xrpc(&host, nsid, body, Some(&csrf)).await;
        assert!(st == 401 || st == 400, "{nsid}: {st} {j}");
    }

    // joinByLink takes it: only from this server's page, with the token
    let (code, id) = link(&host, &alice, &g, json!({})).await;
    let body = json!({"group": g, "code": code});
    let (st, _) = jar.xrpc(&host, "vlpds.groups.joinByLink", Some(body.clone()), None).await;
    assert_eq!(st, 401);
    let (st, _) = jar.xrpc(&host, "vlpds.groups.joinByLink", Some(body.clone()), Some("forged")).await;
    assert_eq!(st, 401);
    let rb = srv(&host).http.post(format!("{}/xrpc/vlpds.groups.joinByLink", host.url)).json(&body);
    let (st, _, _) = jar.send(rb.header("x-vlpds-visit", &csrf).header("sec-fetch-site", "cross-site")).await;
    assert_eq!(st, 401);
    // nor in another browser: the session is bound to the device cookie
    let mut other = jar.clone();
    other.0.remove("vlpds-device");
    let (st, _) = other.xrpc(&host, "vlpds.groups.joinByLink", Some(body.clone()), Some(&csrf)).await;
    assert_eq!(st, 401);
    other.0.insert("vlpds-device".into(), "d".repeat(32));
    let (st, _) = other.xrpc(&host, "vlpds.groups.joinByLink", Some(body.clone()), Some(&csrf)).await;
    assert_eq!(st, 401);
    // a forged session
    let mut forged = jar.clone();
    let v = forged.0.get("vlpds-visit").unwrap().clone();
    let (payload, _) = v.split_once('.').unwrap();
    forged.0.insert("vlpds-visit".into(), format!("{payload}.AAAA"));
    assert!(forged.peek(&host, &g, &code).await.get("viewer").is_none());

    // expired, revoked and used-up links are refused to it, as to anyone
    for (c, err) in [(&expiring, "JoinLinkExpired"), (&revoked, "JoinLinkNotFound"), (&single, "JoinLinkUsedUp")] {
        let (st, j) =
            jar.xrpc(&host, "vlpds.groups.joinByLink", Some(json!({"group": g, "code": c})), Some(&csrf)).await;
        assert_eq!((st, j["error"].as_str()), (400, Some(err)), "{j}");
    }

    // a live one admits him (unconfirmed: the session holds no token of his server's)
    let (st, j) = jar.xrpc(&host, "vlpds.groups.joinByLink", Some(body.clone()), Some(&csrf)).await;
    assert_eq!(st, 200, "{j}");
    assert_eq!(j["status"], "admitted");
    assert_eq!(roles_at(&host, &g, &bob.did).await.unwrap(), ["member"]);
    assert_eq!(uses(&host, &alice, &g, &id).await, 1);
    let p = jar.peek(&host, &g, &code).await;
    assert_eq!((p["viewer"]["member"].clone(), p["viewer"]["confirmed"].clone()), (json!(true), json!(false)));
    // again: in already, no use spent
    let (st, _) = jar.xrpc(&host, "vlpds.groups.joinByLink", Some(body), Some(&csrf)).await;
    assert_eq!(st, 200);
    assert_eq!(uses(&host, &alice, &g, &id).await, 1);

    // a callback from another browser, or with a made-up state, does nothing
    let mut b3 = Jar::default();
    let back = sign_in_there(&host, &t, &mut jar, &bob, &leave_query(&g)).await;
    let (st, _, body) = b3.get(&host, &back).await;
    assert_eq!(st, 400, "{body}");
    assert!(roles_at(&host, &g, &bob.did).await.is_some());
    let (st, _, _) = jar.get(&host, "/oauth/owner/callback?state=aaaaaaaaaaaaaaaaaaaaaaaa&code=x").await;
    assert_eq!(st, 400);
    // the browser that started it still can, once
    let (st, h, _) = jar.get(&host, &back).await;
    assert_eq!((st, location(&h)), (303, format!("/groups/leave/{}?left=1", enc(&g))));
    assert!(roles_at(&host, &g, &bob.did).await.is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_server_refusing_the_space_scope_leaves_them_unconfirmed() {
    let (host, there, proxy) = two_servers(true).await;
    let t = srv_via(&there, &proxy);
    let alice = host.create_account("rralice").await;
    let g = make(&host, &alice, json!({})).await;
    let (code, id) = link(&host, &alice, &g, json!({"maxUses": 10})).await;
    // the scope refused, or the client metadata declaring it
    for (i, err) in ["invalid_scope", "invalid_client_metadata"].into_iter().enumerate() {
        let bob = there.create_account("rrbob").await;
        *proxy.refuse.lock() = Some(err);
        let mut jar = Jar::default();
        let (from, pars) = (proxy.len(), proxy.pars.lock().len());
        let to = round_trip(&host, &t, &mut jar, &bob, &join_query(&g, &code)).await;
        assert!(to.ends_with("?joined=1&unconfirmed=1"), "{to}");
        // asked again, as the client declaring `atproto` alone
        let log = proxy.since(from);
        assert!(position(&log, "POST /oauth/par 400") < position(&log, "POST /oauth/par 201"), "{log:#?}");
        assert!(position(&log, "POST /oauth/revoke 200") > position(&log, "POST /oauth/par 201"));
        let asked = proxy.pars_since(pars);
        assert_eq!(asked.len(), 2, "{asked:?}");
        assert!(asked[0].1.starts_with("atproto space:org.atgrp.members?"), "{asked:?}");
        assert_eq!(asked[1].1, "atproto");
        assert!(!asked[1].0.contains("space"), "{asked:?}");
        // in all the same, a use spent
        assert_eq!(roles_at(&host, &g, &bob.did).await.unwrap(), ["member"]);
        assert_eq!(uses(&host, &alice, &g, &id).await, i as u64 + 1);
        assert!(!confirmation_there(&there, &bob.did, &g).await);
        let p = jar.peek(&host, &g, &code).await;
        assert_eq!((p["viewer"]["member"].clone(), p["viewer"]["confirmed"].clone()), (json!(true), json!(false)));
        assert_eq!(member_row(&host, &alice, &g, &bob.did).await["confirmed"], json!(false));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_server_without_spaces_leaves_them_unconfirmed() {
    // their server runs no Spaces: it drops the space scope, and the write fails
    let (host, there, proxy) = two_servers(false).await;
    let t = srv_via(&there, &proxy);
    let alice = host.create_account("rnalice").await;
    let bob = there.create_account("rnbob").await;
    let g = make(&host, &alice, json!({})).await;
    let (code, id) = link(&host, &alice, &g, json!({})).await;
    let mut jar = Jar::default();
    let to = round_trip(&host, &t, &mut jar, &bob, &join_query(&g, &code)).await;
    assert!(to.ends_with("?joined=1&unconfirmed=1"), "{to}");
    // in all the same, a use spent
    assert_eq!(roles_at(&host, &g, &bob.did).await.unwrap(), ["member"]);
    assert_eq!(uses(&host, &alice, &g, &id).await, 1);
    let p = jar.peek(&host, &g, &code).await;
    assert_eq!((p["viewer"]["member"].clone(), p["viewer"]["confirmed"].clone()), (json!(true), json!(false)));
    // the group's page lists him as unconfirmed, its founder as confirmed
    eventually("alice's confirmation", || async { confirmed_at_host(&host, &g).await.contains(&alice.did) }).await;
    assert_eq!(member_row(&host, &alice, &g, &bob.did).await["confirmed"], json!(false));
    assert_eq!(member_row(&host, &alice, &g, &alice.did).await["confirmed"], json!(true));
    // leaving works; the confirmation there is nothing to delete
    let to = round_trip(&host, &t, &mut jar, &bob, &leave_query(&g)).await;
    assert_eq!(to, format!("/groups/leave/{}?left=1&kept=1", enc(&g)));
    assert!(roles_at(&host, &g, &bob.did).await.is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_sign_in_declares_and_asks_for_the_group_scopes() {
    let (host, there, proxy) = two_servers(true).await;
    let bob = there.create_account("rsbob").await;
    let alice = host.create_account("rsalice").await;
    let g = make(&host, &alice, json!({})).await;
    let (code, _) = link(&host, &alice, &g, json!({})).await;
    let join_scope = format!(
        "space:org.atgrp.members?authority={g}&skey=self&collection=org.atgrp.confirmation&action=create&action=update"
    );
    let leave_scope =
        format!("space:org.atgrp.members?authority={g}&skey=self&collection=org.atgrp.confirmation&action=delete");

    // a group's own client metadata, for a group here only
    let h = srv(&host);
    let m = h.get_json(&format!("/oauth/owner/groups/{g}/client-metadata.json")).await;
    assert_eq!(m["scope"], json!(format!("atproto {join_scope} {leave_scope}")), "{m}");
    assert_eq!(m["redirect_uris"], json!([format!("{}/oauth/owner/callback", host.url)]));
    let r = h.http.get(format!("{}/oauth/owner/groups/{}/client-metadata.json", host.url, alice.did)).send().await;
    assert_eq!(r.unwrap().status(), 404);
    let m = h.get_json("/oauth/owner/basic/client-metadata.json").await;
    assert_eq!(m["scope"], "atproto");
    // the owner's, as it was
    let m = h.get_json("/oauth/owner/client-metadata.json").await;
    assert_eq!(m["scope"], "atproto account:email transition:email");

    // one pushed request: the group's client (a loopback one on a dev
    // server, declaring the same), for its join scope
    let mut jar = Jar::default();
    let (st, h, _) =
        jar.get(&host, &format!("/oauth/owner/start?identifier={}&{}", enc(&bob.did), join_query(&g, &code))).await;
    assert_eq!(st, 303);
    let asked = proxy.pars_since(0);
    assert_eq!(asked.len(), 1, "{asked:?}");
    assert_eq!(asked[0].1, format!("atproto {join_scope}"));
    let to = location(&h);
    let q = |u: &str, k: &str| {
        let f = vlpds::oauth::util::parse_form(u.split_once('?').unwrap().1);
        f.into_iter().find(|(n, _)| n == k).unwrap().1
    };
    let cid = q(&to, "client_id");
    assert_eq!(cid, asked[0].0);
    assert_eq!(q(&cid, "scope"), format!("atproto {join_scope} {leave_scope}"));
    // and leaving asks for the delete
    let (st, _, _) =
        jar.get(&host, &format!("/oauth/owner/start?identifier={}&{}", enc(&bob.did), leave_query(&g))).await;
    assert_eq!(st, 303);
    assert_eq!(proxy.pars_since(0)[1].1, format!("atproto {leave_scope}"));

    // a link that can't be a code, and a DID here, go back to the page
    let start = format!("/oauth/owner/start?identifier={}&purpose=join&group={}&code=nope", enc(&bob.did), enc(&g));
    let (st, h, _) = jar.get(&host, &start).await;
    assert_eq!((st, location(&h)), (303, format!("/groups/join/{}/nope?error=JoinLinkNotFound", enc(&g))));
    let (st, h, _) =
        jar.get(&host, &format!("/oauth/owner/start?identifier={}&{}", enc(&alice.did), leave_query(&g))).await;
    assert_eq!((st, location(&h)), (303, format!("/groups/leave/{}?error=NotElsewhere", enc(&g))));
    // leaving a group that isn't one here
    let (st, h, _) =
        jar.get(&host, &format!("/oauth/owner/start?identifier={}&{}", enc(&bob.did), leave_query(&alice.did))).await;
    assert_eq!((st, location(&h)), (303, format!("/groups/leave/{}?error=GroupNotFound", enc(&alice.did))));
}
