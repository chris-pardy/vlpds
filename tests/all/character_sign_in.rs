//! Characters (`--controlled-accounts`) on the OAuth pages: a character
//! looks like any account until its owner signs in; then the login_hint or
//! the owner's choice decides which account the app gets.
use crate::oauth::*;
use serde_json::{json, Value as J};

async fn server() -> Srv {
    spawn_with(|c| {
        c.controlled_accounts = true;
        c.admin_token = "t0ken".into();
    })
    .await
}

/// (did, handle)
async fn character(s: &Srv, owner: &Account, name: &str) -> (String, String) {
    let handle = format!("{name}{}.vlpds.test", rand::random::<u32>() % 100000);
    let (st, j) =
        s.bearer(&owner.jwt, "vlpds.account.createControlledAccount", true, Some(json!({"handle": handle}))).await;
    assert_eq!(st, 200, "{j}");
    (j["did"].as_str().unwrap().into(), handle)
}

async fn admin(s: &Srv, nsid: &str, body: J) -> (u16, J) {
    let r = s
        .http
        .post(format!("{}/xrpc/{nsid}", s.base))
        .basic_auth("admin", Some("t0ken"))
        .json(&body)
        .send()
        .await
        .unwrap();
    (r.status().as_u16(), r.json().await.unwrap_or(J::Null))
}

async fn allow(s: &Srv, b: &mut Browser, ru: &str, html: &str, did: &str) -> Page {
    b.post(s, "/oauth/authorize/consent", &[("request_uri", ru), ("csrf", &csrf_of(html)), ("did", did), ("action", "allow")])
        .await
}

fn code_of(p: &Page) -> String {
    assert_eq!(p.0, 303, "{}", p.2);
    location_params(&p.1).1.get("code").expect("code").clone()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_character_signs_in_through_its_owner() {
    let s = server().await;
    let owner = create_account(&s, "owner").await;
    let (gob, gob_handle) = character(&s, &owner, "gob").await;
    let key = DpopKey::new();
    let f = Flow::loopback("atproto transition:generic", &key).with("login_hint", &gob_handle);
    let p = pkce();
    let ru = f.request_uri(&s, &p, "s").await;
    let mut b = Browser::default();

    // the sign-in page, as for any account: the handle filled in, the
    // owner line shown
    let (st, _, html) = b.authorize(&s, &f, &ru).await;
    assert_eq!(st, 200);
    assert!(html.contains("name=\"password\"") && html.contains(&gob_handle), "{html}");
    assert!(html.contains("Signing in to a character or pen name?"), "{html}");
    let csrf = csrf_of(&html);
    // the character itself has no password
    let (st, _, html) = b.sign_in(&s, &ru, &csrf, &gob_handle, PASSWORD).await;
    assert_eq!(st, 401);
    assert!(html.contains("Invalid handle or password"), "{html}");

    // its owner signs in: the hint names the character, so straight to its consent
    let (st, _, html) = b.sign_in(&s, &ru, &csrf, &owner.handle, PASSWORD).await;
    assert_eq!(st, 200, "{html}");
    assert!(html.contains("Authorize access") && html.contains("continuing as your character"), "{html}");
    assert!(html.contains(&gob_handle) && html.contains(&owner.handle), "{html}");
    let code = code_of(&allow(&s, &mut b, &ru, &html, &gob).await);
    let r = exchange(&s, &f, &code, &p, &[]).await;
    assert_eq!(r.body["sub"], json!(gob), "{}", r.body);
    let t = tokens(&r);

    // the token writes the character's repo, not the owner's
    let rec = json!({"$type": "app.bsky.feed.post", "text": "hp 7", "createdAt": "2024-01-01T00:00:00.000Z"});
    let w = |repo: &str| json!({"repo": repo, "collection": "app.bsky.feed.post", "record": rec});
    let r = xrpc_dpop(&s, &key, &t.access, "POST", "com.atproto.repo.createRecord", Some(w(&gob))).await;
    assert_eq!(r.status, 200, "{}", r.body);
    let r = xrpc_dpop(&s, &key, &t.access, "POST", "com.atproto.repo.createRecord", Some(w(&owner.did))).await;
    assert_ne!(r.status, 200, "{}", r.body);
    // and nothing in what the app sees names the owner
    let r = xrpc_dpop(&s, &key, &t.access, "GET", "com.atproto.server.getSession", None).await;
    assert_eq!(r.body["did"], json!(gob));
    assert!(!r.body.to_string().contains(&owner.did) && !r.body.to_string().contains("owner@"), "{}", r.body);

    // it refreshes while the owner controls it; detaching the owner ends it
    let rt = t.refresh.clone().unwrap();
    let r = refresh(&s, &f, &rt, &[]).await;
    assert_eq!(r.status, 200, "{}", r.body);
    let rt = r.body["refresh_token"].as_str().unwrap().to_string();
    let (st, j) = admin(&s, "vlpds.admin.setAccountControllers", json!({"did": gob, "controllers": []})).await;
    assert_eq!(st, 200, "{j}");
    let r = refresh(&s, &f, &rt, &[]).await;
    assert_eq!(r.status, 400, "{}", r.body);
    assert_eq!(r.body["error"], "invalid_grant");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_owner_picks_without_a_hint_and_a_hint_naming_it_skips_the_chooser() {
    let s = server().await;
    let owner = create_account(&s, "owner").await;
    let (gob, gob_handle) = character(&s, &owner, "gob").await;
    let key = DpopKey::new();
    let f = Flow::loopback("atproto", &key);
    let mut b = Browser::default();

    // no hint: after signing in, "Continue as" lists the owner and its characters
    let p = pkce();
    let ru = f.request_uri(&s, &p, "s").await;
    let (_, _, html) = b.authorize(&s, &f, &ru).await;
    let csrf = csrf_of(&html);
    let (st, _, html) = b.sign_in(&s, &ru, &csrf, &owner.handle, PASSWORD).await;
    assert_eq!(st, 200);
    assert!(html.contains("Continue as") && html.contains(&gob_handle) && html.contains(&owner.handle), "{html}");
    let (st, _, html) =
        b.post(&s, "/oauth/authorize/act-as", &[("request_uri", &ru), ("csrf", &csrf), ("did", &gob)]).await;
    assert_eq!(st, 200);
    assert!(html.contains("continuing as your character"), "{html}");
    let code = code_of(&allow(&s, &mut b, &ru, &html, &gob).await);
    assert_eq!(exchange(&s, &f, &code, &p, &[]).await.body["sub"], json!(gob));

    // the owner picks itself
    let p = pkce();
    let ru = f.request_uri(&s, &p, "s2").await;
    let (_, _, html) = b.authorize(&s, &f, &ru).await;
    // the device remembers the owner: its chooser, then the character chooser
    let html = if html.contains("Choose an account") {
        b.post(&s, "/oauth/authorize/select", &[("request_uri", &ru), ("csrf", &csrf_of(&html)), ("did", &owner.did)])
            .await
            .2
    } else {
        html
    };
    assert!(html.contains("Continue as"), "{html}");
    let (_, _, html) =
        b.post(&s, "/oauth/authorize/act-as", &[("request_uri", &ru), ("csrf", &csrf_of(&html)), ("did", &owner.did)])
            .await;
    assert!(html.contains("Authorize access") && !html.contains("your character"), "{html}");
    let code = code_of(&allow(&s, &mut b, &ru, &html, &owner.did).await);
    assert_eq!(exchange(&s, &f, &code, &p, &[]).await.body["sub"], json!(owner.did));

    // a hint naming the owner: no chooser
    let f2 = Flow::loopback("atproto", &key).with("login_hint", &owner.handle);
    let ru = f2.request_uri(&s, &pkce(), "s3").await;
    let (_, _, html) = b.authorize(&s, &f2, &ru).await;
    assert!(html.contains("Authorize access") && !html.contains("your character"), "{html}");

    // a hint naming the character, with the owner remembered here: straight to its consent
    let f3 = Flow::loopback("atproto", &key).with("login_hint", &gob_handle);
    let ru = f3.request_uri(&s, &pkce(), "s4").await;
    let (_, _, html) = b.authorize(&s, &f3, &ru).await;
    assert!(html.contains("continuing as your character") && html.contains(&gob_handle), "{html}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nobody_else_gets_a_character() {
    let s = server().await;
    let owner = create_account(&s, "owner").await;
    let (gob, gob_handle) = character(&s, &owner, "gob").await;
    let other = create_account(&s, "other").await;
    let key = DpopKey::new();
    let f = Flow::loopback("atproto", &key).with("login_hint", &gob_handle);
    let ru = f.request_uri(&s, &pkce(), "s").await;
    let mut b = Browser::default();
    let (_, _, html) = b.authorize(&s, &f, &ru).await;
    let csrf = csrf_of(&html);
    // someone else signs in: they get their own account, as with any hint
    let (_, _, html) = b.sign_in(&s, &ru, &csrf, &other.handle, PASSWORD).await;
    assert!(html.contains("Authorize access") && html.contains(&other.handle), "{html}");
    assert!(!html.contains("your character"), "{html}");
    // forged posts for the character are refused
    let (st, _, _) = b.post(&s, "/oauth/authorize/act-as", &[("request_uri", &ru), ("csrf", &csrf), ("did", &gob)]).await;
    assert_eq!(st, 401);
    let (st, _, _) = allow(&s, &mut b, &ru, &html, &gob).await;
    assert_eq!(st, 401);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_character_fails_sign_in_like_any_account() {
    let s = server().await;
    let owner = create_account(&s, "owner").await;
    let (_, gob_handle) = character(&s, &owner, "gob").await;
    let plain = create_account(&s, "plain").await;
    let key = DpopKey::new();
    let f = Flow::loopback("atproto", &key);
    let mut pages = Vec::new();
    for who in [&gob_handle, &plain.handle] {
        let ru = f.request_uri(&s, &pkce(), "s").await;
        let mut b = Browser::default();
        let (_, _, html) = b.authorize(&s, &f, &ru).await;
        let (st, _, html) = b.sign_in(&s, &ru, &csrf_of(&html), who, "not the password").await;
        // the page minus what differs per request (the identifier, csrf, request)
        let strip = |h: &str| {
            let mut h = h.replace(who.as_str(), "WHO").replace(&csrf_of(&html), "CSRF").replace(&enc(&ru), "RU").replace(&ru, "RU");
            for (a, z) in [("challenge\":\"", "\""), ("data-challenge=\"", "\"")] {
                while let Some(i) = h.find(a) {
                    let j = h[i + a.len()..].find(z).unwrap() + i + a.len();
                    h.replace_range(i..j + 1, "X");
                }
            }
            h
        };
        pages.push((st, strip(&html)));
        // createSession answers alike too
        let r = s
            .http
            .post(format!("{}/xrpc/com.atproto.server.createSession", s.base))
            .json(&json!({"identifier": who, "password": "not the password"}))
            .send()
            .await
            .unwrap();
        let st = r.status().as_u16();
        let j: J = r.json().await.unwrap();
        pages.push((st, j.to_string()));
    }
    assert_eq!(pages[0], pages[2]);
    assert_eq!(pages[1], pages[3]);
}
