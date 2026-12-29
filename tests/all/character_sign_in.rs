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
    b.post(
        s,
        "/oauth/authorize/consent",
        &[("request_uri", ru), ("csrf", &csrf_of(html)), ("did", did), ("action", "allow")],
    )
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
    let (_, _, html) = b
        .post(&s, "/oauth/authorize/act-as", &[("request_uri", &ru), ("csrf", &csrf_of(&html)), ("did", &owner.did)])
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
    let (st, _, _) =
        b.post(&s, "/oauth/authorize/act-as", &[("request_uri", &ru), ("csrf", &csrf), ("did", &gob)]).await;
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
            let mut h = h
                .replace(who.as_str(), "WHO")
                .replace(&csrf_of(&html), "CSRF")
                .replace(&enc(&ru), "RU")
                .replace(&ru, "RU");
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

/// Two servers on one PLC: `here` hosts the characters, `there` their owner.
async fn two_servers() -> (Srv, Srv) {
    two_servers_with(|_| {}).await
}

async fn two_servers_with(f: impl FnOnce(&mut vlpds::server::Config)) -> (Srv, Srv) {
    use std::sync::Arc;
    let plc = vlpds::plc::mock::MockPlc::start().await;
    let rot = Arc::new(vlatproto::crypto::Keypair::generate());
    let (u1, r1) = (plc.url.clone(), rot.clone());
    let here = spawn_with(move |c| {
        crate::common::use_plc(c, u1, r1);
        c.controlled_accounts = true;
        c.admin_token = "t0ken".into();
        f(c);
    })
    .await;
    let (u2, r2) = (plc.url.clone(), rot.clone());
    let there = spawn_with(move |c| {
        crate::common::use_plc(c, u2, r2);
        c.service_did = "did:web:there.test".into();
    })
    .await;
    std::mem::forget(plc);
    (here, there)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_owner_on_another_server_signs_in_there() {
    let (here, there) = two_servers().await;
    // the owner, on the other server, with a confirmed email
    let owner = create_account(&there, "remote").await;
    there.bearer(&owner.jwt, "com.atproto.server.requestEmailConfirmation", true, Some(json!({}))).await;
    let tok = dev_mail_token(&there, "remote@example.com", "confirm_email").await;
    let (st, j) = there
        .bearer(
            &owner.jwt,
            "com.atproto.server.confirmEmail",
            true,
            Some(json!({"email": "remote@example.com", "token": tok})),
        )
        .await;
    assert_eq!(st, 200, "{j}");
    // a character here, converted to be driven by it
    let gob = create_account(&here, "gob").await;
    let (st, j) = admin(
        &here,
        "vlpds.admin.setAccountControllers",
        json!({"did": gob.did, "controllers": [owner.did], "removePassword": true}),
    )
    .await;
    assert_eq!(st, 200, "{j}");

    // the lookup: elsewhere for the owner, nothing for accounts here
    let w = here.get_json(&format!("/oauth/owner/where?identifier={}", enc(&owner.did))).await;
    assert!(w["host"].is_string(), "{w}");
    for local in [&gob.did, &gob.handle] {
        let w = here.get_json(&format!("/oauth/owner/where?identifier={}", enc(local))).await;
        assert_eq!(w, json!({}));
    }

    // an app asks for the character
    let key = DpopKey::new();
    let f = Flow::loopback("atproto", &key).with("login_hint", &gob.handle);
    let p = pkce();
    let ru = f.request_uri(&here, &p, "s").await;
    let mut b = Browser::default();
    let (_, h, html) = b.authorize(&here, &f, &ru).await;
    let csp = h.get("content-security-policy").unwrap().to_str().unwrap().to_string();
    assert!(csp.contains("connect-src 'self'") && html.contains("/oauth/owner/where"), "{csp}");
    // the owner's identifier, any password: off to its own server
    let (st, h, body) = b.sign_in(&here, &ru, &csrf_of(&html), &owner.did, "typed by mistake").await;
    assert_eq!(st, 303, "{body}");
    let to = h.get("location").unwrap().to_str().unwrap().to_string();
    assert!(to.starts_with(&format!("{}/oauth/authorize?", there.base)), "{to}");

    // there: sign in and allow (its own browser: cookies don't care about ports)
    let mut b2 = Browser::default();
    let (st, _, html) = b2.get(&there, &to).await;
    assert_eq!(st, 200, "{html}");
    let ru2 = hidden_field(&html, "request_uri").unwrap();
    let (st, _, html) = b2.sign_in(&there, &ru2, &csrf_of(&html), &owner.handle, PASSWORD).await;
    assert_eq!(st, 200, "{html}");
    assert!(html.contains("Authorize access"), "{html}");
    let (st, h, body) = b2
        .post(
            &there,
            "/oauth/authorize/consent",
            &[("request_uri", &ru2), ("csrf", &csrf_of(&html)), ("did", &owner.did), ("action", "allow")],
        )
        .await;
    assert_eq!(st, 303, "{body}");
    let back = h.get("location").unwrap().to_str().unwrap().to_string();
    assert!(back.starts_with(&format!("{}/oauth/owner/callback?", here.base)), "{back}");

    // back here: the hint names its character, so straight to its consent
    let (st, _, html) = b.get(&here, &back).await;
    assert_eq!(st, 200, "{html}");
    assert!(html.contains("Authorize access") && html.contains("continuing as your character"), "{html}");
    let code = code_of(&allow(&here, &mut b, &ru, &html, &gob.did).await);
    let r = exchange(&here, &f, &code, &p, &[]).await;
    assert_eq!(r.body["sub"], json!(gob.did), "{}", r.body);

    // the owner's confirmed email is where the character's mail goes now
    let row = match here.app.get_private(&format!("_controls:{}", owner.did), "contact").await {
        Ok(Some(r)) => r,
        _ => panic!("the owner's email is kept"),
    };
    let row: J = serde_json::from_slice(&row).unwrap();
    assert_eq!(row["email"], json!("remote@example.com"));

    // with no hint, the remote owner gets only its characters (no "You")
    let f2 = Flow::loopback("atproto", &key);
    let ru = f2.request_uri(&here, &pkce(), "s2").await;
    let (_, _, html) = b.authorize(&here, &f2, &ru).await;
    let html = if html.contains("Choose an account") {
        b.post(
            &here,
            "/oauth/authorize/select",
            &[("request_uri", &ru), ("csrf", &csrf_of(&html)), ("did", &owner.did)],
        )
        .await
        .2
    } else {
        html
    };
    assert!(
        html.contains("Continue as") && html.contains(&gob.handle) && !html.contains("<div class=\"muted\">You</div>"),
        "{html}"
    );
    // and it can't consent as itself here
    let (st, _, _) = b
        .post(&here, "/oauth/authorize/act-as", &[("request_uri", &ru), ("csrf", &csrf_of(&html)), ("did", &owner.did)])
        .await;
    assert_ne!(st, 303);
    let (st, _, _) = allow(&here, &mut b, &ru, &html, &owner.did).await;
    assert_eq!(st, 401);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_owner_on_another_server_uses_the_account_page() {
    let (here, there) = two_servers().await;
    let owner = create_account(&there, "remote").await;
    let gob = create_account(&here, "gob").await;
    let (st, j) = admin(
        &here,
        "vlpds.admin.setAccountControllers",
        json!({"did": gob.did, "controllers": [owner.did], "removePassword": true}),
    )
    .await;
    assert_eq!(st, 200, "{j}");

    // the account page's "Continue at …"
    let mut b = Browser::default();
    let (st, h, body) = b.get(&here, &format!("{}/oauth/owner/start?identifier={}", here.base, enc(&owner.did))).await;
    assert_eq!(st, 303, "{body}");
    let to = h.get("location").unwrap().to_str().unwrap().to_string();
    let mut b2 = Browser::default();
    let (_, _, html) = b2.get(&there, &to).await;
    let ru2 = hidden_field(&html, "request_uri").unwrap();
    let (_, _, html) = b2.sign_in(&there, &ru2, &csrf_of(&html), &owner.handle, PASSWORD).await;
    let (st, h, _) = b2
        .post(
            &there,
            "/oauth/authorize/consent",
            &[("request_uri", &ru2), ("csrf", &csrf_of(&html)), ("did", &owner.did), ("action", "allow")],
        )
        .await;
    assert_eq!(st, 303);
    let back = h.get("location").unwrap().to_str().unwrap().to_string();
    let (st, h, body) = b.get(&here, &back).await;
    assert_eq!(st, 303, "{body}");
    assert_eq!(h.get("location").unwrap(), "/account?signin=owner");

    // the page picks it up, once
    let pick = || {
        let mut rb = here.http.post(format!("{}/xrpc/vlpds.account.createOwnerSession", here.base));
        rb = rb.header("sec-fetch-site", "same-origin").header("cookie", b.cookie.clone().unwrap());
        rb.send()
    };
    let r = pick().await.unwrap();
    assert_eq!(r.status(), 200);
    let s: J = r.json().await.unwrap();
    assert_eq!(s["did"], json!(owner.did));
    assert_eq!(s["remoteOwner"], json!(true));
    let tok = s["accessJwt"].as_str().unwrap().to_string();
    assert_eq!(pick().await.unwrap().status(), 401);

    // it lists its characters and opens a full session of one
    let (st, j) = here.bearer(&tok, "vlpds.account.listControlledAccounts", false, None).await;
    assert_eq!(st, 200, "{j}");
    assert_eq!(j["accounts"][0]["did"], json!(gob.did));
    let (st, j) =
        here.bearer(&tok, "vlpds.account.createControlledSession", true, Some(json!({"account": gob.did}))).await;
    assert_eq!(st, 200, "{j}");
    let g = j["accessJwt"].as_str().unwrap().to_string();
    let (st, j) = here.bearer(&g, "com.atproto.server.createAppPassword", true, Some(json!({"name": "game"}))).await;
    assert_eq!(st, 200, "{j}");
    // nothing else takes the owner token
    let (st, _) = here.bearer(&tok, "com.atproto.server.getSession", false, None).await;
    assert!(st == 400 || st == 401, "{st}");
    let (st, _) =
        here.bearer(&tok, "vlpds.account.createControlledAccount", true, Some(json!({"handle": "x.vlpds.test"}))).await;
    assert_ne!(st, 200);
}

/// Signs `owner` in to `here`'s account page through its own server; what
/// createOwnerSession answers.
async fn owner_session(here: &Srv, there: &Srv, owner: &Account) -> (u16, J) {
    let mut b = Browser::default();
    let (st, h, body) = b.get(here, &format!("{}/oauth/owner/start?identifier={}", here.base, enc(&owner.did))).await;
    assert_eq!(st, 303, "{body}");
    let mut b2 = Browser::default();
    let (_, _, html) = b2.get(there, h.get("location").unwrap().to_str().unwrap()).await;
    let ru = hidden_field(&html, "request_uri").unwrap();
    let (_, _, html) = b2.sign_in(there, &ru, &csrf_of(&html), &owner.handle, PASSWORD).await;
    let form =
        [("request_uri", ru.as_str()), ("csrf", &csrf_of(&html)), ("did", owner.did.as_str()), ("action", "allow")];
    let (_, h, body) = b2.post(there, "/oauth/authorize/consent", &form).await;
    let back = h.get("location").unwrap_or_else(|| panic!("{body}")).to_str().unwrap().to_string();
    assert_eq!(b.get(here, &back).await.0, 303);
    let r = here.http.post(format!("{}/xrpc/vlpds.account.createOwnerSession", here.base));
    let r = r.header("sec-fetch-site", "same-origin").header("cookie", b.cookie.clone().unwrap()).send().await.unwrap();
    (r.status().as_u16(), r.json().await.unwrap())
}

/// Managed accounts: a controller elsewhere the operator approved comes in
/// with no account here, to create its first.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_approved_owner_on_another_server_creates_its_first_managed_account() {
    let (here, there) = two_servers_with(|c| c.managed_accounts = true).await;
    let owner = create_account(&there, "remote").await;
    there.bearer(&owner.jwt, "com.atproto.server.requestEmailConfirmation", true, Some(json!({}))).await;
    let token = dev_mail_token(&there, "remote@example.com", "confirm_email").await;
    let body = json!({"email": "remote@example.com", "token": token});
    assert_eq!(there.bearer(&owner.jwt, "com.atproto.server.confirmEmail", true, Some(body)).await.0, 200);
    let contact = async || here.app.get_private(&format!("_controls:{}", owner.did), "contact").await.ok().flatten();

    // neither grant, or one alone: turned away, and no address kept
    let approval = |yes: bool| json!({"did": owner.did, "approved": yes});
    let limit = |n: Option<u32>| json!({"did": owner.did, "limit": n});
    let no = async || {
        let (st, j) = owner_session(&here, &there, &owner).await;
        assert_eq!((st, &j["error"]), (400, &json!("NoAccounts")), "{j}");
        assert!(contact().await.is_none());
    };
    no().await;
    assert_eq!(admin(&here, "vlpds.admin.setManagedAccountApproval", approval(true)).await.0, 200);
    no().await;
    assert_eq!(admin(&here, "vlpds.admin.setManagedAccountApproval", approval(false)).await.0, 200);
    assert_eq!(admin(&here, "vlpds.admin.setControlledAccountLimit", limit(Some(1))).await.0, 200);
    no().await;

    // both: in, with nothing here yet
    assert_eq!(admin(&here, "vlpds.admin.setManagedAccountApproval", approval(true)).await.0, 200);
    let (st, s) = owner_session(&here, &there, &owner).await;
    assert_eq!((st, &s["did"], &s["remoteOwner"]), (200, &json!(owner.did), &json!(true)), "{s}");
    let tok = s["accessJwt"].as_str().unwrap();
    let (_, j) = here.bearer(tok, "vlpds.account.listControlledAccounts", false, None).await;
    assert_eq!((&j["accounts"], &j["mayManage"], &j["limit"]), (&json!([]), &json!(true), &json!(1)), "{j}");

    // it creates one, sets it up, and is where its mail goes
    let create = |handle: &str| json!({"handle": handle, "managed": true});
    let nsid = "vlpds.account.createControlledAccount";
    let (st, kid) = here.bearer(tok, nsid, true, Some(create("wren.vlpds.test"))).await;
    assert_eq!((st, &kid["controllers"]), (200, &json!([owner.did])), "{kid}");
    let of = json!({"account": kid["did"]});
    let (st, j) = here.bearer(tok, "vlpds.account.createManagedSetupLink", true, Some(of.clone())).await;
    assert!(st == 200 && j["url"].is_string(), "{j}");
    let (st, j) = here.bearer(tok, "vlpds.account.createControlledSession", true, Some(of)).await;
    assert_eq!((st, &j["did"]), (200, &kid["did"]), "{j}");
    let row: J = serde_json::from_slice(&contact().await.expect("its email is kept")).unwrap();
    assert_eq!(row["email"], json!("remote@example.com"));

    // no more than its limit; approval withdrawn, it still reaches the one it has
    assert_eq!(here.bearer(tok, nsid, true, Some(create("two.vlpds.test"))).await.1["error"], "ControlledAccountLimit");
    assert_eq!(admin(&here, "vlpds.admin.setManagedAccountApproval", approval(false)).await.0, 200);
    assert_eq!(owner_session(&here, &there, &owner).await.0, 200);
}
