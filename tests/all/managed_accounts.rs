//! Managed accounts (`--managed-accounts`, src/xrpc/managed.rs): which apps
//! may sign in, what their tokens carry, and that nothing but a controller
//! or the operator gets around it.
use crate::oauth::*;
use serde_json::{json, Value as J};

const REDIRECT: &str = "https://app.example/cb";
const POST: &str = "app.bsky.feed.post";
const SAVE: &str = "com.example.save";
const BOTH: &str = "atproto repo:app.bsky.feed.post repo:com.example.save";

/// Serves a public web app's metadata; its client_id.
async fn web_app(scope: &str) -> String {
    let scope = scope.to_string();
    serve_metadata(|id| {
        json!({
            "client_id": id,
            "client_name": "Test Game",
            "redirect_uris": [REDIRECT],
            "scope": scope,
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "token_endpoint_auth_method": "none",
            "application_type": "web",
            "dpop_bound_access_tokens": true,
        })
    })
    .await
}

fn flow<'a>(id: &str, scope: &str, key: &'a DpopKey) -> Flow<'a> {
    Flow::new(id, REDIRECT, scope, key)
}

async fn server(f: impl FnOnce(&mut vlpds::server::Config)) -> Srv {
    spawn_with(|c| {
        c.controlled_accounts = true;
        c.managed_accounts = true;
        c.managed_accounts_open = true;
        c.managed_accounts_blocked = vec![POST.into(), "rpc:chat.bsky.*".into()];
        c.oauth_delegation = true;
        c.admin_token = "t0ken".into();
        f(c);
    })
    .await
}

async fn admin(s: &Srv, nsid: &str, body: J) -> (u16, J) {
    let r = s.http.post(format!("{}/xrpc/{nsid}", s.base)).basic_auth("admin", Some("t0ken")).json(&body);
    let r = r.send().await.unwrap();
    (r.status().as_u16(), r.json().await.unwrap_or(J::Null))
}

async fn call(s: &Srv, who: &Account, nsid: &str, body: J) -> (u16, J) {
    s.bearer(&who.jwt, nsid, true, Some(body)).await
}

async fn ok(s: &Srv, who: &Account, nsid: &str, body: J) -> J {
    let (st, j) = call(s, who, nsid, body).await;
    assert_eq!(st, 200, "{nsid}: {j}");
    j
}

/// A managed account of `parent`, which signs in with a password the
/// operator gave it (`jwt` is empty: it has no session of its own).
async fn managed(s: &Srv, parent: &Account) -> Account {
    let handle = format!("kid{}.vlpds.test", rand::random::<u32>() % 1_000_000);
    let j = ok(s, parent, "vlpds.account.createControlledAccount", json!({"handle": handle, "managed": true})).await;
    let did = j["did"].as_str().unwrap().to_string();
    let (st, j) = admin(s, "com.atproto.admin.updateAccountPassword", json!({"did": did, "password": PASSWORD})).await;
    assert_eq!(st, 200, "{j}");
    Account { did, handle, jwt: String::new() }
}

async fn set_app(s: &Srv, parent: &Account, kid: &Account, id: &str, access: &str, allow: &[&str]) -> J {
    let body = json!({"account": kid.did, "clientId": id, "access": access, "allow": allow});
    ok(s, parent, "vlpds.account.setManagedApp", body).await
}

async fn write(s: &Srv, key: &DpopKey, token: &str, did: &str, collection: &str) -> Resp {
    let record = json!({"$type": collection, "text": "hi", "createdAt": "2024-01-01T00:00:00.000Z"});
    let body = json!({"repo": did, "collection": collection, "record": record, "validate": false});
    xrpc_dpop(s, key, token, "POST", "com.atproto.repo.createRecord", Some(body)).await
}

/// Signs in on the authorization page; the page that follows.
async fn sign_in(s: &Srv, f: &Flow<'_>, who: &Account) -> (Browser, String, Page) {
    let ru = f.request_uri(s, &pkce(), "s").await;
    let mut b = Browser::default();
    let (st, _, html) = b.authorize(s, f, &ru).await;
    assert_eq!(st, 200, "{html}");
    let p = b.sign_in(s, &ru, &csrf_of(&html), &who.handle, PASSWORD).await;
    (b, ru, p)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_token_carries_what_the_rules_leave_and_follows_a_change() {
    let s = server(|_| {}).await;
    let parent = create_account(&s, "parent").await;
    let kid = managed(&s, &parent).await;
    let id = web_app(BOTH).await;
    set_app(&s, &parent, &kid, &id, "limited", &[]).await;
    let key = DpopKey::new();
    let f = flow(&id, BOTH, &key);

    // the consent screen says what isn't granted
    let (_, _, (st, _, html)) = sign_in(&s, &f, &kid).await;
    assert_eq!(st, 200, "{html}");
    assert!(html.contains("this account&#39;s rules don&#39;t allow it") || html.contains("account's rules"), "{html}");

    let t = grant(&s, &mut Browser::default(), &f, &kid).await;
    assert!(!t.scope.contains("action=create"), "{}", t.scope);
    assert_eq!(write(&s, &key, &t.access, &kid.did, SAVE).await.status, 200);
    let r = write(&s, &key, &t.access, &kid.did, POST).await;
    assert_eq!((r.status, &r.body["error"]), (403, &json!("ScopeMissingError")), "{}", r.body);
    // nor in a batch
    let rec = json!({"$type": POST, "text": "hi", "createdAt": "2024-01-01T00:00:00.000Z"});
    let w = json!([{"$type": "com.atproto.repo.applyWrites#create", "collection": POST, "value": rec}]);
    let body = json!({"repo": kid.did, "writes": w});
    let r = xrpc_dpop(&s, &key, &t.access, "POST", "com.atproto.repo.applyWrites", Some(body)).await;
    assert_eq!(r.status, 403, "{}", r.body);

    // lifted for this app: the token at hand is void at once, the next has it
    set_app(&s, &parent, &kid, &id, "limited", &[POST]).await;
    assert_eq!(write(&s, &key, &t.access, &kid.did, SAVE).await.status, 401);
    let t = tokens(&refresh(&s, &f, t.refresh.as_deref().unwrap(), &[]).await);
    assert_eq!(write(&s, &key, &t.access, &kid.did, POST).await.status, 200);

    // another type blocked
    let body = json!({"account": kid.did, "blocked": [POST, "com.example.*"]});
    ok(&s, &parent, "vlpds.account.setManagedBlocked", body).await;
    let t = tokens(&refresh(&s, &f, t.refresh.as_deref().unwrap(), &[]).await);
    assert_eq!(write(&s, &key, &t.access, &kid.did, SAVE).await.status, 403);
    // full access: nothing is
    set_app(&s, &parent, &kid, &id, "full", &[]).await;
    let t = tokens(&refresh(&s, &f, t.refresh.as_deref().unwrap(), &[]).await);
    assert_eq!(write(&s, &key, &t.access, &kid.did, SAVE).await.status, 200);

    // removed: its session ends
    set_app(&s, &parent, &kid, &id, "none", &[]).await;
    assert_eq!(write(&s, &key, &t.access, &kid.did, SAVE).await.status, 401);
    let r = refresh(&s, &f, t.refresh.as_deref().unwrap(), &[]).await;
    assert_eq!(r.body["error"], "invalid_grant", "{}", r.body);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn other_apps_are_refused_after_the_sign_in() {
    let s = server(|_| {}).await;
    let parent = create_account(&s, "parent").await;
    let kid = managed(&s, &parent).await;
    let key = DpopKey::new();
    let id = web_app(BOTH).await;
    let f = flow(&id, BOTH, &key);
    let (mut b, ru, (st, _, html)) = sign_in(&s, &f, &kid).await;
    assert_eq!(st, 403, "{html}");
    assert!(html.contains("isn&#39;t allowed on this account") || html.contains("isn't allowed on this account"));
    // posting the consent anyway
    let csrf = csrf_of(&html);
    let form = [("request_uri", ru.as_str()), ("csrf", &csrf), ("did", &kid.did), ("action", "allow")];
    let (st, h, _) = b.post(&s, "/oauth/authorize/consent", &form).await;
    assert_eq!(st, 403);
    assert!(h.get("location").is_none());
    // and back to the app
    let form = [("request_uri", ru.as_str()), ("csrf", &csrf), ("action", "deny")];
    let (st, h, _) = b.post(&s, "/oauth/authorize/consent", &form).await;
    assert_eq!(st, 303);
    assert_eq!(location_params(&h).1.get("error").map(String::as_str), Some("access_denied"));

    // the parent's own account is no managed account
    let (_, _, (st, _, html)) = sign_in(&s, &f, &parent).await;
    assert!(st == 200 && html.contains("Continue as"), "{html}");

    // any program can be http://localhost: it can't be allowed
    let lo = Flow::loopback(BOTH, &key);
    let body = json!({"account": kid.did, "clientId": lo.client_id, "access": "full"});
    let (st, j) = call(&s, &parent, "vlpds.account.setManagedApp", body).await;
    assert_eq!((st, &j["error"]), (400, &json!("InvalidClient")), "{j}");
    assert_eq!(sign_in(&s, &lo, &kid).await.2 .0, 403);

    // one that only asks for everything has nothing left, even with full access
    let wide = "atproto transition:generic";
    let id = web_app(wide).await;
    set_app(&s, &parent, &kid, &id, "full", &[]).await;
    let (_, _, (st, _, html)) = sign_in(&s, &flow(&id, wide, &key), &kid).await;
    assert_eq!(st, 403);
    assert!(html.contains("needs access this account can"), "{html}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_account_has_no_session_outside_its_apps() {
    let s = server(|_| {}).await;
    let parent = create_account(&s, "parent").await;
    let kid = managed(&s, &parent).await;
    let login = json!({"identifier": kid.handle, "password": PASSWORD});
    let (st, j) = s.bearer("", "com.atproto.server.createSession", true, Some(login)).await;
    assert_eq!((st, &j["error"]), (401, &json!("OAuthRequired")), "{j}");

    // its controller's session is a full one, no rules, but makes no app password
    let j = ok(&s, &parent, "vlpds.account.createControlledSession", json!({"account": kid.did})).await;
    let as_kid = Account { did: kid.did.clone(), handle: String::new(), jwt: j["accessJwt"].as_str().unwrap().into() };
    let rec = json!({"$type": POST, "text": "hi", "createdAt": "2024-01-01T00:00:00.000Z"});
    ok(&s, &as_kid, "com.atproto.repo.createRecord", json!({"repo": kid.did, "collection": POST, "record": rec})).await;
    let (st, j) = call(&s, &as_kid, "com.atproto.server.createAppPassword", json!({"name": "x"})).await;
    assert_eq!((st, &j["error"]), (401, &json!("OAuthRequired")), "{j}");

    // an app: no service token for any method, or to move away; nothing of
    // the account itself, whatever it asked for
    let scope = "atproto repo:com.example.save rpc:*?aud=did:web:chat.example%23c \
                 rpc:com.atproto.server.createAccount?aud=* account:repo?action=manage identity:*";
    let id = web_app(scope).await;
    let key = DpopKey::new();
    for access in ["limited", "full"] {
        set_app(&s, &parent, &kid, &id, access, &[]).await;
        let t = grant(&s, &mut Browser::default(), &flow(&id, scope, &key), &kid).await;
        assert!(!t.scope.contains("identity") && !t.scope.contains("manage"), "{}", t.scope);
        assert_eq!(t.scope.contains("rpc:*"), access == "full", "{}", t.scope);
        let aud = "aud=did:web:chat.example%23c";
        for q in [aud.to_string(), format!("{aud}&lxm=com.atproto.server.createAccount")] {
            let r = s_auth(&s, &key, &t.access, &q).await;
            assert!((400..500).contains(&r.status), "{access} {q}: {}", r.body);
        }
        let r = s_auth(&s, &key, &t.access, &format!("{aud}&lxm=chat.bsky.convo.sendMessage")).await;
        assert_eq!(r.status == 200, access == "full", "{access}: {}", r.body);
    }
}

async fn s_auth(s: &Srv, key: &DpopKey, token: &str, query: &str) -> Resp {
    let url = format!("{}/xrpc/com.atproto.server.getServiceAuth?{query}", s.base);
    dpop_send(s, key, reqwest::Method::GET, &url, Some(token), |rb| rb).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_an_approved_controller_sets_the_rules() {
    let game = web_app(BOTH).await;
    let other = web_app(BOTH).await;
    let (g, o) = (game.clone(), other.clone());
    let s = server(move |c| {
        c.managed_accounts_open = false;
        c.managed_accounts_apps = vec![g];
        c.managed_accounts_full_access_apps = vec![o];
    })
    .await;
    let parent = create_account(&s, "parent").await;
    let stranger = create_account(&s, "stranger").await;
    let new = |n: &str| json!({"handle": format!("{n}{}.vlpds.test", rand::random::<u32>()), "managed": true});
    let (st, j) = call(&s, &parent, "vlpds.account.createControlledAccount", new("k")).await;
    assert_eq!((st, &j["error"]), (403, &json!("ManagedAccountsNotApproved")), "{j}");
    let (st, j) =
        admin(&s, "vlpds.admin.setManagedAccountApproval", json!({"did": parent.did, "approved": true})).await;
    assert_eq!((st, &j["approved"]), (200, &json!(true)), "{j}");
    let kid = managed(&s, &parent).await;

    // the server's apps, without the controller doing anything
    let v = set_app(&s, &parent, &kid, &web_app(BOTH).await, "limited", &[]).await;
    assert_eq!(v["blocked"], json!([POST, "rpc:chat.bsky.*"]), "{v}");
    let access = |v: &J, id: &str| {
        v["apps"].as_array().unwrap().iter().find(|a| a["clientId"] == id).expect("listed")["access"].clone()
    };
    assert_eq!((access(&v, &game), access(&v, &other)), (json!("limited"), json!("full")));
    let key = DpopKey::new();
    let t = grant(&s, &mut Browser::default(), &flow(&game, BOTH, &key), &kid).await;
    let t2 = grant(&s, &mut Browser::default(), &flow(&other, BOTH, &key), &kid).await;
    assert_eq!(write(&s, &key, &t.access, &kid.did, POST).await.status, 403);
    assert_eq!(write(&s, &key, &t2.access, &kid.did, POST).await.status, 200);

    // not the account, nor anyone else, nor a controller's app password
    let body = json!({"account": kid.did, "blocked": []});
    let r = xrpc_dpop(&s, &key, &t.access, "POST", "vlpds.account.setManagedBlocked", Some(body.clone())).await;
    assert!((400..500).contains(&r.status), "{}", r.body);
    assert_eq!(call(&s, &stranger, "vlpds.account.setManagedBlocked", body.clone()).await.0, 400);
    let pw = ok(&s, &parent, "com.atproto.server.createAppPassword", json!({"name": "x"})).await;
    let login = json!({"identifier": parent.handle, "password": pw["password"]});
    let (_, j) = s.bearer("", "com.atproto.server.createSession", true, Some(login)).await;
    let (st, j) = s.bearer(j["accessJwt"].as_str().unwrap(), "vlpds.account.setManagedBlocked", true, Some(body)).await;
    assert!((400..500).contains(&st), "{j}");

    // bad entries are refused whole
    let body = json!({"account": kid.did, "blocked": [POST, "everything"]});
    assert_eq!(call(&s, &parent, "vlpds.account.setManagedBlocked", body).await.0, 400);

    // a default app removed stays removed
    let v = set_app(&s, &parent, &kid, &game, "none", &[]).await;
    assert_eq!(access(&v, &game), "none");
    assert_eq!(sign_in(&s, &flow(&game, BOTH, &key), &kid).await.2 .0, 403);

    // it can't be left without a controller while managed; then it's an
    // ordinary controlled account again
    let (st, _) = admin(&s, "vlpds.admin.setAccountControllers", json!({"did": kid.did, "controllers": []})).await;
    assert_eq!(st, 400);
    let v = ok(&s, &parent, "vlpds.account.setManaged", json!({"account": kid.did, "managed": false})).await;
    assert_eq!(v["managed"], json!(false));
    assert_eq!(write(&s, &key, &t2.access, &kid.did, SAVE).await.status, 401);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_app_can_only_share_with_another_allowed_one_under_its_own_rule() {
    const EXCHANGE: &str = "urn:ietf:params:oauth:grant-type:token-exchange";
    let s = server(|_| {}).await;
    let parent = create_account(&s, "parent").await;
    let kid = managed(&s, &parent).await;
    let scope = format!("{BOTH} transition:delegate");
    let (a, b) = (web_app(&scope).await, web_app(BOTH).await);
    let (ka, kb) = (DpopKey::new(), DpopKey::new());
    set_app(&s, &parent, &kid, &a, "full", &[]).await;
    let ta = grant(&s, &mut Browser::default(), &flow(&a, &scope, &ka), &kid).await;
    let share = || async {
        let pairs = [
            ("grant_type", EXCHANGE),
            ("client_id", a.as_str()),
            ("subject_token", ta.access.as_str()),
            ("subject_token_type", "urn:ietf:params:oauth:token-type:access_token"),
            ("audience", b.as_str()),
            ("scope", BOTH),
        ];
        let r = as_post(&s, &ka, "/oauth/token", &pairs).await;
        assert_eq!(r.status, 200, "{}", r.body);
        let code = r.body["access_token"].as_str().unwrap().to_string();
        let pairs = [
            ("grant_type", EXCHANGE),
            ("client_id", b.as_str()),
            ("subject_token", code.as_str()),
            ("subject_token_type", "urn:vlpds:params:oauth:token-type:delegation_code"),
        ];
        as_post(&s, &kb, "/oauth/token", &pairs).await
    };
    let r = share().await;
    assert_eq!((r.status, &r.body["error"]), (400, &json!("invalid_grant")), "{}", r.body);
    // the operator allows it, limited
    let body = json!({"did": kid.did, "app": {"clientId": b, "access": "limited"}});
    let (st, j) = admin(&s, "vlpds.admin.updateManagedAccount", body).await;
    assert_eq!(st, 200, "{j}");
    // (which voided the first app's token too)
    assert_eq!(write(&s, &ka, &ta.access, &kid.did, SAVE).await.status, 401);
    let ta = tokens(&refresh(&s, &flow(&a, &scope, &ka), ta.refresh.as_deref().unwrap(), &[]).await);
    let pairs = [
        ("grant_type", EXCHANGE),
        ("client_id", a.as_str()),
        ("subject_token", ta.access.as_str()),
        ("subject_token_type", "urn:ietf:params:oauth:token-type:access_token"),
        ("audience", b.as_str()),
        ("scope", BOTH),
    ];
    let r = as_post(&s, &ka, "/oauth/token", &pairs).await;
    let code = r.body["access_token"].as_str().unwrap().to_string();
    let pairs = [
        ("grant_type", EXCHANGE),
        ("client_id", b.as_str()),
        ("subject_token", code.as_str()),
        ("subject_token_type", "urn:vlpds:params:oauth:token-type:delegation_code"),
    ];
    let tb = tokens(&as_post(&s, &kb, "/oauth/token", &pairs).await);
    assert_eq!(write(&s, &ka, &ta.access, &kid.did, POST).await.status, 200);
    assert_eq!(write(&s, &kb, &tb.access, &kid.did, POST).await.status, 403);
    assert_eq!(write(&s, &kb, &tb.access, &kid.did, SAVE).await.status, 200);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_sign_in_without_a_page_follows_the_rules_too() {
    let s = server(|_| {}).await;
    let parent = create_account(&s, "parent").await;
    let kid = managed(&s, &parent).await;
    let key = DpopKey::new();
    // only a confidential client is remembered, so signs in without a page
    let (sk, jwk) = client_key();
    let id = serve_metadata(|id| {
        let mut md = confidential_metadata(id, REDIRECT, &jwk);
        md["scope"] = json!(BOTH);
        md
    })
    .await;
    set_app(&s, &parent, &kid, &id, "limited", &[]).await;
    let mut b = Browser::default();
    let push = |extra: &[(&str, &str)]| {
        let mut f = flow(&id, BOTH, &key)
            .with("client_assertion_type", JWT_BEARER)
            .with("client_assertion", &client_assertion(&sk, &id, &s.base));
        f.extra.extend(extra.iter().map(|(k, v)| (k.to_string(), v.to_string())));
        f
    };
    let f = push(&[]);
    let ru = f.request_uri(&s, &pkce(), "s").await;
    let (st, h, html) = browser_consent(&s, &mut b, &f, &kid, &ru, &[]).await;
    assert_eq!(st, 303, "{html}");
    assert!(location_params(&h).1.contains_key("code"));
    for access in ["limited", "none"] {
        set_app(&s, &parent, &kid, &id, access, &[]).await;
        let f = push(&[("prompt", "none"), ("login_hint", &kid.did)]);
        let ru = f.request_uri(&s, &pkce(), "s").await;
        let (st, h, html) = b.authorize(&s, &f, &ru).await;
        assert_eq!(st, 303, "{html}");
        let q = location_params(&h).1;
        match access {
            "none" => assert_eq!(q.get("error").map(String::as_str), Some("access_denied"), "{q:?}"),
            _ => assert!(q.contains_key("code"), "{q:?}"),
        }
    }
}

// ---------------------------------------------------------------- the account's own sign-in

use crate::common::webauthn::{Lie, SoftKey};
use crate::passkeys::{attr, post_assertion};

async fn setup_link(s: &Srv, parent: &Account, kid: &Account, name: &str) -> String {
    let j = ok(s, parent, "vlpds.account.createManagedSetupLink", json!({"account": kid.did, "name": name})).await;
    j["url"].as_str().unwrap().to_string()
}

/// What the setup page's script posts for a new passkey.
fn registration(html: &str, key: &mut SoftKey, lie: &Lie, rk: &str) -> Vec<(String, String)> {
    let opts = json!({
        "rp": {"id": attr(html, "data-rp")},
        "user": {"id": attr(html, "data-user")},
        "challenge": attr(html, "data-challenge"),
    });
    let c = key.register(&opts, lie);
    let r = &c["response"];
    let hidden = |n: &str| attr(&html[html.find(&format!("name=\"{n}\"")).expect(n)..], "value");
    [
        ("id", hidden("id")),
        ("t", hidden("t")),
        ("method", "passkey-finish".into()),
        ("cred_id", c["rawId"].as_str().unwrap().into()),
        ("client_data", r["clientDataJSON"].as_str().unwrap().into()),
        ("attestation", r["attestationObject"].as_str().unwrap().into()),
        ("transports", "internal".into()),
        ("rk", rk.into()),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_string(), v))
    .collect()
}

async fn finish(s: &Srv, form: &[(String, String)]) -> (u16, String) {
    let pairs: Vec<(&str, &str)> = form.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
    let (st, _, html) = Browser::default().post(s, "/oauth/managed-setup", &pairs).await;
    (st, html)
}

async fn open(s: &Srv, url: &str) -> (u16, String) {
    let (st, _, html) = Browser::default().get(s, url).await;
    (st, html)
}

/// Sets `kid` up with a passkey through a link.
async fn set_up(s: &Srv, parent: &Account, kid: &Account, name: &str) -> SoftKey {
    let url = setup_link(s, parent, kid, name).await;
    let (st, html) = open(s, &url).await;
    assert_eq!(st, 200, "{html}");
    let mut key = SoftKey::synced(&s.base);
    let (st, html) = finish(s, &registration(&html, &mut key, &Lie::default(), "true")).await;
    assert!(st == 200 && html.contains("This device is ready"), "{html}");
    key
}

/// Signs in with the passkey alone; the page that follows.
async fn passkey_sign_in(s: &Srv, f: &Flow<'_>, key: &mut SoftKey, ch: &Pkce) -> (Browser, String, Page) {
    let ru = f.request_uri(s, ch, "s").await;
    let mut b = Browser::default();
    let (_, _, html) = b.authorize(s, f, &ru).await;
    let csrf = csrf_of(&html);
    let a = key.assert(&attr(&html, "data-challenge"), &Lie::default());
    let hidden = [("request_uri", ru.as_str()), ("csrf", csrf.as_str())];
    let p = post_assertion(s, &mut b, "/oauth/authorize/sign-in", &hidden, "passkey", &a).await;
    (b, ru, p)
}

/// The account page's own passkey sign-in, which would be a full session.
async fn passkey_session(s: &Srv, did: &str, key: &mut SoftKey) -> (u16, J) {
    let (_, o) = s.bearer("", "vlpds.server.startPasskeySignIn", true, Some(json!({}))).await;
    let a = key.assert(o["challenge"].as_str().unwrap(), &Lie::default());
    s.bearer("", "vlpds.server.createPasskeySession", true, Some(json!({"did": did, "credential": a}))).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_setup_link_gives_the_account_a_passkey_for_its_apps() {
    let s = server(|_| {}).await;
    let parent = create_account(&s, "parent").await;
    let kid = managed(&s, &parent).await;
    let url = setup_link(&s, &parent, &kid, "Kitchen tablet").await;

    // opening it spends nothing, and no other secret opens it
    let (st, html) = open(&s, &url).await;
    assert!(st == 200 && html.contains(&kid.handle), "{html}");
    assert_eq!(open(&s, &url).await.0, 200);
    let mut wrong = url.clone();
    wrong.replace_range(url.len() - 4.., "AAAA");
    assert_eq!(open(&s, &wrong).await.0, 400);

    // a passkey that can't sign in by itself is no use here
    for (lie, rk) in [(Lie { no_uv: true, ..Default::default() }, "true"), (Lie::default(), "false")] {
        let form = registration(&html, &mut SoftKey::synced(&s.base), &lie, rk);
        let (st, page) = finish(&s, &form).await;
        assert!(st == 400 && page.contains("screen lock"), "{page}");
    }
    let lie = Lie { origin: Some("https://evil.example".into()), ..Default::default() };
    let (st, page) = finish(&s, &registration(&html, &mut SoftKey::synced(&s.base), &lie, "true")).await;
    assert!(st == 400 && page.contains("accepted"), "{page}");

    // two devices at once with the one link: one passkey
    let (mut k1, mut k2) = (SoftKey::synced(&s.base), SoftKey::synced(&s.base));
    let (_, html2) = open(&s, &url).await;
    let f1 = registration(&html, &mut k1, &Lie::default(), "true");
    let f2 = registration(&html2, &mut k2, &Lie::default(), "true");
    let ((st1, p1), (st2, p2)) = tokio::join!(finish(&s, &f1), finish(&s, &f2));
    let mut both = [st1, st2];
    both.sort_unstable();
    assert_eq!(both, [200, 400], "{p1}\n{p2}");
    let mut key = if st1 == 200 { k1 } else { k2 };
    assert_eq!(open(&s, &url).await.0, 400);
    let v = s.bearer(&parent.jwt, &format!("vlpds.account.getManagedAccount?account={}", kid.did), false, None).await.1;
    assert_eq!(v["passkeys"].as_array().unwrap().len(), 1, "{v}");
    assert_eq!(v["passkeys"][0]["name"], "Kitchen tablet");
    assert!(v["setupLink"].is_null(), "{v}");

    // it signs in to an allowed app, under the rules
    let id = web_app(BOTH).await;
    let dk = DpopKey::new();
    let f = flow(&id, BOTH, &dk);
    assert_eq!(passkey_sign_in(&s, &f, &mut key, &pkce()).await.2 .0, 403, "not allowed yet");
    set_app(&s, &parent, &kid, &id, "limited", &[]).await;
    let ch = pkce();
    let (mut b, ru, (st, _, html)) = passkey_sign_in(&s, &f, &mut key, &ch).await;
    assert_eq!(st, 200, "{html}");
    let form = [("request_uri", ru.as_str()), ("csrf", &csrf_of(&html)), ("did", &kid.did), ("action", "allow")];
    let (st, h, html) = b.post(&s, "/oauth/authorize/consent", &form).await;
    assert_eq!(st, 303, "{html}");
    let code = location_params(&h).1["code"].clone();
    let t = tokens(&exchange(&s, &f, &code, &ch, &[]).await);
    assert_eq!(write(&s, &dk, &t.access, &kid.did, SAVE).await.status, 200);
    assert_eq!(write(&s, &dk, &t.access, &kid.did, POST).await.status, 403);

    // and to nothing that would be a full session
    let (st, j) = passkey_session(&s, &kid.did, &mut key).await;
    assert_eq!((st, &j["error"]), (401, &json!("OAuthRequired")), "{j}");

    // removed by the controller: what it signed in to ends, and it's no use
    let body = json!({"account": kid.did, "id": key.id_b64()});
    let v = ok(&s, &parent, "vlpds.account.removeManagedPasskey", body).await;
    assert_eq!(v["passkeys"], json!([]));
    assert_eq!(write(&s, &dk, &t.access, &kid.did, SAVE).await.status, 401);
    let (_, _, (st, _, html)) = passkey_sign_in(&s, &f, &mut key, &pkce()).await;
    assert!(st == 401 && html.contains("Passkey not recognized"), "{html}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_a_controller_makes_a_setup_link_and_its_passkeys_end_with_the_rules() {
    let s = server(|_| {}).await;
    let parent = create_account(&s, "parent").await;
    let stranger = create_account(&s, "stranger").await;
    let kid = managed(&s, &parent).await;
    let on = |a: &Account| json!({"account": a.did});
    assert_eq!(call(&s, &stranger, "vlpds.account.createManagedSetupLink", on(&kid)).await.0, 400);
    // not for an ordinary account, the controller's own included
    let j = json!({"handle": format!("npc{}.vlpds.test", rand::random::<u32>())});
    let npc = ok(&s, &parent, "vlpds.account.createControlledAccount", j).await;
    let body = json!({"account": npc["did"]});
    let (st, j) = call(&s, &parent, "vlpds.account.createManagedSetupLink", body).await;
    assert_eq!((st, &j["error"]), (400, &json!("NotManaged")), "{j}");
    assert_eq!(call(&s, &parent, "vlpds.account.createManagedSetupLink", on(&parent)).await.0, 400);

    // a new link replaces the last; a revoked one is no use, even once open
    let first = setup_link(&s, &parent, &kid, "").await;
    let second = setup_link(&s, &parent, &kid, "").await;
    assert_eq!(open(&s, &first).await.0, 400);
    let (st, html) = open(&s, &second).await;
    assert_eq!(st, 200);
    let v = ok(&s, &parent, "vlpds.account.revokeManagedSetupLink", on(&kid)).await;
    assert!(v["setupLink"].is_null());
    let form = registration(&html, &mut SoftKey::synced(&s.base), &Lie::default(), "true");
    assert_eq!(finish(&s, &form).await.0, 400);

    // no longer managed: its passkey would be a full session, so it's gone,
    // and a link opened before adds none
    let mut key = set_up(&s, &parent, &kid, "Phone").await;
    let url = setup_link(&s, &parent, &kid, "").await;
    let (_, html) = open(&s, &url).await;
    let body = json!({"account": kid.did, "managed": false});
    ok(&s, &parent, "vlpds.account.setManaged", body).await;
    let form = registration(&html, &mut SoftKey::synced(&s.base), &Lie::default(), "true");
    assert_eq!(finish(&s, &form).await.0, 400);
    let (st, j) = passkey_session(&s, &kid.did, &mut key).await;
    assert_eq!((st, &j["error"]), (400, &json!("PasskeyRefused")), "{j}");
    // nor do they come back with the rules
    let v = ok(&s, &parent, "vlpds.account.setManaged", json!({"account": kid.did, "managed": true})).await;
    assert_eq!(v["passkeys"], json!([]), "{v}");
}

/// On a cluster a controller's calls run where the managed account is, from
/// whichever node, and so does its setup page.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rules_and_setup_work_from_any_node() {
    use crate::common::{balanced, cluster_node, owner_of};
    use std::sync::Arc;
    let store = Arc::new(object_store::memory::InMemory::new());
    let node = |id: &'static str| {
        let store = store.clone();
        cluster_node(id, store, 8, |c| {
            c.controlled_accounts = true;
            c.managed_accounts = true;
            c.managed_accounts_open = true;
        })
    };
    // an account is made on its controller's node: they part when a node
    // joins and takes half the shards
    let a = node("man-a").await;
    let parent = a.create_account("parent").await;
    let mut kids = Vec::new();
    for i in 0..8 {
        let handle = format!("ck{i}x{}.vlpds.test", rand::random::<u32>() % 100_000);
        let body = json!({"handle": handle, "managed": true});
        let r = a.xrpc.post("vlpds.account.createControlledAccount", &body, &parent.auth()).await.ok();
        kids.push((r["did"].as_str().unwrap().to_string(), handle));
    }
    let b = node("man-b").await;
    balanced(&[&a, &b]).await;
    let home = |did: &str| owner_of(&[&a, &b], did).url.clone();
    let (did, handle) = kids.into_iter().find(|(d, _)| home(d) != home(&parent.did)).expect("one on the other node");
    for n in [&a, &b] {
        for account in [&did, &handle] {
            let body = json!({"account": account, "blocked": [POST]});
            let v = n.xrpc.post("vlpds.account.setManagedBlocked", &body, &parent.auth()).await.ok();
            assert_eq!(v["blocked"], json!([POST]));
            let v = n.xrpc.get("vlpds.account.getManagedAccount", &[("account", account)], &parent.auth()).await.ok();
            assert_eq!(v["did"], json!(did));
        }
        let body = json!({"account": did});
        let j = n.xrpc.post("vlpds.account.createManagedSetupLink", &body, &parent.auth()).await.ok();
        let q = j["url"].as_str().unwrap().split_once('?').unwrap().1.to_string();
        for m in [&a, &b] {
            let r = m.xrpc.http.get(format!("{}/oauth/managed-setup?{q}", m.url)).send().await.unwrap();
            assert_eq!(r.status(), 200);
        }
    }
}

// ---------------------------------------------------------------- asking for an app

async fn view_of(s: &Srv, parent: &Account, kid: &Account) -> J {
    let nsid = format!("vlpds.account.getManagedAccount?account={}", kid.did);
    s.bearer(&parent.jwt, &nsid, false, None).await.1
}

async fn preview(s: &Srv, who: &Account, kid: &Account, id: &str) -> (u16, J) {
    let q = |v: &str| v.replace('%', "%25").replace(':', "%3A").replace('/', "%2F").replace('?', "%3F");
    let nsid = format!("vlpds.account.previewManagedApp?account={}&clientId={}", kid.did, q(id));
    s.bearer(&who.jwt, &nsid, false, None).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_account_asks_for_an_app_and_its_controller_answers() {
    let s = server(|_| {}).await;
    let parent = create_account(&s, "parent").await;
    let stranger = create_account(&s, "stranger").await;
    let kid = managed(&s, &parent).await;
    let id = web_app(BOTH).await;
    let key = DpopKey::new();
    let f = flow(&id, BOTH, &key);
    let ask = async |b: &mut Browser, ru: &str, html: &str, did: &str| {
        let form = [("request_uri", ru), ("csrf", &csrf_of(html)), ("did", did), ("action", "ask")];
        b.post(&s, "/oauth/authorize/consent", &form).await
    };

    // twice is one ask
    for _ in 0..2 {
        let (mut b, ru, (st, _, html)) = sign_in(&s, &f, &kid).await;
        assert!(st == 403 && html.contains("Ask for this app"), "{html}");
        // only as the account signed in here
        assert_eq!(ask(&mut b, &ru, &html, &stranger.did).await.0, 401);
        let (st, _, page) = ask(&mut b, &ru, &html, &kid.did).await;
        assert!(st == 200 && page.contains("You asked for this app"), "{page}");
        // and it ends back at the app
        let form = [("request_uri", ru.as_str()), ("csrf", &csrf_of(&page)), ("action", "deny")];
        assert_eq!(b.post(&s, "/oauth/authorize/consent", &form).await.0, 303);
    }
    let v = view_of(&s, &parent, &kid).await;
    assert_eq!(v["asks"].as_array().unwrap().len(), 1, "{v}");
    let asked_by_mail = async || {
        let q = format!("{}/xrpc/vlpds.admin.getDevMail?email=parent@example.com", s.base);
        let r = s.http.get(q).basic_auth("admin", Some("t0ken")).send().await.unwrap();
        let j: J = r.json().await.unwrap();
        let all = j["messages"].as_array().cloned().unwrap_or_default();
        all.iter().filter(|m| m["purpose"] == "managed_ask").count()
    };
    assert_eq!(asked_by_mail().await, 1);
    assert_eq!((&v["asks"][0]["clientId"], &v["asks"][0]["name"]), (&json!(id), &json!("Test Game")));

    // what the controller is shown: only what the app asks for
    let (st, p) = preview(&s, &parent, &kid, &id).await;
    assert_eq!(st, 200, "{p}");
    assert_eq!((&p["name"], &p["asksFor"]), (&json!("Test Game"), &json!([POST])), "{p}");
    assert_eq!((&p["wantsEverything"], &p["worksWithFullAccess"]), (&json!(false), &json!(true)));
    assert_eq!(preview(&s, &stranger, &kid, &id).await.0, 400);

    // dismissed, asked again, allowed: answered either way
    let body = json!({"account": kid.did, "clientId": id});
    assert_eq!(call(&s, &stranger, "vlpds.account.dismissManagedAsk", body.clone()).await.0, 400);
    assert_eq!(ok(&s, &parent, "vlpds.account.dismissManagedAsk", body).await["asks"], json!([]));
    let (mut b, ru, (_, _, html)) = sign_in(&s, &f, &kid).await;
    assert_eq!(ask(&mut b, &ru, &html, &kid.did).await.0, 200);
    assert_eq!(set_app(&s, &parent, &kid, &id, "limited", &[]).await["asks"], json!([]));
    // the page it was asked on says so
    let (_, _, page) = ask(&mut b, &ru, &html, &kid.did).await;
    assert!(page.contains("allowed now"), "{page}");
    assert_eq!(sign_in(&s, &f, &kid).await.2 .0, 200);

    // nothing to ask for where allowing it wouldn't help
    let wide = "atproto transition:generic";
    let id = web_app(wide).await;
    let (mut b, ru, (st, _, html)) = sign_in(&s, &flow(&id, wide, &key), &kid).await;
    assert!(st == 403 && !html.contains("Ask for this app"), "{html}");
    assert_eq!(ask(&mut b, &ru, &html, &kid.did).await.0, 403);
    assert_eq!(view_of(&s, &parent, &kid).await["asks"], json!([]));
    let (_, p) = preview(&s, &parent, &kid, &id).await;
    assert_eq!((&p["wantsEverything"], &p["worksWithFullAccess"]), (&json!(true), &json!(false)), "{p}");

    // the account page knows who may have managed accounts
    let j = s.bearer(&parent.jwt, "vlpds.account.listControlledAccounts", false, None).await.1;
    assert_eq!((&j["mayManage"], &j["accounts"][0]["managed"]), (&json!(true), &json!(true)), "{j}");
}

const LISTING: &str = "at://did:plc:dir/fyi.atstore.listing.detail";

/// An app directory listing `id` as "Bird Game" (`…/bird`) and two apps
/// without a client_id. What it was asked, too.
async fn directory(id: &str) -> (String, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
    use axum::{extract::RawQuery, http::StatusCode, routing::get, Json, Router};
    let seen = std::sync::Arc::new(std::sync::Mutex::new(vec![]));
    let (log, id) = (seen.clone(), id.to_string());
    let search = get(async move |RawQuery(q): RawQuery| {
        log.lock().unwrap().push(q.unwrap_or_default());
        Json(json!({"listings": [
            {"uri": format!("{LISTING}/bird"), "name": "Bird Game", "tagline": "Fly", "iconUrl": "https://x.example/i"},
            {"uri": format!("{LISTING}/phone"), "name": "Phone Game", "tagline": ""},
            {"name": "No URI"},
        ]}))
    });
    let auth = get(async move |RawQuery(q): RawQuery| {
        let q = q.unwrap_or_default();
        let how = |m: &str, id: Option<&str>| (StatusCode::OK, Json(json!({"authMethod": m, "clientMetadataUrl": id})));
        match q.rsplit("%2F").next().unwrap() {
            "bird" => how("oauth", Some(&id)),
            "phone" => how("unsupported_mobile", None),
            "old" => how("app_password", None),
            "down" => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({"error": "secret detail"}))),
            _ => (StatusCode::NOT_FOUND, Json(json!({"error": "ListingNotFound"}))),
        }
    });
    let router = Router::new()
        .route("/xrpc/fyi.atstore.directory.searchListings", search)
        .route("/xrpc/fyi.atstore.directory.getListingAuth", auth);
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", l.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(l, router).await.unwrap() });
    (base, seen)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_controller_finds_an_app_in_the_directory() {
    let id = web_app(BOTH).await;
    let (base, seen) = directory(&id).await;
    // a trailing slash is fine
    let s = server(|c| c.app_directory = Some(format!("{base}/"))).await;
    let parent = create_account(&s, "parent").await;
    let stranger = create_account(&s, "stranger").await;
    let kid = managed(&s, &parent).await;
    assert_eq!(view_of(&s, &parent, &kid).await["appDirectory"], "127.0.0.1");
    let find = async |who: &Account, q: &str| {
        let nsid = format!("vlpds.account.searchManagedApps?account={}&q={q}", kid.did);
        s.bearer(&who.jwt, &nsid, false, None).await
    };
    let listed = async |who: &Account, rkey: &str| {
        let nsid = format!("vlpds.account.getListedApp?account={}&uri={LISTING}/{rkey}", kid.did);
        s.bearer(&who.jwt, &nsid, false, None).await
    };

    // only what the page shows, and only listings that can be picked
    let (st, j) = find(&parent, "%20bird%20%26%20co").await;
    assert_eq!(st, 200, "{j}");
    let want = json!([
        {"uri": format!("{LISTING}/bird"), "name": "Bird Game", "tagline": "Fly"},
        {"uri": format!("{LISTING}/phone"), "name": "Phone Game"},
    ]);
    assert_eq!(j["apps"], want);
    // the directory gets the words and nothing about who asked
    assert_eq!(*seen.lock().unwrap(), ["q=bird+%26+co&limit=10"]);

    // picked, previewed, allowed: the app signs in
    let (st, j) = listed(&parent, "bird").await;
    assert_eq!((st, &j["clientId"]), (200, &json!(id)), "{j}");
    assert_eq!(preview(&s, &parent, &kid, &id).await.1["asksFor"], json!([POST]));
    set_app(&s, &parent, &kid, &id, "limited", &[]).await;
    let key = DpopKey::new();
    assert_eq!(sign_in(&s, &flow(&id, BOTH, &key), &kid).await.2 .0, 200);

    // the ones that can't be
    for (rkey, st, error) in [
        ("phone", 400, "NoClientId"),
        ("old", 400, "NoClientId"),
        ("gone", 400, "ListingNotFound"),
        ("down", 502, "UpstreamFailure"),
    ] {
        let (got, j) = listed(&parent, rkey).await;
        assert_eq!((got, &j["error"]), (st, &json!(error)), "{rkey}: {j}");
        assert!(!j.to_string().contains("secret detail"), "{j}");
    }

    // nobody else searches through this server, and not for nothing
    let n = seen.lock().unwrap().len();
    assert_eq!(find(&stranger, "bird").await.0, 400);
    assert_eq!(listed(&stranger, "bird").await.0, 400);
    assert_eq!(
        s.bearer("", &format!("vlpds.account.searchManagedApps?account={}&q=a", kid.did), false, None).await.0,
        401
    );
    assert_eq!(find(&parent, "%20").await.0, 400);
    assert_eq!(find(&parent, &"a".repeat(101)).await.0, 400);
    assert_eq!(seen.lock().unwrap().len(), n);

    // a server without one
    let s = server(|_| {}).await;
    let parent = create_account(&s, "parent").await;
    let kid = managed(&s, &parent).await;
    assert!(view_of(&s, &parent, &kid).await["appDirectory"].is_null());
    let nsid = format!("vlpds.account.searchManagedApps?account={}&q=bird", kid.did);
    assert_eq!(s.bearer(&parent.jwt, &nsid, false, None).await.0, 501);
}
