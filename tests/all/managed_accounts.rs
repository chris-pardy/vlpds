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
