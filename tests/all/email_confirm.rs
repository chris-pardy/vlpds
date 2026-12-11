//! `--require-email-confirmation` (src/xrpc/pending_signup.rs): a sign-up
//! waits for its email before anything exists (no account, no PLC op, no
//! handle resolving), holding its handle and email; the mailed code or link
//! creates the account and the OAuth flow carries on. Plain createAccount
//! sign-ups are refused; migrations, the operator and controlled accounts
//! still create accounts.

use crate::common::webauthn::{unb64u, Lie, SoftKey};
use crate::common::{use_plc, Auth, TestServer};
use crate::federated::{add_provider, admin_get, post_signup, through_idp, Idp};
use crate::oauth::*;
use crate::passkeys::{attr, creation_options, passkey_step, post_assertion, post_registration};
use reqwest::header::HeaderMap;
use serde_json::{json, Value as J};
use std::sync::Arc;
use vlatproto::crypto::Keypair;
use vlpds::plc::mock::MockPlc;

async fn srv(plc: &MockPlc, f: impl FnOnce(&mut vlpds::server::Config)) -> Srv {
    let url = plc.url.clone();
    spawn_with(move |c| {
        use_plc(c, url, Arc::new(Keypair::generate()));
        c.require_email_confirmation = true;
        f(c);
    })
    .await
}

fn fresh(prefix: &str) -> String {
    format!("{prefix}{}", rand::random::<u32>() % 100000)
}

async fn dev_mail(s: &Srv, email: &str) -> Vec<J> {
    let v: J = s
        .http
        .get(format!("{}/xrpc/vlpds.admin.getDevMail?email={}", s.base, enc(email)))
        .basic_auth("admin", Some("dev-admin-token"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    v["messages"]
        .as_array()
        .cloned()
        .unwrap_or_default()
        .into_iter()
        .filter(|m| m["purpose"] == "confirm_signup")
        .collect()
}

/// The newest sign-up mail's code.
pub(crate) async fn code_of(s: &Srv, email: &str) -> String {
    dev_mail_token(s, email, "confirm_signup").await
}

/// The newest sign-up mail's link, as a path.
async fn link_of(s: &Srv, email: &str) -> String {
    let mails = dev_mail(s, email).await;
    let body =
        mails.last().unwrap_or_else(|| panic!("no sign-up mail to {email}"))["body"].as_str().unwrap().to_string();
    let i = body.find("/oauth/sign-up/confirm?").expect("a link in the mail");
    body[i..].split_whitespace().next().unwrap().to_string()
}

fn not(code: &str) -> &'static str {
    if code == "000000" {
        "111111"
    } else {
        "000000"
    }
}

/// PAR (prompt=create), then the sign-up page's password form.
pub(crate) async fn password_signup(
    s: &Srv,
    b: &mut Browser,
    f: &Flow<'_>,
    p: &Pkce,
    label: &str,
    email: &str,
) -> (String, Page) {
    let ru = f.request_uri(s, p, "ec").await;
    let (st, _, html) = b.authorize(s, f, &ru).await;
    assert_eq!(st, 200, "{html}");
    let csrf = csrf_of(&html);
    let pairs = [
        ("request_uri", ru.as_str()),
        ("csrf", &csrf),
        ("handle", label),
        ("email", email),
        ("password", PASSWORD),
        ("action", "sign-up"),
    ];
    let page = b.post(s, "/oauth/authorize/sign-up", &pairs).await;
    (ru, page)
}

/// The pending sign-up a redirect to its "Check your email" page names.
pub(crate) fn pending_did(h: &HeaderMap) -> String {
    let (path, q) = location_params(h);
    assert_eq!(path, "/oauth/sign-up/email");
    q["id"].clone()
}

pub(crate) async fn check_page(s: &Srv, b: &mut Browser, did: &str) -> Page {
    b.get(s, &format!("{}/oauth/sign-up/email?id={}", s.base, enc(did))).await
}

pub(crate) async fn post_check(s: &Srv, b: &mut Browser, did: &str, html: &str, extra: &[(&str, &str)]) -> Page {
    let csrf = csrf_of(html);
    let mut pairs = vec![("id", did), ("csrf", csrf.as_str())];
    pairs.extend_from_slice(extra);
    b.post(s, "/oauth/sign-up/email", &pairs).await
}

async fn resolves(s: &Srv, handle: &str) -> bool {
    let url = format!("{}/xrpc/com.atproto.identity.resolveHandle?handle={handle}", s.base);
    s.http.get(url).send().await.ok().unwrap().status() == 200
}

async fn exists(s: &Srv, did: &str) -> bool {
    s.app.account(did).await.is_ok()
}

async fn allow(s: &Srv, b: &mut Browser, f: &Flow<'_>, p: &Pkce, ru: &str, consent: &str, did: &str) -> J {
    assert!(consent.contains("Authorize access"), "{consent}");
    let csrf = csrf_of(consent);
    let pairs = [("request_uri", ru), ("csrf", csrf.as_str()), ("did", did), ("action", "allow")];
    let (st, h, body) = b.post(s, "/oauth/authorize/consent", &pairs).await;
    assert_eq!(st, 303, "{body}");
    let (_, q) = location_params(&h);
    let t = tokens(&exchange(s, f, &q["code"], p, &[]).await);
    let r = xrpc_dpop(s, f.key, &t.access, "GET", "com.atproto.server.getSession", None).await;
    assert_eq!(r.status, 200, "{}", r.body);
    r.body
}

async fn xrpc(s: &Srv, nsid: &str, body: J) -> (u16, J) {
    let r = s.http.post(format!("{}/xrpc/{nsid}", s.base)).json(&body).send().await.ok().unwrap();
    (r.status().as_u16(), r.json().await.unwrap_or(J::Null))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_password_sign_up_waits_for_its_code() {
    let plc = MockPlc::start().await;
    let s = srv(&plc, |c| c.suggest_signup_handle = true).await;
    let dk = DpopKey::new();
    let f = Flow::loopback("atproto transition:email", &dk).with("prompt", "create");
    let p = pkce();
    let mut b = Browser::default();
    let label = fresh("ec");
    let (handle, email) = (format!("{label}.vlpds.test"), format!("{label}@example.com"));
    let (ru, (st, h, body)) = password_signup(&s, &mut b, &f, &p, &label, &email).await;
    assert_eq!(st, 303, "{body}");
    let did = pending_did(&h);
    assert!(did.starts_with("did:plc:"), "{did}");
    // nothing exists yet: no account, nothing sent to the directory, the
    // handle doesn't resolve
    assert!(!exists(&s, &did).await);
    assert_eq!(plc.posts(), 0);
    assert!(plc.ops(&did).is_empty());
    assert!(!resolves(&s, &handle).await);
    // but its handle and email are held
    let mut other = Browser::default();
    let (_, (st, _, html)) = password_signup(&s, &mut other, &f, &pkce(), &label, "someone@example.com").await;
    assert_eq!(st, 400, "{html}");
    assert!(html.contains("already taken"), "{html}");
    let (_, (st, _, html)) = password_signup(&s, &mut other, &f, &pkce(), &format!("{label}x"), &email).await;
    assert_eq!(st, 400, "{html}");
    assert!(html.contains("already waiting for its confirmation"), "{html}");

    // "Check your email", themed like the other pages, survives a refresh
    let (st, h, html) = check_page(&s, &mut b, &did).await;
    assert_eq!(st, 200, "{html}");
    assert!(html.contains("<h1>Check your email</h1>"), "{html}");
    assert!(html.contains(&format!("We sent a 6-digit code to <b>{email}</b>")), "{html}");
    assert!(html.contains(&format!("<b>@{handle}</b>")) && html.contains("http://localhost"), "{html}");
    assert!(html.contains("Resend code") && html.contains("Use a different email"), "{html}");
    assert!(h["content-security-policy"].to_str().unwrap().contains("form-action 'self' http://127.0.0.1"));
    // another browser can't see it
    let (st, _, _) = check_page(&s, &mut Browser::default(), &did).await;
    assert_eq!(st, 403);
    // the mail: a code and a link, both themed
    let mails = dev_mail(&s, &email).await;
    assert_eq!(mails.len(), 1);
    assert_eq!(mails[0]["subject"], "Confirm Your Email to Create Your Account");
    let code = code_of(&s, &email).await;
    assert!(code.len() == 6 && code.bytes().all(|c| c.is_ascii_digit()), "{code}");

    // without the CSRF token: refused
    let (st, _, _) = b.post(&s, "/oauth/sign-up/email", &[("id", &did), ("code", &code), ("action", "confirm")]).await;
    assert_eq!(st, 403);
    // no code, then a wrong one: counted
    let (st, _, html) = post_check(&s, &mut b, &did, &html, &[("action", "confirm")]).await;
    assert_eq!(st, 400);
    assert!(html.contains("Enter the 6-digit code from the email."), "{html}");
    let (st, _, html) = post_check(&s, &mut b, &did, &html, &[("action", "confirm"), ("code", not(&code))]).await;
    assert_eq!(st, 400);
    assert!(html.contains("That code isn&#39;t right. 4 tries left."), "{html}");
    assert!(!exists(&s, &did).await);
    // the right one (spaces are fine): the account, signed in, on to consent
    let spaced = format!("{} {}", &code[..3], &code[3..]);
    let (st, _, consent) = post_check(&s, &mut b, &did, &html, &[("action", "confirm"), ("code", &spaced)]).await;
    assert_eq!(st, 200, "{consent}");
    assert_eq!(hidden_field(&consent, "did").as_deref(), Some(did.as_str()));
    let sess = allow(&s, &mut b, &f, &p, &ru, &consent, &did).await;
    assert_eq!((&sess["handle"], &sess["email"]), (&json!(handle), &json!(email)));
    assert_eq!(sess["emailConfirmed"], json!(true), "{sess}");
    assert_eq!(plc.posts(), 1);
    assert!(resolves(&s, &handle).await);
    // the password works; the page, once used, says the account is ready
    let r = s
        .http
        .post(format!("{}/xrpc/com.atproto.server.createSession", s.base))
        .json(&json!({"identifier": handle, "password": PASSWORD}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    let (st, _, html) = check_page(&s, &mut b, &did).await;
    assert_eq!(st, 200);
    assert!(html.contains("Your account is ready"), "{html}");
    let acct = s.app.account(&did).await.ok().unwrap();
    assert!(acct.email_confirmed && acct.extra.contains_key("emailConfirmedAt"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_link_confirms_in_any_browser() {
    let plc = MockPlc::start().await;
    let s = srv(&plc, |_| {}).await;
    let dk = DpopKey::new();
    let f = Flow::loopback("atproto transition:email", &dk).with("prompt", "create");
    let p = pkce();
    let mut b = Browser::default();
    let label = fresh("el");
    let email = format!("{label}@example.com");
    let (ru, (_, h, _)) = password_signup(&s, &mut b, &f, &p, &label, &email).await;
    let did = pending_did(&h);
    let link = link_of(&s, &email).await;

    // another browser (the phone with the mail app): one button, then done
    let mut phone = Browser::default();
    let (st, _, html) = phone.get(&s, &format!("{}{link}", s.base)).await;
    assert_eq!(st, 200, "{html}");
    assert!(html.contains("Confirm your email") && html.contains("Confirm and create account"), "{html}");
    assert!(!exists(&s, &did).await, "opening the link confirms nothing");
    let t = hidden_field(&html, "t").unwrap();
    let (st, _, done) = phone.post(&s, "/oauth/sign-up/confirm", &[("id", &did), ("t", &t)]).await;
    assert_eq!(st, 200, "{done}");
    assert!(done.contains("Email confirmed") && done.contains("choose Confirm to continue"), "{done}");
    assert!(exists(&s, &did).await);
    assert_eq!(plc.posts(), 1);
    // used: the link says so
    let (st, _, again) = phone.post(&s, "/oauth/sign-up/confirm", &[("id", &did), ("t", &t)]).await;
    assert_eq!(st, 200, "{again}");
    assert!(again.contains("is ready"), "{again}");

    // the tab that signed up: a refresh shows it, Confirm carries on
    let (st, _, html) = check_page(&s, &mut b, &did).await;
    assert_eq!(st, 200);
    assert!(html.contains("<h1>Email confirmed</h1>") && html.contains(">Continue</button>"), "{html}");
    let (st, _, consent) = post_check(&s, &mut b, &did, &html, &[("action", "confirm")]).await;
    assert_eq!(st, 200, "{consent}");
    let sess = allow(&s, &mut b, &f, &p, &ru, &consent, &did).await;
    assert_eq!(sess["emailConfirmed"], json!(true));

    // the link in the browser that signed up: straight on to consent
    let mut b2 = Browser::default();
    let label2 = fresh("el");
    let email2 = format!("{label2}@example.com");
    let p2 = pkce();
    let (ru2, (_, h, _)) = password_signup(&s, &mut b2, &f, &p2, &label2, &email2).await;
    let did2 = pending_did(&h);
    let link = link_of(&s, &email2).await;
    let (_, _, html) = b2.get(&s, &format!("{}{link}", s.base)).await;
    let t = hidden_field(&html, "t").unwrap();
    let (st, _, consent) = b2.post(&s, "/oauth/sign-up/confirm", &[("id", &did2), ("t", &t)]).await;
    assert_eq!(st, 200, "{consent}");
    allow(&s, &mut b2, &f, &p2, &ru2, &consent, &did2).await;
    // a forged link confirms nothing
    let (st, _, html) = b.get(&s, &format!("{}/oauth/sign-up/confirm?id={}&t=forged", s.base, enc(&did))).await;
    assert_eq!(st, 200, "{html}");
    let (st, _, html) = b.get(&s, &format!("{}/oauth/sign-up/confirm?id=did%3Aplc%3Anope&t=x", s.base)).await;
    assert_eq!(st, 400);
    assert!(html.contains("This link has expired"), "{html}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn resend_waits_a_minute_and_a_different_email_keeps_the_handle() {
    let plc = MockPlc::start().await;
    let s = srv(&plc, |_| {}).await;
    let dk = DpopKey::new();
    let f = Flow::loopback("atproto transition:email", &dk).with("prompt", "create");
    let p = pkce();
    let mut b = Browser::default();
    let label = fresh("er");
    let (handle, email) = (format!("{label}.vlpds.test"), format!("{label}@example.com"));
    let (ru, (_, h, _)) = password_signup(&s, &mut b, &f, &p, &label, &email).await;
    let did = pending_did(&h);
    let first = code_of(&s, &email).await;
    let (_, _, html) = check_page(&s, &mut b, &did).await;
    let (st, _, html) = post_check(&s, &mut b, &did, &html, &[("action", "resend")]).await;
    assert_eq!(st, 429, "{html}");
    assert!(html.contains("Please wait") && html.contains("seconds before asking for another code"), "{html}");
    assert_eq!(dev_mail(&s, &email).await.len(), 1);
    // a minute on: a new code and link, the old ones dead
    assert!(vlpds::xrpc::backdate_pending_signup(&s.app, &did, 61).await.ok().unwrap());
    let old_link = link_of(&s, &email).await;
    let (st, _, html) = post_check(&s, &mut b, &did, &html, &[("action", "resend")]).await;
    assert_eq!(st, 200, "{html}");
    assert!(html.contains(&format!("We sent a new code to {email}.")), "{html}");
    assert_eq!(dev_mail(&s, &email).await.len(), 2);
    let second = code_of(&s, &email).await;
    if second != first {
        let (st, _, again) = post_check(&s, &mut b, &did, &html, &[("action", "confirm"), ("code", &first)]).await;
        assert_eq!(st, 400, "{again}");
    }
    let (st, _, stale) = b.get(&s, &format!("{}{old_link}", s.base)).await;
    assert_eq!(st, 400);
    assert!(stale.contains("replaced by a newer email"), "{stale}");

    // Use a different email: the handle stays, the new address is mailed
    // at once, the old one is free again
    let (st, _, form) = post_check(&s, &mut b, &did, &html, &[("action", "change")]).await;
    assert_eq!(st, 200);
    assert!(form.contains("<h1>Use a different email</h1>") && form.contains("name=\"email\""), "{form}");
    let (st, _, bad) = post_check(&s, &mut b, &did, &form, &[("action", "set-email"), ("email", "nope")]).await;
    assert_eq!(st, 400);
    assert!(bad.contains("Enter a valid email address.") && bad.contains("name=\"email\""), "{bad}");
    let new = format!("{label}-new@example.com");
    let (st, _, html) = post_check(&s, &mut b, &did, &form, &[("action", "set-email"), ("email", &new)]).await;
    assert_eq!(st, 200, "{html}");
    assert!(html.contains(&format!("We sent a new code to {new}.")), "{html}");
    let code = code_of(&s, &new).await;
    let (st, _, consent) = post_check(&s, &mut b, &did, &html, &[("action", "confirm"), ("code", &code)]).await;
    assert_eq!(st, 200, "{consent}");
    let sess = allow(&s, &mut b, &f, &p, &ru, &consent, &did).await;
    assert_eq!((&sess["handle"], &sess["email"], &sess["emailConfirmed"]), (&json!(handle), &json!(new), &json!(true)));
    // the first address was released
    let (_, (st, _, html)) = password_signup(&s, &mut Browser::default(), &f, &pkce(), &fresh("er"), &email).await;
    assert_eq!(st, 303, "{html}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lapsed_or_locked_sign_up_lets_its_handle_go() {
    let plc = MockPlc::start().await;
    let s = srv(&plc, |_| {}).await;
    let dk = DpopKey::new();
    let f = Flow::loopback("atproto", &dk).with("prompt", "create");
    let mut b = Browser::default();
    let label1 = fresh("ex");
    let email = format!("{label1}@example.com");
    let (_, (_, h, _)) = password_signup(&s, &mut b, &f, &pkce(), &label1, &email).await;
    let did = pending_did(&h);
    let link = link_of(&s, &email).await;
    // 24 hours on: the page says so, and the handle is free
    assert!(vlpds::xrpc::backdate_pending_signup(&s.app, &did, 24 * 3600 + 1).await.ok().unwrap());
    let (st, _, html) = check_page(&s, &mut b, &did).await;
    assert_eq!(st, 400);
    assert!(html.contains("<h1>Sign-up expired</h1>") && html.contains("no account was created"), "{html}");
    let (st, _, html) = b.get(&s, &format!("{}{link}", s.base)).await;
    assert_eq!(st, 400);
    assert!(html.contains("This link has expired"), "{html}");
    let (_, (st, h2, html)) =
        password_signup(&s, &mut Browser::default(), &f, &pkce(), &label1, "other@example.com").await;
    assert_eq!(st, 303, "{html}");
    let did2 = pending_did(&h2);
    assert_ne!(did, did2);
    assert_eq!(plc.posts(), 0);
    // the GC voids a lapsed one nobody looked at
    assert!(vlpds::xrpc::backdate_pending_signup(&s.app, &did2, 24 * 3600 + 1).await.ok().unwrap());
    assert!(vlpds::xrpc::sweep_pending_signups(&s.app).await.ok().unwrap() >= 1);
    assert!(!vlpds::xrpc::backdate_pending_signup(&s.app, &did2, 0).await.ok().unwrap());

    // five wrong codes: cancelled, the handle free again
    let label3 = fresh("ek");
    let email3 = format!("{label3}@example.com");
    let (_, (_, h, _)) = password_signup(&s, &mut b, &f, &pkce(), &label3, &email3).await;
    let did3 = pending_did(&h);
    let code = code_of(&s, &email3).await;
    let (_, _, mut html) = check_page(&s, &mut b, &did3).await;
    for left in (1..5).rev() {
        let (st, _, next) = post_check(&s, &mut b, &did3, &html, &[("action", "confirm"), ("code", not(&code))]).await;
        assert_eq!(st, 400);
        let tries = if left == 1 { "try" } else { "tries" };
        assert!(next.contains(&format!("{left} {tries} left.")), "{next}");
        html = next;
    }
    let (st, _, gone) = post_check(&s, &mut b, &did3, &html, &[("action", "confirm"), ("code", not(&code))]).await;
    assert_eq!(st, 400);
    assert!(gone.contains("<h1>Sign-up cancelled</h1>") && gone.contains("Too many wrong codes"), "{gone}");
    // the right code is no use now
    let (st, _, _) = post_check(&s, &mut b, &did3, &html, &[("action", "confirm"), ("code", &code)]).await;
    assert_eq!(st, 400);
    assert!(!exists(&s, &did3).await);
    let (_, (st, _, html)) = password_signup(&s, &mut Browser::default(), &f, &pkce(), &label3, &email3).await;
    assert_eq!(st, 303, "{html}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_passkey_sign_up_waits_for_its_code_too() {
    let plc = MockPlc::start().await;
    let s = srv(&plc, |c| {
        c.signup_methods = true;
        c.suggest_signup_handle = true;
    })
    .await;
    let dk = DpopKey::new();
    let f = Flow::loopback("atproto transition:email", &dk).with("prompt", "create");
    let p = pkce();
    let mut b = Browser::default();
    let label = fresh("ep");
    let (handle, email) = (format!("{label}.vlpds.test"), format!("{label}@example.com"));
    let (ru, (st, _, html)) = passkey_step(&s, &mut b, &f, &p, &label, &email).await;
    assert_eq!(st, 200, "{html}");
    let did = String::from_utf8(unb64u(&attr(&html, "data-user"))).unwrap();
    let mut key = SoftKey::synced(&s.base);
    let cred = key.register(&creation_options(&html), &Lie::default());
    let (st, h, body) = post_registration(&s, &mut b, &ru, &html, &cred).await;
    assert_eq!(st, 303, "{body}");
    // the passkey's DID, still nothing created
    assert_eq!(pending_did(&h), did);
    assert!(!exists(&s, &did).await);
    assert_eq!(plc.posts(), 0);
    let (_, _, html) = check_page(&s, &mut b, &did).await;
    let code = code_of(&s, &email).await;
    let (st, _, consent) = post_check(&s, &mut b, &did, &html, &[("action", "confirm"), ("code", &code)]).await;
    assert_eq!(st, 200, "{consent}");
    let sess = allow(&s, &mut b, &f, &p, &ru, &consent, &did).await;
    assert_eq!((&sess["handle"], &sess["emailConfirmed"]), (&json!(handle), &json!(true)));
    assert_eq!(plc.posts(), 1);
    // the passkey is the account's way in
    let f2 = Flow::loopback("atproto", &dk);
    let p2 = pkce();
    let ru = f2.request_uri(&s, &p2, "st").await;
    let mut b2 = Browser::default();
    let (_, _, html) = b2.authorize(&s, &f2, &ru).await;
    let a = key.assert(&attr(&html, "data-challenge"), &Lie::default());
    let hidden = [("request_uri", ru.as_str()), ("csrf", &csrf_of(&html))];
    let (st, _, html) = post_assertion(&s, &mut b2, "/oauth/authorize/sign-in", &hidden, "passkey", &a).await;
    assert_eq!(st, 200, "{html}");
    assert!(html.contains("Authorize access") && html.contains(&handle), "{html}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_provider_that_vouched_for_the_email_skips_the_code() {
    let plc = MockPlc::start().await;
    let s = srv(&plc, |_| {}).await;
    let idp = Idp::start().await;
    add_provider(&s, &idp, "example", json!({"signup": "open", "trustEmail": true})).await;
    let label1 = fresh("eg");
    let email = format!("{label1}@example.com");
    idp.state.lock().email = Some(email.clone());
    let dk = DpopKey::new();
    let f = Flow::loopback("atproto transition:email", &dk);
    let p = pkce();
    let mut b = Browser::default();
    let ru = f.request_uri(&s, &p, "g").await;
    let (_, _, html) = b.authorize(&s, &f, &ru).await;
    let start = crate::federated::href(&html, "/oauth/federated/start?provider=").unwrap();
    let (st, _, form) = through_idp(&s, &mut b, &start).await;
    assert_eq!(st, 200, "{form}");
    let (st, _, consent) = post_signup(&s, &mut b, &form, &label1, &email, "").await;
    assert_eq!(st, 200, "{consent}");
    let did = hidden_field(&consent, "did").unwrap();
    let sess = allow(&s, &mut b, &f, &p, &ru, &consent, &did).await;
    assert_eq!(sess["emailConfirmed"], json!(true));
    assert!(dev_mail(&s, &email).await.is_empty());

    // the same provider, but the person typed another address: a code first
    idp.state.lock().sub = format!("other-{label1}");
    let p = pkce();
    let mut b = Browser::default();
    let ru = f.request_uri(&s, &p, "g2").await;
    let (_, _, html) = b.authorize(&s, &f, &ru).await;
    let start = crate::federated::href(&html, "/oauth/federated/start?provider=").unwrap();
    let (_, _, form) = through_idp(&s, &mut b, &start).await;
    let typed = format!("{label1}-typed@example.com");
    let label2 = fresh("eg");
    let (st, h, body) = post_signup(&s, &mut b, &form, &label2, &typed, "").await;
    assert_eq!(st, 303, "{body}");
    let did = pending_did(&h);
    assert!(!exists(&s, &did).await);
    let (_, _, html) = check_page(&s, &mut b, &did).await;
    let code = code_of(&s, &typed).await;
    let (st, _, consent) = post_check(&s, &mut b, &did, &html, &[("action", "confirm"), ("code", &code)]).await;
    assert_eq!(st, 200, "{consent}");
    let sess = allow(&s, &mut b, &f, &p, &ru, &consent, &did).await;
    assert_eq!((&sess["email"], &sess["emailConfirmed"]), (&json!(typed), &json!(true)));
    // no password: the provider is its way in
    let r = s
        .http
        .post(format!("{}/xrpc/com.atproto.server.createSession", s.base))
        .json(&json!({"identifier": format!("{label2}.vlpds.test"), "password": ""}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 401);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unverified_provider_email_needs_the_code() {
    let plc = MockPlc::start().await;
    let s = srv(&plc, |_| {}).await;
    let idp = Idp::start().await;
    // no trustEmail: the provider's word isn't taken
    add_provider(&s, &idp, "example", json!({"signup": "open"})).await;
    let label1 = fresh("eu");
    let email = format!("{label1}@example.com");
    idp.state.lock().email = Some(email.clone());
    // from the account page (no OAuth request): back to it afterwards
    let mut b = Browser::default();
    let (_, _, html) = b.get(&s, &format!("{}/oauth/account", s.base)).await;
    let start = crate::federated::href(&html, "/oauth/federated/start?provider=").unwrap();
    let (st, _, form) = through_idp(&s, &mut b, &start).await;
    assert_eq!(st, 200, "{form}");
    let (st, h, body) = post_signup(&s, &mut b, &form, &label1, &email, "").await;
    assert_eq!(st, 303, "{body}");
    let did = pending_did(&h);
    // the ticket is spent: the form can't make a second one
    let (st, _, _) = post_signup(&s, &mut b, &form, &fresh("eu"), &email, "").await;
    assert_eq!(st, 400);
    let (st, _, html) = check_page(&s, &mut b, &did).await;
    assert_eq!(st, 200, "{html}");
    assert!(!html.contains("to continue to"), "no app: {html}");
    let code = code_of(&s, &email).await;
    let (st, h, body) = post_check(&s, &mut b, &did, &html, &[("action", "confirm"), ("code", &code)]).await;
    assert_eq!(st, 303, "{body}");
    assert_eq!(h["location"], "/oauth/account");
    let acct = s.app.account(&did).await.ok().unwrap();
    assert!(acct.email_confirmed);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_account_page_signs_up_through_the_api() {
    let plc = MockPlc::start().await;
    let s = srv(&plc, |_| {}).await;
    let d = s.get_json("/xrpc/com.atproto.server.describeServer").await;
    assert_eq!(d["vlpds"]["signupEmailConfirmation"], json!(true));
    let label1 = fresh("ea");
    let (handle, email) = (format!("{label1}.vlpds.test"), format!("{label1}@example.com"));
    let body = json!({"handle": handle, "email": email, "password": PASSWORD});
    let (st, out) = xrpc(&s, "vlpds.account.startSignup", body.clone()).await;
    assert_eq!(st, 200, "{out}");
    assert_eq!((&out["emailSent"], &out["handle"], &out["email"]), (&json!(true), &json!(handle), &json!(email)));
    let token = out["signupToken"].as_str().unwrap().to_string();
    let did = token.rsplit_once('.').unwrap().0.to_string();
    assert!(!exists(&s, &did).await);
    // createAccount's checks: the handle is held
    let (st, j) = xrpc(
        &s,
        "vlpds.account.startSignup",
        json!({"handle": handle, "email": "x@example.com", "password": PASSWORD}),
    )
    .await;
    assert_eq!((st, &j["error"]), (400, &json!("HandleNotAvailable")), "{j}");
    // resend: a minute apart
    let (st, j) = xrpc(&s, "vlpds.account.resendSignupCode", json!({"signupToken": token})).await;
    assert_eq!((st, &j["error"]), (429, &json!("RateLimitExceeded")), "{j}");
    let code = code_of(&s, &email).await;
    let (st, j) = xrpc(&s, "vlpds.account.confirmSignup", json!({"signupToken": token})).await;
    assert_eq!((st, &j["error"]), (400, &json!("InvalidCode")), "{j}");
    let (st, j) = xrpc(&s, "vlpds.account.confirmSignup", json!({"signupToken": token, "code": not(&code)})).await;
    assert_eq!(
        (st, &j["error"], &j["message"]),
        (400, &json!("InvalidCode"), &json!("That code isn't right. 4 tries left."))
    );
    // a token for another sign-up's DID is no token
    let (st, _) =
        xrpc(&s, "vlpds.account.confirmSignup", json!({"signupToken": format!("{did}.forged"), "code": code})).await;
    assert_eq!(st, 400);
    let (st, j) = xrpc(&s, "vlpds.account.confirmSignup", json!({"signupToken": token, "code": code})).await;
    assert_eq!(st, 200, "{j}");
    assert_eq!((&j["did"], &j["handle"]), (&json!(did), &json!(handle)));
    let (st, sess) = s.bearer(j["accessJwt"].as_str().unwrap(), "com.atproto.server.getSession", false, None).await;
    assert_eq!((st, &sess["emailConfirmed"]), (200, &json!(true)));
    // once
    let (st, j) = xrpc(&s, "vlpds.account.confirmSignup", json!({"signupToken": token, "code": code})).await;
    assert_eq!((st, &j["error"]), (400, &json!("ExpiredSignup")), "{j}");

    // the link instead, then the page asks with no code
    let label2 = fresh("ea");
    let email2 = format!("{label2}@example.com");
    let body = json!({"handle": format!("{label2}.vlpds.test"), "email": email2, "password": PASSWORD});
    let (_, out) = xrpc(&s, "vlpds.account.startSignup", body).await;
    let token2 = out["signupToken"].as_str().unwrap().to_string();
    let link = link_of(&s, &email2).await;
    let mut b = Browser::default();
    let (_, _, html) = b.get(&s, &format!("{}{link}", s.base)).await;
    let did2 = hidden_field(&html, "id").unwrap();
    let t = hidden_field(&html, "t").unwrap();
    let (st, _, done) = b.post(&s, "/oauth/sign-up/confirm", &[("id", &did2), ("t", &t)]).await;
    assert_eq!(st, 200);
    assert!(done.contains("Email confirmed"), "{done}");
    let (st, j) = xrpc(&s, "vlpds.account.confirmSignup", json!({"signupToken": token2})).await;
    assert_eq!(st, 200, "{j}");
    assert_eq!(j["did"], json!(did2));

    // cancelled: the handle and email are free again
    let label3 = fresh("ea");
    let body = json!({"handle": format!("{label3}.vlpds.test"), "email": format!("{label3}@example.com"), "password": PASSWORD});
    let (_, out) = xrpc(&s, "vlpds.account.startSignup", body.clone()).await;
    let (st, _) = xrpc(&s, "vlpds.account.cancelSignup", json!({"signupToken": out["signupToken"]})).await;
    assert_eq!(st, 200);
    let (st, out) = xrpc(&s, "vlpds.account.startSignup", body).await;
    assert_eq!(st, 200, "{out}");
    // a sixth sign-up from this address within the hour: refused
    let label4 = fresh("ea");
    let body = json!({"handle": format!("{label4}.vlpds.test"), "email": format!("{label4}@example.com"), "password": PASSWORD});
    let (st, j) = xrpc(&s, "vlpds.account.startSignup", body).await;
    assert_eq!(st, 200, "{j}");
    let label5 = fresh("ea");
    let body = json!({"handle": format!("{label5}.vlpds.test"), "email": format!("{label5}@example.com"), "password": PASSWORD});
    let (st, j) = xrpc(&s, "vlpds.account.startSignup", body).await;
    assert_eq!(
        (st, &j["message"]),
        (429, &json!("Too many sign-ups from your network. Please try again later.")),
        "{j}"
    );
    // both buckets are on the console's list
    let (st, rl) = admin_get(&s, "vlpds.admin.getRateLimits").await;
    assert_eq!(st, 200, "{rl}");
    let text = rl.to_string();
    assert!(text.contains("signup-pending-ip") && text.contains("signup-mail-address"), "{rl}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refused_mail_keeps_the_sign_up() {
    let plc = MockPlc::start().await;
    // the provider's quota is spent: every account mail is refused
    let s = srv(&plc, |c| c.mail_daily_budget = 0).await;
    let dk = DpopKey::new();
    let f = Flow::loopback("atproto", &dk).with("prompt", "create");
    let mut b = Browser::default();
    let label = fresh("em");
    let email = format!("{label}@example.com");
    let (_, (st, h, body)) = password_signup(&s, &mut b, &f, &pkce(), &label, &email).await;
    assert_eq!(st, 303, "{body}");
    let did = pending_did(&h);
    let (st, _, html) = check_page(&s, &mut b, &did).await;
    assert_eq!(st, 200);
    assert!(html.contains("We couldn&#39;t send the email right now"), "{html}");
    assert!(html.contains("is saved") && html.contains("Resend code"), "{html}");
    assert!(dev_mail(&s, &email).await.is_empty());
    let (st, _, html) = post_check(&s, &mut b, &did, &html, &[("action", "resend")]).await;
    assert_eq!(st, 429);
    assert!(html.contains("try again in a few minutes"), "{html}");
    // still there, still holding its handle
    assert!(vlpds::xrpc::backdate_pending_signup(&s.app, &did, 0).await.ok().unwrap());
    let (_, (st, _, _)) = password_signup(&s, &mut Browser::default(), &f, &pkce(), &label, "x@example.com").await;
    assert_eq!(st, 400);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn create_account_is_refused_but_operators_migrations_and_characters_work() {
    let (plc, docs) = crate::migration::stub_plc().await;
    let old = crate::migration::pds(&plc, "did:web:old-pds.test").await;
    let plc2 = plc.clone();
    let new = TestServer::spawn_with(move |c| {
        c.plc_url = plc2;
        c.service_did = "did:web:new-pds.test".into();
        c.require_email_confirmation = true;
        c.controlled_accounts = true;
    })
    .await;
    let handle = |p: &str| format!("{}.vlpds.test", crate::common::unique_name(p));
    let body = |h: &str| json!({"handle": h, "email": format!("{}@example.com", h.replace('.', "-")), "password": crate::common::PASSWORD});

    // a plain sign-up: refused, pointing at the sign-up page
    let r = new.xrpc.post("com.atproto.server.createAccount", &body(&handle("plain")), &Auth::None).await;
    r.err(400, "InvalidRequest");
    let msg = r.json["message"].as_str().unwrap();
    assert!(msg.contains(&format!("{}/account/signup", new.url)) && msg.contains("confirm their email"), "{msg}");

    // the operator: the admin token on createAccount, and the console's call
    let op = new.xrpc.post("com.atproto.server.createAccount", &body(&handle("op")), &Auth::Admin).await.ok();
    let ctrl_jwt = op["accessJwt"].as_str().unwrap().to_string();
    let h = handle("console");
    let r = new
        .xrpc
        .post(
            "vlpds.admin.createAccount",
            &json!({"handle": h, "email": format!("{}@example.com", h.replace('.', "-"))}),
            &Auth::Admin,
        )
        .await;
    assert!(r.is_ok(), "{}", r.text());

    // controlled accounts: no email, no confirmation
    let r = new
        .xrpc
        .post("vlpds.account.createControlledAccount", &json!({"handle": handle("elf")}), &Auth::Bearer(ctrl_jwt))
        .await;
    assert!(r.is_ok(), "{}", r.text());

    // a migration: createAccount with the DID and service auth from it
    let alice = old.create_account("mig").await;
    let doc = old.xrpc.get("com.atproto.identity.resolveDid", &[("did", &alice.did)], &Auth::None).await.ok()["didDoc"]
        .clone();
    docs.lock().unwrap().insert(alice.did.clone(), doc);
    let new_did = new.pds_did().await;
    let token = crate::migration::service_auth(&old, &alice, &new_did, "com.atproto.server.createAccount").await;
    // service auth alone doesn't make a new account
    let r =
        new.xrpc.post("com.atproto.server.createAccount", &body(&handle("svc")), &Auth::Bearer(token.clone())).await;
    r.err(400, "InvalidRequest");
    let mut moving = body(&handle("moved"));
    moving["did"] = json!(alice.did);
    let created = new.xrpc.post("com.atproto.server.createAccount", &moving, &Auth::Bearer(token)).await.ok();
    assert_eq!(created["did"], json!(alice.did));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn off_by_default() {
    let s = spawn().await;
    let a = create_account(&s, "eo").await;
    assert!(a.did.starts_with("did:"));
    let d = s.get_json("/xrpc/com.atproto.server.describeServer").await;
    assert!(d["vlpds"]["signupEmailConfirmation"].is_null(), "{d}");
    let (st, j) = xrpc(
        &s,
        "vlpds.account.startSignup",
        json!({"handle": "x.vlpds.test", "email": "x@example.com", "password": "pw"}),
    )
    .await;
    assert_eq!((st, &j["error"]), (400, &json!("InvalidRequest")), "{j}");
    let (st, _, _) = Browser::default().get(&s, &format!("{}/oauth/sign-up/email?id=did%3Aplc%3Ax", s.base)).await;
    assert_eq!(st, 400);
    // the OAuth sign-up creates the account at once, as before
    let dk = DpopKey::new();
    let f = Flow::loopback("atproto", &dk).with("prompt", "create");
    let mut b = Browser::default();
    let label = fresh("eo");
    let (_, (st, _, html)) = password_signup(&s, &mut b, &f, &pkce(), &label, &format!("{label}@example.com")).await;
    assert_eq!(st, 200, "{html}");
    assert!(html.contains("Authorize access"), "{html}");
}
