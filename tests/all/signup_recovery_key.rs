//! `--signup-recovery-key` (src/xrpc/oauth.rs `after_sign_up`): after an
//! OAuth sign-up makes the account, before consent, the person may put a
//! key made in their browser first in the new DID's rotation keys. Only the
//! did:key is posted; the step is once per sign-up, on the device that made
//! the account, and skipping it changes nothing.

use crate::common::use_plc;
use crate::email_confirm::{check_page, code_of, password_signup, pending_did, post_check};
use crate::oauth::*;
use std::sync::Arc;
use vlatproto::crypto::Keypair;
use vlpds::plc::mock::MockPlc;

async fn srv(plc: &MockPlc, confirm_email: bool) -> (Srv, Arc<Keypair>) {
    let url = plc.url.clone();
    let rot = Arc::new(Keypair::generate());
    let r = rot.clone();
    let s = spawn_with(move |c| {
        use_plc(c, url, r);
        c.signup_recovery_key = true;
        c.require_email_confirmation = confirm_email;
    })
    .await;
    (s, rot)
}

fn rotation_keys(plc: &MockPlc, did: &str) -> Vec<String> {
    let op = plc.last_op(did).expect("a PLC op");
    op["rotationKeys"].as_array().unwrap().iter().map(|k| k.as_str().unwrap().to_string()).collect()
}

/// PAR (prompt=create) and the sign-up form's password sign-up: the page
/// after it.
async fn sign_up(s: &Srv, b: &mut Browser, f: &Flow<'_>, p: &Pkce) -> (String, Page) {
    let ru = f.request_uri(s, p, "rk").await;
    let (st, _, html) = b.authorize(s, f, &ru).await;
    assert_eq!(st, 200, "{html}");
    let name = format!("rk{}", rand::random::<u32>() % 100000);
    let email = format!("{name}@example.com");
    let csrf = csrf_of(&html);
    let pairs = [
        ("request_uri", ru.as_str()),
        ("csrf", csrf.as_str()),
        ("handle", name.as_str()),
        ("email", email.as_str()),
        ("password", PASSWORD),
        ("action", "sign-up"),
    ];
    let page = b.post(s, "/oauth/authorize/sign-up", &pairs).await;
    (ru, page)
}

fn assert_step(page: &Page) -> String {
    let (st, h, html) = page;
    assert_eq!(*st, 200, "{html}");
    assert!(html.contains("Protect your identity") && !html.contains("Authorize access"), "{html}");
    assert!(html.contains("action=\"/oauth/authorize/recovery-key\""), "{html}");
    // the private key is shown by the page's own script, never in a field
    assert!(!html.contains("name=\"private"), "{html}");
    let csp = h.get("content-security-policy").unwrap().to_str().unwrap();
    assert!(csp.contains("script-src 'sha256-") && !csp.contains("unsafe-inline"), "{csp}");
    hidden_field(html, "did").expect("the new account's DID")
}

async fn post_step(s: &Srv, b: &mut Browser, ru: &str, html: &str, did: &str, extra: &[(&str, &str)]) -> Page {
    let csrf = csrf_of(html);
    let mut pairs = vec![("request_uri", ru), ("csrf", csrf.as_str()), ("did", did)];
    pairs.extend_from_slice(extra);
    b.post(s, "/oauth/authorize/recovery-key", &pairs).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_recovery_key_goes_first_and_the_flow_continues() {
    let plc = MockPlc::start().await;
    let (s, rot) = srv(&plc, false).await;
    let key = DpopKey::new();
    let f = Flow::loopback("atproto transition:generic", &key).with("prompt", "create");
    let p = pkce();
    let mut b = Browser::default();
    let (ru, page) = sign_up(&s, &mut b, &f, &p).await;
    let did = assert_step(&page);
    let before = rotation_keys(&plc, &did);
    assert_eq!(before.first().map(String::as_str), Some(rot.did_key().as_str()));

    // a malformed key: the step again, with the error, nothing submitted
    let posts = plc.posts();
    let (st, _, html) =
        post_step(&s, &mut b, &ru, &page.2, &did, &[("action", "add"), ("did_key", "did:key:zNope")]).await;
    assert_eq!(st, 400, "{html}");
    assert!(html.contains("isn&#39;t a key this page made"), "{html}");
    assert_eq!(plc.posts(), posts);
    // and this server's own key isn't a user's
    let server_key = rot.did_key();
    let (st, _, html) = post_step(&s, &mut b, &ru, &html, &did, &[("action", "add"), ("did_key", &server_key)]).await;
    assert_eq!(st, 502, "{html}");
    assert_eq!(plc.posts(), posts);

    // another browser can't use the step, even with the page's CSRF token
    let mine = Keypair::generate().did_key();
    let mut other = Browser::default();
    let (st, _, _) = post_step(&s, &mut other, &ru, &html, &did, &[("action", "add"), ("did_key", &mine)]).await;
    assert_ne!(st, 200);
    assert_eq!(plc.posts(), posts);

    // the browser's key: first, ahead of every key the DID had, then consent
    let (st, _, consent) = post_step(&s, &mut b, &ru, &html, &did, &[("action", "add"), ("did_key", &mine)]).await;
    assert_eq!(st, 200, "{consent}");
    assert!(consent.contains("Authorize access"), "{consent}");
    let after = rotation_keys(&plc, &did);
    let mut want = vec![mine.clone()];
    want.extend(before);
    assert_eq!(after, want);
    let acct = s.app.account(&did).await.ok().unwrap();
    assert_eq!(acct.extra.get("plcExternalOps"), Some(&serde_json::json!(true)), "its document is the directory's now");

    // once: the step can't run again for this request
    let (st, _, _) =
        post_step(&s, &mut b, &ru, &consent, &did, &[("action", "add"), ("did_key", &Keypair::generate().did_key())])
            .await;
    assert_eq!(st, 401);
    assert_eq!(rotation_keys(&plc, &did)[0], mine);

    // and the flow still finishes
    let ru2 = ru.clone();
    let (st, h, body) = b
        .post(
            &s,
            "/oauth/authorize/consent",
            &[("request_uri", &ru2), ("csrf", &csrf_of(&consent)), ("did", &did), ("action", "allow")],
        )
        .await;
    assert_eq!(st, 303, "{body}");
    tokens(&exchange(&s, &f, &location_params(&h).1["code"], &p, &[]).await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn not_now_changes_nothing() {
    let plc = MockPlc::start().await;
    let (s, _) = srv(&plc, false).await;
    let key = DpopKey::new();
    let f = Flow::loopback("atproto transition:generic", &key).with("prompt", "create");
    let mut b = Browser::default();
    let (ru, page) = sign_up(&s, &mut b, &f, &pkce()).await;
    let did = assert_step(&page);
    let ops = plc.ops(&did).len();
    // a key posted with "Not now" is ignored
    let k = Keypair::generate().did_key();
    let (st, _, consent) = post_step(&s, &mut b, &ru, &page.2, &did, &[("action", "skip"), ("did_key", &k)]).await;
    assert_eq!(st, 200, "{consent}");
    assert!(consent.contains("Authorize access"), "{consent}");
    assert_eq!(plc.ops(&did).len(), ops);
    assert!(s.app.account(&did).await.ok().unwrap().extra.get("plcExternalOps").is_none());
}

/// cavu's setup: the DID is minted before the email is confirmed (its
/// genesis op has no #atproto_kem, published once the account exists), and
/// the step comes once the code creates the account.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn after_the_email_code() {
    let plc = MockPlc::start().await;
    let (s, rot) = srv(&plc, true).await;
    let key = DpopKey::new();
    let f = Flow::loopback("atproto transition:generic", &key).with("prompt", "create");
    let p = pkce();
    let mut b = Browser::default();
    let name = format!("rke{}", rand::random::<u32>() % 100000);
    let email = format!("{name}@example.com");
    let (ru, (st, h, body)) = password_signup(&s, &mut b, &f, &p, &name, &email).await;
    assert_eq!(st, 303, "{body}");
    let did = pending_did(&h);
    let (_, _, html) = check_page(&s, &mut b, &did).await;
    let code = code_of(&s, &email).await;
    let page = post_check(&s, &mut b, &did, &html, &[("action", "confirm"), ("code", &code)]).await;
    assert_eq!(assert_step(&page), did);
    let mine = Keypair::generate().did_key();
    let (st, _, consent) = post_step(&s, &mut b, &ru, &page.2, &did, &[("action", "add"), ("did_key", &mine)]).await;
    assert_eq!(st, 200, "{consent}");
    assert!(consent.contains("Authorize access"), "{consent}");
    let keys = rotation_keys(&plc, &did);
    assert_eq!(keys[0], mine);
    assert!(keys.contains(&rot.did_key()));
    // only the rotation keys changed: the verification methods (the Spaces
    // key published after the account was made among them) are kept
    let ops = plc.ops(&did);
    let (prev, last) = (&ops[ops.len() - 2], &ops[ops.len() - 1]);
    assert_eq!(prev["verificationMethods"], last["verificationMethods"]);
    assert_eq!(prev["services"], last["services"]);
    assert_eq!(prev["alsoKnownAs"], last["alsoKnownAs"]);
}

/// Without a PLC directory there are no rotation keys to add to: straight
/// to consent.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn without_plc_straight_to_consent() {
    let s = spawn_with(|c| c.signup_recovery_key = true).await;
    let key = DpopKey::new();
    let f = Flow::loopback("atproto transition:generic", &key).with("prompt", "create");
    let mut b = Browser::default();
    let (_, (st, _, html)) = sign_up(&s, &mut b, &f, &pkce()).await;
    assert_eq!(st, 200, "{html}");
    assert!(html.contains("Authorize access") && !html.contains("Protect your identity"), "{html}");
}
