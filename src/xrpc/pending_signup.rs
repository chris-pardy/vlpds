//! `--require-email-confirmation`: a sign-up waits, as a pending sign-up,
//! until its email is confirmed, and only then is its account created.
//! Before that nothing of it exists: no account, no repo, no firehose event,
//! and no PLC genesis op sent. Its DID is minted ahead, as a passkey
//! sign-up's is (`server::prepare_did`): the signing key is held as a
//! reserved key and the genesis op kept here, unsent.
//!
//!   p/_signup:{did}\0p   the pending sign-up ([`Pending`])
//!
//! It holds its handle and email: the claims name its DID, and
//! `server::claim` counts a live pending sign-up as standing on them, so
//! nobody can take them over meanwhile. A password is kept hashed, a
//! passkey (already verified) and a sign-in provider's identity as they
//! will be written.
//!
//! The email has a 6-digit code (typed on the OAuth "Check your email"
//! page, or sent to vlpds.account.confirmSignup) and a link that confirms
//! in any browser. Both are stored as keyed digests and spent by the
//! confirmation, which creates the account through createAccount's own
//! path with the held DID, key and password hash, its email confirmed.
//! A resend replaces both. Five wrong codes void the sign-up, and so does
//! 24 hours (the reserved key's own lifetime): voiding releases the
//! claims and the key and drops the row. The GC sweeps lapsed rows hourly
//! (`server::spawn_reserved_key_gc`); a lapsed sign-up's claims can be
//! taken over before then.
//!
//! Who may see and continue it: the browser that started it (the OAuth
//! pages, `device_id`), or whoever holds its token (the account page's
//! vlpds.account.startSignup, `token_hash`). The link only confirms; the
//! starting browser or token holder then signs in.

use super::cas::{Cond, Op};
use super::server::{self as srv, invalid_request, to_json_bytes, CreateAccountIn, PreparedDid};
use super::*;
use crate::ratelimit::{self as rl, SIGNUP_MAIL_ADDRESS, SIGNUP_PENDING_IP};
use serde::Serialize;

pub fn routes() -> Router<Arc<App>> {
    Router::new()
        .route("/xrpc/vlpds.account.startSignup", post(start_signup))
        .route("/xrpc/vlpds.account.confirmSignup", post(confirm_signup))
        .route("/xrpc/vlpds.account.resendSignupCode", post(resend_signup_code))
        .route("/xrpc/vlpds.account.cancelSignup", post(cancel_signup))
}

pub(super) const ROW: &str = "p";
const PREFIX: &str = "_signup:";

fn routing(did: &str) -> String {
    format!("{PREFIX}{did}")
}

/// How long a sign-up waits for its email (the reserved key's lifetime).
pub(super) const TTL_SECS: i64 = 24 * 3600;
/// Between two mails of one sign-up to the same address.
pub(super) const RESEND_SECS: i64 = 60;
/// Wrong codes before the sign-up is voided.
pub(super) const MAX_WRONG: u32 = 5;
/// Mails one sign-up may send in all (resends and email changes).
const MAX_SENDS: u32 = 8;
/// A confirmed sign-up's row stays this long, so the browser or app that
/// started it can continue from it.
const CONFIRMED_KEEP_SECS: i64 = 3600;
/// The OAuth request of a sign-up waiting for its email lives this long.
pub(super) const REQUEST_TTL_SECS: i64 = 3600;

pub(super) const EXPIRED: &str = "This sign-up expired, so no account was created. Please start again.";
pub(super) const LOCKED: &str =
    "Too many wrong codes, so this sign-up was cancelled and no account was created. Please start again.";
pub(super) const ENTER_CODE: &str = "Enter the 6-digit code from the email.";
pub(super) const MAIL_LATER: &str =
    "We couldn't send the email right now. Please try again in a few minutes with Resend code.";
pub(super) const EMAIL_WAITING: &str = "A sign-up with this email is already waiting for its confirmation. Open the link in that email to finish it, or try again in a day.";
const TOO_MANY_SIGNUPS: &str = "Too many sign-ups from your network. Please try again later.";

pub(super) fn wrong_code(left: u32) -> String {
    format!("That code isn't right. {left} {} left.", if left == 1 { "try" } else { "tries" })
}

fn now() -> i64 {
    srv::now_secs() as i64
}

fn is_false(b: &bool) -> bool {
    !*b
}

/// The sign-in provider identity a provider sign-up is created with.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub(super) struct FedSignup {
    pub iss: String,
    pub sub: String,
    pub provider: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display: Option<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub(super) struct Pending {
    pub did: String,
    /// Full, checked.
    pub handle: String,
    /// Normalized.
    pub email: String,
    /// The form's first label and domain.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub label: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub domain: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub invite_code: String,
    /// The signing key, held as a reserved key (`_reserved:{did:key}`).
    pub did_key: String,
    /// The PLC genesis op, sent when the account is created.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub genesis: Option<J>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub passkey: Option<super::passkeys::Cred>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub federated: Option<FedSignup>,
    /// The browser that started it (the OAuth pages).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_id: Option<String>,
    /// vlpds.account.startSignup's token, as a keyed digest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_hash: Option<String>,
    /// The OAuth request it continues.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    /// A provider sign-up from the account page app, which gets the session.
    #[serde(default, skip_serializing_if = "is_false")]
    pub for_app: bool,
    /// Keyed digests of the mailed code and link; empty before the first
    /// mail and once spent.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub code_hash: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub link_hash: String,
    /// When the last mail went out (unix seconds); 0: none yet.
    #[serde(default)]
    pub sent_at: i64,
    #[serde(default)]
    pub sends: u32,
    #[serde(default)]
    pub wrong: u32,
    pub created_at: i64,
    pub expires_at: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirmed_at: Option<i64>,
}

impl Pending {
    /// Waiting for its email, and not lapsed.
    pub(super) fn live(&self, now: i64) -> bool {
        self.confirmed_at.is_none() && now < self.expires_at
    }

    /// What signs the starting browser in once it's created.
    pub(super) fn auth_cred(&self) -> Option<String> {
        match (&self.passkey, &self.federated) {
            (Some(c), _) => Some(c.auth_ref()),
            (None, Some(f)) => Some(crate::federated::auth_ref(&f.iss, &f.sub)),
            (None, None) => None,
        }
    }
}

/// A pending sign-up as read, with its row for compare-and-swap.
pub(super) struct Held {
    pub p: Pending,
    raw: Bytes,
}

pub(super) async fn load(app: &App, did: &str) -> XResult<Option<Held>> {
    if !did.starts_with("did:") {
        return Ok(None);
    }
    let Some(raw) = app.get_private(&routing(did), ROW).await? else { return Ok(None) };
    let p = serde_json::from_slice(&raw).map_err(XrpcError::from_err)?;
    Ok(Some(Held { p, raw }))
}

/// Writes `held.p` over the row it was read as; Ok(false): it changed
/// meanwhile.
async fn save(app: &App, held: &mut Held) -> XResult<bool> {
    let val = Bytes::from(to_json_bytes(&held.p));
    let cond = Cond::eq(ROW, Some(held.raw.clone()));
    let applied =
        app.private_cas(&routing(&held.p.did), vec![cond], vec![Op::put(ROW, Some(val.clone()))]).await?.applied;
    if applied {
        held.raw = val;
    }
    Ok(applied)
}

async fn reload(app: &App, did: &str) -> XResult<Held> {
    load(app, did).await?.ok_or_else(|| XrpcError::bad("ExpiredSignup", EXPIRED))
}

pub(super) async fn drop_row(app: &App, did: &str) -> XResult<()> {
    let r = routing(did);
    app.put_private(&r, vec![srv::pmut(&r, ROW, None)]).await
}

fn count(result: &str) {
    crate::metrics::PENDING_SIGNUPS.with_label_values(&[result]).inc();
}

/// `server::claim`'s standing of a claim held by `did` with no account: a
/// live pending sign-up holds it.
pub(super) async fn stands(app: &App, did: &str) -> XResult<bool> {
    Ok(load(app, did).await?.is_some_and(|h| h.p.live(now())))
}

/// Keyed by the server secret, like email tokens: the code has 20 bits.
fn digest(app: &App, what: &str, did: &str, secret: &str) -> String {
    let key = crate::oauth::util::derive_secret(&app.config.jwt_secret, "pending-signup");
    let mac =
        crate::oauth::util::hmac_sha256(&key, &[what.as_bytes(), b"\0", did.as_bytes(), b"\0", secret.as_bytes()]);
    hex::encode(mac)
}

fn digest_ok(app: &App, what: &str, did: &str, secret: &str, stored: &str) -> bool {
    !stored.is_empty() && crate::auth::ct_eq(digest(app, what, did, secret).as_bytes(), stored.as_bytes())
}

/// Six digits, uniform.
fn new_code() -> String {
    loop {
        let mut b = [0u8; 4];
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut b);
        let x = u32::from_le_bytes(b);
        // the largest multiple of a million below 2^32
        if x < 4_294_000_000 {
            return format!("{:06}", x % 1_000_000);
        }
    }
}

/// The link's secret matches the newest mail.
pub(super) fn link_ok(app: &App, p: &Pending, token: &str) -> bool {
    digest_ok(app, "link", &p.did, token, &p.link_hash)
}

pub(super) fn link_url(app: &App, did: &str, token: &str) -> String {
    format!(
        "{}/oauth/sign-up/confirm?id={}&t={token}",
        app.public_url.trim_end_matches('/'),
        crate::oauth::util::encode_uri_component(did)
    )
}

/// A new sign-up, as its form gave it.
#[derive(Default)]
pub(super) struct Start {
    /// Full (a served domain's), as typed.
    pub handle: String,
    pub label: String,
    pub domain: String,
    pub email: String,
    pub invite_code: String,
    pub password: Option<String>,
    /// A passkey sign-up's DID, minted ahead: (did, did:key, genesis op).
    pub prepared: Option<(String, String, Option<J>)>,
    pub passkey: Option<super::passkeys::Cred>,
    pub federated: Option<FedSignup>,
    pub device_id: Option<String>,
    pub request_id: Option<String>,
    pub for_app: bool,
    /// From vlpds.account.startSignup: a token names it.
    pub api: bool,
}

pub(super) struct Started {
    pub held: Held,
    /// `{did}.{secret}`, for an API sign-up.
    pub token: Option<String>,
    pub sent: Mailed,
}

/// What a mail attempt did.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Mailed {
    Sent,
    /// Seconds until a resend.
    Wait(i64),
    /// signup-mail-address is spent.
    AddressLimit,
    /// A mail budget is spent (the provider's quota): try again later.
    MailLimited,
    /// The sign-up has sent [`MAX_SENDS`].
    TooMany,
}

impl Mailed {
    /// The refusal, for a page or an error.
    pub(super) fn refusal(&self) -> Option<String> {
        match self {
            Mailed::Sent => None,
            Mailed::Wait(s) => Some(format!(
                "Please wait {s} second{} before asking for another code.",
                if *s == 1 { "" } else { "s" }
            )),
            Mailed::AddressLimit => Some(
                "We've sent as many codes to this address as we can today. Use the newest one, or try again tomorrow."
                    .into(),
            ),
            Mailed::MailLimited => Some(MAIL_LATER.into()),
            Mailed::TooMany => Some("This sign-up has sent all the emails it can. Please start again.".into()),
        }
    }
}

/// createAccount's checks, then the pending sign-up: its DID minted (or
/// the passkey's), its handle and email claimed, and its first mail.
/// Nothing is sent to the directory. A refused mail leaves it waiting for
/// a resend. A passkey's reserved key is dropped on any refusal.
pub(super) async fn start(app: &App, s: Start) -> XResult<Started> {
    let key = s.prepared.as_ref().map(|(_, k, _)| k.clone());
    let r = start_inner(app, s).await;
    if let (Err(_), Some(k)) = (&r, key) {
        let _ = srv::take_reserved_key(app, &k).await;
    }
    r
}

async fn start_inner(app: &App, s: Start) -> XResult<Started> {
    let now = now();
    let email = s.email.trim().to_ascii_lowercase();
    // This browser's own earlier sign-up for the handle or the email (it
    // went Back to the form) gives way; another's email is waiting.
    let mut holders = Vec::new();
    if let Ok(h) = srv::normalize_handle(&s.handle) {
        holders.extend(app.resolve_handle(&h).await?);
    }
    if srv::valid_email(&email) {
        holders.extend(srv::did_by_email(app, &email).await?);
    }
    holders.dedup();
    let own = s.prepared.as_ref().map(|(d, _, _)| d.as_str());
    for holder in holders.iter().filter(|h| Some(h.as_str()) != own) {
        let Some(h) = load(app, holder).await? else { continue };
        if !h.p.live(now) {
            continue;
        }
        if s.device_id.is_some() && h.p.device_id == s.device_id {
            void(app, &h.p, "replaced").await;
        } else if h.p.email == email {
            return Err(XrpcError::bad("EmailPending", EMAIL_WAITING));
        }
    }
    let invite = Some(s.invite_code.trim().to_string()).filter(|c| !c.is_empty());
    let inp = CreateAccountIn {
        handle: s.handle.clone(),
        email: Some(email.clone()),
        invite_code: invite.clone(),
        ..Default::default()
    };
    let handle = srv::precheck_signup(app, &inp).await?;
    if let Some(code) = &invite {
        super::admin::usable_invite(app, code, &handle).await?;
    }
    let password = match &s.password {
        _ if s.passkey.is_some() || s.federated.is_some() => None,
        Some(p) if !p.trim().is_empty() => {
            if p.len() > srv::NEW_PASSWORD_MAX_LENGTH {
                return Err(invalid_request(format!(
                    "Password too long. Maximum length is {} characters.",
                    srv::NEW_PASSWORD_MAX_LENGTH
                )));
            }
            Some(p.clone())
        }
        _ => return Err(invalid_request("Password is required")),
    };
    // counted once the form is valid: a mistyped handle costs nothing
    if rl::check_ip(&[&SIGNUP_PENDING_IP], 1).is_err() {
        return Err(XrpcError {
            status: StatusCode::TOO_MANY_REQUESTS,
            error: "RateLimitExceeded".into(),
            message: TOO_MANY_SIGNUPS.into(),
        });
    }
    let password_hash = match password {
        Some(p) => Some(state::try_hash_password(&p).await.map_err(XrpcError::from)?),
        None => None,
    };
    let (did, did_key, genesis) = match s.prepared {
        Some(x) => x,
        None => srv::prepare_did(app, &handle).await?,
    };
    let (h, e) = tokio::join!(srv::claim_handle(app, &handle, &did), srv::claim_email(app, &email, &did));
    let (h_ok, e_ok) = (matches!(h, Ok(true)), matches!(e, Ok(true)));
    if !(h_ok && e_ok) {
        if h_ok {
            srv::release_handle(app, &handle, &did).await;
        }
        if e_ok {
            srv::release_email(app, &email, &did).await;
        }
        let _ = srv::take_reserved_key(app, &did_key).await;
        if !h? {
            return Err(XrpcError::bad("HandleNotAvailable", format!("Handle already taken: {handle}")));
        }
        e?;
        return Err(invalid_request(format!("Email already taken: {}", s.email.trim())));
    }
    let token = s.api.then(|| crate::oauth::util::random_id("", 24));
    let p = Pending {
        did: did.clone(),
        handle,
        email,
        label: s.label,
        domain: s.domain,
        invite_code: invite.unwrap_or_default(),
        did_key,
        genesis,
        password_hash,
        passkey: s.passkey,
        federated: s.federated,
        device_id: s.device_id,
        token_hash: token.as_ref().map(|t| digest(app, "token", &did, t)),
        request_id: s.request_id,
        for_app: s.for_app,
        created_at: now,
        expires_at: now + TTL_SECS,
        ..Default::default()
    };
    let val = Bytes::from(to_json_bytes(&p));
    let written =
        app.private_cas(&routing(&did), vec![Cond::eq(ROW, None)], vec![Op::put(ROW, Some(val.clone()))]).await;
    if !matches!(written, Ok(ref o) if o.applied) {
        void(app, &p, "error").await;
        return Err(written.err().unwrap_or_else(srv::cas_conflict));
    }
    count("started");
    let mut held = Held { p, raw: val };
    let sent = send(app, &mut held).await?;
    Ok(Started { held, token: token.map(|t| format!("{did}.{t}")), sent })
}

/// Mails a new code and link, replacing the last ones: not within
/// [`RESEND_SECS`] of the last mail, within the address's day
/// (`signup-mail-address`), then the mail budgets every account mail
/// spends. A refusal leaves the last mail's code and link working.
pub(super) async fn send(app: &App, held: &mut Held) -> XResult<Mailed> {
    let now = now();
    let p = &held.p;
    if p.sent_at > 0 && now - p.sent_at < RESEND_SECS {
        return Ok(Mailed::Wait(RESEND_SECS - (now - p.sent_at)));
    }
    if p.sends >= MAX_SENDS {
        return Ok(Mailed::TooMany);
    }
    if rl::check(&[&SIGNUP_MAIL_ADDRESS], &format!("mailto:{}", p.email), 1).is_err() {
        return Ok(Mailed::AddressLimit);
    }
    let purpose = crate::mail::SIGNUP_PURPOSE;
    let permit = match srv::mail_permit(app, None, &p.email, purpose, true).await {
        Ok(permit) => permit,
        Err(e) if srv::is_mail_limited(&e) => {
            count("mail_refused");
            return Ok(Mailed::MailLimited);
        }
        Err(e) => return Err(e),
    };
    let (code, link) = (new_code(), crate::oauth::util::random_id("", 24));
    let did = held.p.did.clone();
    held.p.code_hash = digest(app, "code", &did, &code);
    held.p.link_hash = digest(app, "link", &did, &link);
    held.p.sent_at = now;
    held.p.sends += 1;
    if !save(app, held).await? {
        return Err(srv::cas_conflict());
    }
    let email =
        crate::mail::Email::ConfirmSignup { handle: &held.p.handle, code: &code, link: &link_url(app, &did, &link) };
    srv::deliver(app, permit, &held.p.email, email);
    Ok(Mailed::Sent)
}

/// "Use a different email": the new address claimed (the old one
/// released) and mailed, keeping the handle, DID and password or passkey.
pub(super) async fn change_email(app: &App, held: &mut Held, new: &str) -> XResult<Mailed> {
    let email = new.trim().to_ascii_lowercase();
    if !srv::valid_email(&email) {
        return Err(invalid_request("Enter a valid email address."));
    }
    if !srv::email_supported(&email) {
        return Err(invalid_request("This email address is not supported, please use a different email."));
    }
    if email == held.p.email {
        return send(app, held).await;
    }
    if held.p.sends >= MAX_SENDS {
        return Ok(Mailed::TooMany);
    }
    let did = held.p.did.clone();
    if let Some(holder) = srv::did_by_email(app, &email).await?.filter(|h| *h != did) {
        if load(app, &holder).await?.is_some_and(|h| h.p.live(now())) {
            return Err(XrpcError::bad("EmailPending", EMAIL_WAITING));
        }
    }
    if !srv::claim_email(app, &email, &did).await? {
        return Err(invalid_request(format!("Email already taken: {}", new.trim())));
    }
    let old = std::mem::replace(&mut held.p.email, email.clone());
    held.p.code_hash.clear();
    held.p.link_hash.clear();
    held.p.sent_at = 0;
    if !save(app, held).await? {
        srv::release_email(app, &email, &did).await;
        return Err(srv::cas_conflict());
    }
    srv::release_email(app, &old, &did).await;
    send(app, held).await
}

pub(super) enum Proof<'a> {
    Code(&'a str),
    Link(&'a str),
}

pub(super) enum Confirmed {
    Created,
    /// Already created (the link, or another tab).
    Already,
    /// A wrong code, and how many tries are left.
    Wrong(u32),
    /// Not the newest mail's link (or not a link of this sign-up).
    BadLink,
    /// Voided after too many wrong codes.
    Locked,
    Expired,
}

/// The code or the link: right, the account is created; wrong codes count
/// toward [`MAX_WRONG`] (every concurrent guess too).
pub(super) async fn confirm(app: &App, mut held: Held, proof: Proof<'_>) -> XResult<(Confirmed, Held)> {
    for _ in 0..8 {
        let did = held.p.did.clone();
        if held.p.confirmed_at.is_some() {
            return Ok((Confirmed::Already, held));
        }
        if now() >= held.p.expires_at {
            void(app, &held.p, "expired").await;
            return Ok((Confirmed::Expired, held));
        }
        let ok = match proof {
            Proof::Code(c) => {
                let digits: String = c.chars().filter(|c| !c.is_whitespace() && *c != '-').collect();
                digest_ok(app, "code", &did, &digits, &held.p.code_hash)
            }
            Proof::Link(t) => link_ok(app, &held.p, t),
        };
        if !ok {
            if let Proof::Link(_) = proof {
                return Ok((Confirmed::BadLink, held));
            }
            held.p.wrong += 1;
            if held.p.wrong >= MAX_WRONG {
                void(app, &held.p, "locked").await;
                return Ok((Confirmed::Locked, held));
            }
            if save(app, &mut held).await? {
                return Ok((Confirmed::Wrong(MAX_WRONG - held.p.wrong), held));
            }
            held = reload(app, &did).await?;
            continue;
        }
        // single use: spent before the account is made
        held.p.code_hash.clear();
        held.p.link_hash.clear();
        if !save(app, &mut held).await? {
            held = reload(app, &did).await?;
            continue;
        }
        return create(app, held).await;
    }
    Err(srv::cas_conflict())
}

/// The account, from the held DID, key and credentials, its email
/// confirmed; the genesis op goes to the directory now.
async fn create(app: &App, mut held: Held) -> XResult<(Confirmed, Held)> {
    let p = held.p.clone();
    let key = match srv::take_reserved_key(app, &p.did_key).await? {
        Some(k) => k,
        None => {
            // a racing confirmation took it, or it lapsed
            if srv::account_if_exists(app, &p.did).await?.is_some() {
                return Ok((Confirmed::Already, held));
            }
            void(app, &p, "expired").await;
            return Ok((Confirmed::Expired, held));
        }
    };
    let inp = CreateAccountIn {
        handle: p.handle.clone(),
        email: Some(p.email.clone()),
        invite_code: Some(p.invite_code.clone()).filter(|c| !c.is_empty()),
        prepared: Some(PreparedDid { key, did: p.did.clone(), genesis: p.genesis.clone() }),
        passkey: p.passkey.clone(),
        password_hash: p.password_hash.clone(),
        federated: p.federated.as_ref().map(|f| super::federated::NewIdentity {
            iss: f.iss.clone(),
            sub: f.sub.clone(),
            provider: f.provider.clone(),
            display: f.display.clone(),
        }),
        email_confirmed: true,
        code_confirmed: true,
        ..Default::default()
    };
    match srv::create_account_inner(app, inp, None).await {
        Ok(_) => {
            count("confirmed");
            let now = now();
            held.p.confirmed_at = Some(now);
            held.p.expires_at = now + CONFIRMED_KEEP_SECS;
            held.p.password_hash = None;
            held.p.genesis = None;
            let r = routing(&p.did);
            let val = to_json_bytes(&held.p);
            if let Err(e) = app.put_private(&r, vec![srv::pmut(&r, ROW, Some(val.clone()))]).await {
                tracing::warn!(did = %p.did, "marking a pending sign-up confirmed: {}", e.message);
            }
            held.raw = Bytes::from(val);
            Ok((Confirmed::Created, held))
        }
        Err(e) => {
            // The key is spent, so the sign-up is over. createAccount
            // released its claims after a definite failure past them; a
            // refusal before them leaves them ours to release. An unknown
            // outcome keeps them (the account may yet appear).
            count("failed");
            if !e.status.is_server_error() && srv::account_if_exists(app, &p.did).await.is_ok_and(|a| a.is_none()) {
                srv::release_handle(app, &p.handle, &p.did).await;
                srv::release_email(app, &p.email, &p.did).await;
            }
            let _ = drop_row(app, &p.did).await;
            Err(e)
        }
    }
}

/// Ends a sign-up that never got its account: its claims, its reserved key
/// and its row.
pub(super) async fn void(app: &App, p: &Pending, why: &str) {
    srv::release_handle(app, &p.handle, &p.did).await;
    srv::release_email(app, &p.email, &p.did).await;
    if let Err(e) = srv::take_reserved_key(app, &p.did_key).await {
        tracing::warn!(did = %p.did, "dropping a pending sign-up's reserved key: {}", e.message);
    }
    if let Err(e) = drop_row(app, &p.did).await {
        tracing::warn!(did = %p.did, "dropping a pending sign-up: {}", e.message);
    }
    count(why);
}

/// This node's lapsed rows: voided, or (confirmed) dropped.
pub async fn sweep(app: &App) -> XResult<usize> {
    let now = now();
    let mut n = 0;
    for (r, name, val) in srv::scan_private_routing(app, PREFIX).await? {
        if name != ROW {
            continue;
        }
        match serde_json::from_slice::<Pending>(&val) {
            Ok(p) if now < p.expires_at => continue,
            Ok(p) if p.confirmed_at.is_none() => void(app, &p, "expired").await,
            _ => app.put_private(&r, vec![srv::pmut(&r, ROW, None)]).await?,
        }
        n += 1;
    }
    Ok(n)
}

/// Tests: moves a pending sign-up `secs` into the past (its mail, its
/// expiry). Ok(false): there is none.
#[doc(hidden)]
pub async fn backdate(app: &App, did: &str, secs: i64) -> XResult<bool> {
    let Some(mut held) = load(app, did).await? else { return Ok(false) };
    held.p.created_at -= secs;
    held.p.expires_at -= secs;
    if held.p.sent_at > 0 {
        held.p.sent_at -= secs;
    }
    save(app, &mut held).await
}

// ---------------------------------------------------------------- the account page's API

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct StartIn {
    handle: String,
    #[serde(default)]
    email: String,
    #[serde(default)]
    password: String,
    #[serde(default)]
    invite_code: Option<String>,
}

fn off() -> XrpcError {
    invalid_request("Sign-ups don't confirm their email first here: use com.atproto.server.createAccount")
}

fn sent_json(sent: &Mailed) -> J {
    let mut out = json!({"emailSent": *sent == Mailed::Sent, "resendAfter": RESEND_SECS});
    if let Some(m) = sent.refusal() {
        out["message"] = json!(m);
    }
    out
}

/// vlpds.account.startSignup: createAccount's input, held as a pending
/// sign-up until vlpds.account.confirmSignup gets the mailed code (or
/// the link was used). The token names it to the other calls.
async fn start_signup(State(app): AppState, Json(inp): Json<StartIn>) -> XResult<Json<J>> {
    if !app.config.require_email_confirmation {
        return Err(off());
    }
    let handle = inp.handle.trim().trim_start_matches('@').to_ascii_lowercase();
    let (label, domain) = app.handle_domains.under(&handle).map(|(l, d)| (l.to_string(), d)).unwrap_or_default();
    let s = Start {
        handle,
        label,
        domain,
        email: inp.email,
        invite_code: inp.invite_code.unwrap_or_default(),
        password: Some(inp.password),
        api: true,
        ..Default::default()
    };
    let started = start(&app, s).await?;
    let mut out = sent_json(&started.sent);
    out["signupToken"] = json!(started.token);
    out["handle"] = json!(started.held.p.handle);
    out["email"] = json!(started.held.p.email);
    Ok(Json(out))
}

/// The pending sign-up a token names, still waiting or confirmed.
async fn by_token(app: &App, token: &str) -> XResult<Held> {
    let gone = || XrpcError::bad("ExpiredSignup", EXPIRED);
    let (did, secret) = token.trim().rsplit_once('.').ok_or_else(gone)?;
    let held = load(app, did).await?.ok_or_else(gone)?;
    let ok = held.p.token_hash.as_deref().is_some_and(|h| digest_ok(app, "token", did, secret, h));
    if !ok {
        return Err(gone());
    }
    if held.p.confirmed_at.is_none() && now() >= held.p.expires_at {
        void(app, &held.p, "expired").await;
        return Err(gone());
    }
    Ok(held)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct TokenIn {
    signup_token: String,
    #[serde(default)]
    code: Option<String>,
}

/// vlpds.account.confirmSignup: the code makes the account and answers as
/// createAccount does (a session). With no code, an account its link
/// already made. Either way, once.
async fn confirm_signup(
    State(app): AppState,
    super::moderation::ClientIp(ip): super::moderation::ClientIp,
    Json(inp): Json<TokenIn>,
) -> XResult<Json<J>> {
    if !app.config.require_email_confirmation {
        return Err(off());
    }
    let held = by_token(&app, &inp.signup_token).await?;
    let code = inp.code.unwrap_or_default();
    let (outcome, held) = match (code.trim().is_empty(), held.p.confirmed_at.is_some()) {
        (_, true) => (Confirmed::Already, held),
        (true, false) => return Err(XrpcError::bad("InvalidCode", ENTER_CODE)),
        (false, false) => confirm(&app, held, Proof::Code(&code)).await?,
    };
    match outcome {
        Confirmed::Created | Confirmed::Already => {}
        Confirmed::Wrong(left) => return Err(XrpcError::bad("InvalidCode", wrong_code(left))),
        Confirmed::Locked => return Err(XrpcError::bad("ExpiredSignup", LOCKED)),
        Confirmed::Expired | Confirmed::BadLink => return Err(XrpcError::bad("ExpiredSignup", EXPIRED)),
    }
    let did = held.p.did.clone();
    let acct = app.account(&did).await?;
    // the session goes to one caller
    drop_row(&app, &did).await?;
    let (access, refresh) = srv::create_session_tokens(&app, &did, None, false, None, None, ip).await?;
    let mut out = json!({"handle": acct.handle, "did": did, "accessJwt": access, "refreshJwt": refresh});
    if let Some(doc) = srv::account_did_doc(&app, &acct).await {
        out["didDoc"] = doc;
    }
    Ok(Json(out))
}

/// vlpds.account.resendSignupCode: a new code and link (a minute apart).
async fn resend_signup_code(State(app): AppState, Json(inp): Json<TokenIn>) -> XResult<Json<J>> {
    if !app.config.require_email_confirmation {
        return Err(off());
    }
    let mut held = by_token(&app, &inp.signup_token).await?;
    if held.p.confirmed_at.is_some() {
        return Ok(Json(json!({"confirmed": true})));
    }
    let sent = send(&app, &mut held).await?;
    match sent {
        Mailed::Sent => Ok(Json(sent_json(&sent))),
        Mailed::Wait(_) | Mailed::AddressLimit | Mailed::MailLimited => Err(XrpcError {
            status: StatusCode::TOO_MANY_REQUESTS,
            error: "RateLimitExceeded".into(),
            message: sent.refusal().unwrap_or_default(),
        }),
        Mailed::TooMany => Err(XrpcError::bad("ExpiredSignup", sent.refusal().unwrap_or_default())),
    }
}

/// vlpds.account.cancelSignup: nothing is created; the handle and email
/// are free again.
async fn cancel_signup(State(app): AppState, Json(inp): Json<TokenIn>) -> XResult<Json<J>> {
    if !app.config.require_email_confirmation {
        return Err(off());
    }
    match by_token(&app, &inp.signup_token).await {
        Ok(held) if held.p.confirmed_at.is_none() => void(&app, &held.p, "cancelled").await,
        Ok(_) | Err(_) => {}
    }
    Ok(Json(json!({})))
}

// ---------------------------------------------------------------- formats

#[cfg(test)]
fn fixture_rows() -> Vec<super::private_rows::PrivateRow> {
    let p = Pending {
        did: "did:plc:pendingfixture".into(),
        handle: "newcomer.example.com".into(),
        email: "newcomer@example.com".into(),
        label: "newcomer".into(),
        domain: ".example.com".into(),
        did_key: "did:key:zQ3shfixture".into(),
        genesis: Some(json!({"type": "plc_operation", "prev": null})),
        password_hash: Some("$argon2id$fixture".into()),
        device_id: Some("dev-fixture".into()),
        request_id: Some("req-fixture".into()),
        code_hash: "00".repeat(32),
        link_hash: "11".repeat(32),
        sent_at: 1_790_000_010,
        sends: 1,
        wrong: 1,
        created_at: 1_790_000_000,
        expires_at: 1_790_086_400,
        ..Default::default()
    };
    vec![(routing(&p.did), ROW.into(), to_json_bytes(&p))]
}

/// None: not one of this module's rows.
pub(super) fn check_row(routing: &str, name: &str, val: &[u8]) -> Option<anyhow::Result<&'static str>> {
    (routing.starts_with(PREFIX) && name == ROW)
        .then(|| super::private_rows::typed_row::<Pending>("pending sign-up", val))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_are_six_digits() {
        for _ in 0..1000 {
            let c = new_code();
            assert!(c.len() == 6 && c.bytes().all(|b| b.is_ascii_digit()), "{c}");
        }
    }

    #[test]
    fn rows_round_trip() {
        for (r, n, v) in fixture_rows() {
            assert_eq!(check_row(&r, &n, &v).unwrap().unwrap(), "pending sign-up");
        }
    }
}
