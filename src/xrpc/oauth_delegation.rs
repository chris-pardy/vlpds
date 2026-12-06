//! `--oauth-delegation`: an app shares a part of its access with another
//! app, which gets a session of its own (RFC 8693 token exchange at
//! `/oauth/token`, in two steps):
//!
//! 1. The sharing app, whose session was granted `transition:delegate`,
//!    sends its access token (`subject_token`, with its own client
//!    authentication and a DPoP proof by the token's key), the other app's
//!    `client_id` as `audience`, and the `scope` it asks to share. What is
//!    shared is the intersection of three: its own token's scope, the
//!    other app's declared scope (client metadata, `include:` sets
//!    expanded) and the request (`ScopeSet::intersect`), as concrete
//!    scopes; `atproto` must be in all three. `transition:delegate` is
//!    never shared (no chains). It gets a one-time code, good for five
//!    minutes, with the `scope` it carries, and hands the code to the other
//!    app however they talk.
//! 2. The other app sends the code (`subject_token_type`
//!    [`DELEGATION_CODE`]) with its own client authentication and DPoP key,
//!    and gets an ordinary session for its `client_id`: its own access
//!    token, refresh token (when its metadata has the `refresh_token`
//!    grant), session and refresh lifetimes (its client type's), revoked on
//!    its own.
//!
//! The new session acts as the same account, with the same sign-in (the
//! passkey, the controller of a character, the member of a group: all
//! checked again at each refresh). It
//! outlives the sharing session's natural end, but a revocation of that
//! session (by the account, by its app, or a replayed token) ends it too
//! (`store::revoke_session`), as does anything that ends all the account's
//! sessions.

use super::*;
use crate::oauth::scopes::DELEGATE_SCOPE;
use crate::oauth::store::{DelegatedFrom, Delegation};

pub const TOKEN_EXCHANGE: &str = "urn:ietf:params:oauth:grant-type:token-exchange";
pub const ACCESS_TOKEN: &str = "urn:ietf:params:oauth:token-type:access_token";
/// Step 1's issued token, step 2's subject token.
pub const DELEGATION_CODE: &str = "urn:vlpds:params:oauth:token-type:delegation_code";
pub const DELEGATION_CODE_TTL: i64 = 5 * 60;

/// Where `/oauth/token` runs a token exchange: the account's owner, from
/// the code or the access token's (unverified) `sub`.
pub(super) fn route_key(p: &HashMap<String, String>) -> Option<String> {
    let tok = p.get("subject_token")?;
    match p.get("subject_token_type").map(String::as_str) {
        Some(DELEGATION_CODE) => store::parse_delegation_code(tok).map(|(did, _)| did),
        Some(ACCESS_TOKEN) => {
            let payload = ou::b64u_decode(tok.split('.').nth(1)?)?;
            #[derive(Deserialize)]
            struct Sub {
                sub: String,
            }
            serde_json::from_slice::<Sub>(&payload).ok().map(|s| s.sub)
        }
        _ => None,
    }
}

pub(super) async fn grant(
    app: &Arc<App>,
    client: &Client,
    client_auth: ClientAuth,
    p: &HashMap<String, String>,
    proof: &DpopProof,
    ip: Option<String>,
) -> Result<J, OAuthError> {
    let subject = p.get("subject_token").filter(|t| !t.is_empty()).ok_or_else(|| missing("subject_token"))?;
    match p.get("subject_token_type").map(String::as_str) {
        Some(ACCESS_TOKEN) => share(app, client, client_auth, p, proof, subject).await,
        Some(DELEGATION_CODE) => redeem(app, client, client_auth, proof, subject, ip).await,
        Some(t) => Err(OAuthError::invalid_request(&format!("Unsupported subject_token_type \"{t}\""))),
        None => Err(missing("subject_token_type")),
    }
}

fn missing(name: &str) -> OAuthError {
    OAuthError::invalid_request(&format!("Missing \"{name}\""))
}

fn invalid_target(d: &str) -> OAuthError {
    OAuthError::new(StatusCode::BAD_REQUEST, "invalid_target", d)
}

/// Step 1: the sharing app's access token for a code.
async fn share(
    app: &Arc<App>,
    client: &Client,
    client_auth: ClientAuth,
    p: &HashMap<String, String>,
    proof: &DpopProof,
    token: &str,
) -> Result<J, OAuthError> {
    let invalid = || OAuthError::invalid_grant("Invalid subject_token");
    let jwt = crate::xrpc::authn::verify_access_token(&keys(app).server, token).map_err(|_| invalid())?;
    let now = now_secs();
    if jwt.claim_str("iss") != Some(issuer(app).as_str())
        || jwt.claim_str("aud") != Some(app.jwt.service_did.as_str())
        || jwt.claim_i64("exp").is_none_or(|e| e <= now)
    {
        return Err(invalid());
    }
    let (Some(did), Some(sid), Some(jti)) = (jwt.claim_str("sub"), jwt.claim_str("sid"), jwt.claim_str("jti")) else {
        return Err(invalid());
    };
    if jwt.claim_str("client_id") != Some(client.id.as_str()) {
        return Err(OAuthError::invalid_grant("The subject_token was issued to another client"));
    }
    require_owner(app, did)?;
    let parent = store::get_session(app, did, sid).await?.ok_or_else(invalid)?;
    // the current token of a live session of this client, held by its key
    if parent.token_id != jti || parent.client_id != client.id {
        return Err(invalid());
    }
    if parent.client_auth != client_auth {
        return Err(OAuthError::invalid_grant("Client authentication mismatch"));
    }
    if proof.jkt != parent.dpop_jkt {
        return Err(OAuthError::invalid_dpop_proof("DPoP proof does not match the expected JKT"));
    }
    let granted = ScopeSet::new(&parent.token_scope);
    if parent.delegated_from.is_some() || !granted.has(DELEGATE_SCOPE) {
        return Err(OAuthError::invalid_scope(&format!(
            "This session can't share its access: it wasn't granted \"{DELEGATE_SCOPE}\""
        )));
    }
    let audience = p.get("audience").filter(|a| !a.is_empty()).ok_or_else(|| missing("audience"))?;
    if p.contains_key("resource") {
        return Err(invalid_target("Name the app to share with as \"audience\" (its client_id)"));
    }
    // it has to be a client this server would take a sign-in from
    let other = client::get_client(audience, app.config.dev_mode, &app.public_url)
        .await
        .map_err(|e| invalid_target(&format!("\"audience\" is not a usable client: {}", e.description)))?;
    let scope = shared_scope(app, &parent, &other, p.get("scope").map(String::as_str).unwrap_or("")).await?;
    ensure_active_any(app, did).await.map_err(|e| OAuthError::invalid_grant(&e.message))?;
    let (id, code) = store::new_delegation_code(did);
    let d = Delegation {
        session_id: parent.id.clone(),
        client_id: audience.clone(),
        scope: scope.clone(),
        code_hash: store::hash_secret(&code),
        expires_at: now + DELEGATION_CODE_TTL,
        redeemed: None,
    };
    store::put_delegation(app, did, &id, Some(&d)).await?;
    Ok(json!({
        "access_token": code,
        "issued_token_type": DELEGATION_CODE,
        "token_type": "N_A",
        "expires_in": DELEGATION_CODE_TTL,
        "scope": scope,
        "sub": did,
    }))
}

/// The scope to share: the intersection of what `parent`'s token grants,
/// what the other app's metadata declares (`include:` sets expanded) and
/// `requested`, as concrete scopes in request order. A requested scope
/// outside it is narrowed or left out, never refused; the response's
/// `scope` says what was shared. `atproto` must be in all three.
async fn shared_scope(
    app: &Arc<App>,
    parent: &Session,
    audience: &Client,
    requested: &str,
) -> Result<String, OAuthError> {
    let requested: Vec<&str> = requested.split(' ').filter(|s| !s.is_empty()).collect();
    if !requested.contains(&"atproto") {
        return Err(OAuthError::invalid_scope("The \"atproto\" scope is required"));
    }
    let sharer = ScopeSet::new(&parent.token_scope);
    let declared: Vec<&str> = audience.scopes.iter().map(String::as_str).collect();
    let declared = ScopeSet::new(&concrete(app, &declared, parent).await.join(" "));
    let mut out: Vec<String> = Vec::new();
    for r in concrete(app, &requested, parent).await {
        for x in sharer.intersect(&r) {
            for y in declared.intersect(&x) {
                if !out.contains(&y) {
                    out.push(y);
                }
            }
        }
    }
    if !out.iter().any(|s| s == "atproto") {
        return Err(OAuthError::invalid_scope(
            "The \"atproto\" scope is required, and the app to share with doesn't declare it",
        ));
    }
    Ok(out.join(" "))
}

/// `scopes` as a token would have them (`include:` sets expanded, `self`
/// resolved, bare space grants with the sharer's consented collections),
/// leaving out [`DELEGATE_SCOPE`], unknown scopes and any that can't be
/// resolved: leaving one out only ever shares less.
async fn concrete(app: &Arc<App>, scopes: &[&str], parent: &Session) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for s in scopes {
        let known = *s != DELEGATE_SCOPE
            && (is_atproto_oauth_scope(s) || (app.config.spaces && crate::oauth::scopes::is_space_scope(s)));
        if !known {
            continue;
        }
        match lexicon::build_token_scope_cached(app, s, &parent.did, parent.space_collections.as_ref()).await {
            Ok(t) => out.extend(t.split(' ').filter(|x| !x.is_empty()).map(String::from)),
            Err(lexicon::TokenScopeError::Lookup(m) | lexicon::TokenScopeError::NotApproved(m)) => {
                tracing::debug!(scope = %s, "oauth delegation: scope left out: {m}")
            }
        }
    }
    out
}

async fn token_scope(
    app: &Arc<App>,
    scope: &str,
    did: &str,
    collections: Option<&std::collections::BTreeMap<String, Vec<String>>>,
) -> Result<String, OAuthError> {
    lexicon::build_token_scope_cached(app, scope, did, collections).await.map_err(|e| match e {
        lexicon::TokenScopeError::Lookup(m) => OAuthError::server_error(&m),
        lexicon::TokenScopeError::NotApproved(m) => OAuthError::invalid_scope(&m),
    })
}

/// A delegated session's rebuilt token scope still within its ceiling.
pub(super) fn within_ceiling(s: &Session) -> bool {
    match &s.delegated_from {
        Some(d) => {
            let ceiling = ScopeSet::new(&d.ceiling);
            s.token_scope.split(' ').filter(|x| !x.is_empty()).all(|x| ceiling.covers(x))
        }
        None => true,
    }
}

/// The account that signed in for `s` still stands behind it: a
/// character's controller, a group's member.
async fn still_holds(app: &App, s: &Session) -> Result<bool, OAuthError> {
    if let Some(c) = &s.controller {
        if !controller_holds(app, &s.did, c, &s.controller_epoch).await? {
            return Ok(false);
        }
    }
    if let Some(m) = &s.member {
        if !crate::xrpc::group_acting::member_holds(app, &s.did, m, &s.controller_epoch).await? {
            return Ok(false);
        }
    }
    let signed_in = s.controller.clone().or(s.member.clone()).unwrap_or_else(|| s.did.clone());
    Ok(crate::xrpc::passkeys::credentials_live(app, &signed_in, s.auth_cred.as_deref()).await?)
}

/// Step 2: the other app's code for a session of its own.
async fn redeem(
    app: &Arc<App>,
    client: &Client,
    client_auth: ClientAuth,
    proof: &DpopProof,
    code: &str,
    ip: Option<String>,
) -> Result<J, OAuthError> {
    let invalid = || OAuthError::invalid_grant("Invalid delegation code");
    let (did, id) = store::parse_delegation_code(code).ok_or_else(invalid)?;
    require_owner(app, &did)?;
    let _g = store::lock(app, &format!("dlg:{id}")).await;
    let mut d = store::get_delegation(app, &did, &id).await?.ok_or_else(invalid)?;
    if !crate::auth::ct_eq(d.code_hash.as_bytes(), store::hash_secret(code).as_bytes()) {
        return Err(invalid());
    }
    if let Some(sid) = &d.redeemed {
        // a second use: end what the first one made
        store::revoke_session(app, &did, sid).await?;
        return Err(OAuthError::invalid_grant("Delegation code replayed"));
    }
    let now = now_secs();
    if d.expires_at < now {
        store::put_delegation(app, &did, &id, None).await?;
        return Err(OAuthError::invalid_grant("This delegation code has expired"));
    }
    if d.client_id != client.id {
        return Err(OAuthError::invalid_grant("The delegation code was issued for another client"));
    }
    // read before the sharing session is looked at: a sign-out everywhere
    // after this read fails the guarded write below; one before it took
    // the sharing session with it
    let epoch = crate::xrpc::auth_epoch(app, &did).await?;
    let ended = || OAuthError::invalid_grant("The session that shared this access has ended");
    let parent = store::get_session(app, &did, &d.session_id).await?.ok_or_else(ended)?;
    ensure_active_any(app, &did).await.map_err(|e| OAuthError::invalid_grant(&e.message))?;
    if !still_holds(app, &parent).await? {
        return Err(ended());
    }
    let token_scope = token_scope(app, &d.scope, &did, parent.space_collections.as_ref()).await?;
    let mut s = Session {
        id: ou::random_id("ses-", 16),
        did: did.clone(),
        client_id: client.id.clone(),
        client_auth,
        dpop_jkt: proof.jkt.clone(),
        scope: d.scope.clone(),
        token_scope,
        created_at: now,
        updated_at: now,
        expires_at: 0,
        token_id: String::new(),
        refresh_gen: 0,
        refresh_salt: ou::random_id("", 16),
        device_id: parent.device_id.clone(),
        request_id: None,
        auth_cred: parent.auth_cred.clone(),
        space_collections: parent.space_collections.clone(),
        created_ip: ip.clone(),
        ip,
        controller: parent.controller.clone(),
        controller_epoch: parent.controller_epoch.clone(),
        member: parent.member.clone(),
        delegated_from: Some(DelegatedFrom {
            session_id: parent.id.clone(),
            client_id: parent.client_id.clone(),
            ceiling: parent.token_scope.clone(),
        }),
    };
    if !within_ceiling(&s) {
        return Err(OAuthError::invalid_scope("The shared scope is more than the sharing session was granted"));
    }
    d.redeemed = Some(s.id.clone());
    store::put_delegation(app, &did, &id, Some(&d)).await?;
    let mut out = issue_tokens(app, client, &mut s, store::SessionGuard::New { auth_epoch: epoch }).await?;
    // a revocation of the sharing session deletes it before it looks for
    // what it shared, so one that missed this session sees it here
    if store::get_session(app, &did, &d.session_id).await?.is_none() {
        store::delete_session(app, &did, &s.id).await?;
        return Err(ended());
    }
    out["issued_token_type"] = J::String(ACCESS_TOKEN.into());
    Ok(out)
}
