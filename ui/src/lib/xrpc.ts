// XRPC client for the account app (session JWTs) and the operator console
// (Basic admin:<token>, or nothing when a proxy in front of the admin listener
// names the operator). Both live in sessionStorage: they survive a reload but
// not a closed tab.

export class XrpcError extends Error {
  status: number
  error: string
  constructor(status: number, error: string, message: string) {
    super(message || error)
    this.status = status
    this.error = error
  }
}

export type Session = {
  did: string
  handle: string
  accessJwt: string
  refreshJwt: string
  email?: string
  emailConfirmed?: boolean
  active?: boolean
  status?: string
  /** An owner hosted on another server (vlpds.account.createOwnerSession): it works only as its characters here. */
  remoteOwner?: boolean
}

type Params = Record<string, string | number | boolean | string[] | undefined | null>

export function qs(params?: Params): string {
  if (!params) return ''
  const u = new URLSearchParams()
  for (const [k, v] of Object.entries(params)) {
    if (v === undefined || v === null || v === '') continue
    if (Array.isArray(v)) v.forEach((x) => u.append(k, x))
    else u.set(k, String(v))
  }
  const s = u.toString()
  return s ? `?${s}` : ''
}

export async function parse(r: Response) {
  const text = await r.text()
  let body: any = undefined
  if (text) {
    try {
      body = JSON.parse(text)
    } catch {
      body = text
    }
  }
  if (!r.ok) {
    const err = typeof body === 'object' && body ? body : {}
    throw new XrpcError(r.status, err.error ?? `HTTP ${r.status}`, err.message ?? (typeof body === 'string' ? body : ''))
  }
  return body
}

/** `base`: another server's origin (the migration page's old PDS); default this one. */
export type CallOpts = { params?: Params; body?: unknown; auth?: string; raw?: boolean; method?: 'GET' | 'POST'; base?: string; signal?: AbortSignal }

export async function call<T = any>(nsid: string, o: CallOpts = {}): Promise<T> {
  const method = o.method ?? (o.body !== undefined ? 'POST' : 'GET')
  const headers: Record<string, string> = {}
  if (o.auth) headers.Authorization = o.auth
  if (o.body !== undefined) headers['Content-Type'] = 'application/json'
  const r = await fetch(`${o.base ?? ''}/xrpc/${nsid}${qs(o.params)}`, {
    method,
    headers,
    body: o.body !== undefined ? JSON.stringify(o.body) : undefined,
    signal: o.signal,
  })
  if (o.raw) {
    if (!r.ok) await parse(r)
    return r as unknown as T
  }
  return parse(r)
}

// ---------------------------------------------------------------- session store

// Two sessions: the account that signed in (`owner`), and while its controller works on one of
// its characters, a session of that character (`acting`, vlpds.account.createControlledSession).
// Everything the pages do goes through the active one: the character's if there is one.

const SKEY = 'vlpds.session'
const CKEY = 'vlpds.acting'
const listeners = new Set<() => void>()
let owner: Session | null = load(SKEY)
let acting: Session | null = owner ? load(CKEY) : null

function load(key: string): Session | null {
  try {
    const s = sessionStorage.getItem(key)
    return s ? JSON.parse(s) : null
  } catch {
    return null
  }
}

function store(key: string, s: Session | null) {
  try {
    if (s) sessionStorage.setItem(key, JSON.stringify(s))
    else sessionStorage.removeItem(key)
  } catch {
    /* storage blocked: memory only */
  }
}

function changed() {
  listeners.forEach((l) => l())
}

/** The active session: the character being worked on, else the signed-in account. */
export function getSession() {
  return acting ?? owner
}

/** The account that signed in, whichever account is active. */
export function getOwnerSession() {
  return owner
}

/**
 * Sets the active session. A new sign-in (another DID, or none while no character is active)
 * replaces the signed-in account; with a character active, its own updates stay on it and `null`
 * (it was deleted or its session ended) goes back to the signed-in account.
 */
export function setSession(s: Session | null) {
  if (acting && (s === null || s.did === acting.did)) {
    acting = s
    store(CKEY, s)
  } else {
    owner = s
    acting = null
    store(SKEY, s)
    store(CKEY, null)
  }
  changed()
}

/** Works on a character with a session of it (createControlledSession), or (`null`) on the signed-in account again. */
export function setActing(s: Session | null) {
  if (s && !owner) return
  acting = s && s.did !== owner?.did ? s : null
  store(CKEY, acting)
  changed()
}

export function subscribeSession(l: () => void) {
  listeners.add(l)
  return () => {
    listeners.delete(l)
  }
}

const refreshing = new Map<string, Promise<void>>()

/** Refreshes the active session (or the signed-in one, `asOwner`). A character's that fails goes back to the signed-in account. */
function refresh(asOwner = false): Promise<void> {
  const s = asOwner ? owner : getSession()
  if (!s) return Promise.reject(new XrpcError(401, 'AuthenticationRequired', 'Signed out'))
  const isOwner = s === owner
  const key = s.refreshJwt
  let p = refreshing.get(key)
  if (!p) {
    p = (async () => {
      try {
        const out = await call('com.atproto.server.refreshSession', { method: 'POST', auth: `Bearer ${s.refreshJwt}` })
        if (isOwner) {
          owner = { ...s, ...out }
          store(SKEY, owner)
        } else if (acting === s) {
          acting = { ...s, ...out }
          store(CKEY, acting)
        }
        changed()
      } catch (e) {
        if (isOwner) {
          owner = null
          acting = null
          store(SKEY, null)
          store(CKEY, null)
          changed()
        } else if (acting === s) setActing(null)
        throw e
      } finally {
        refreshing.delete(key)
      }
    })()
    refreshing.set(key, p)
  }
  return p
}

const expired = (e: unknown) => e instanceof XrpcError && e.error === 'ExpiredToken'

/** An authenticated call as the active account (a character being worked on, else the signed-in one); refreshes once on expiry. */
export async function acall<T = any>(nsid: string, o: CallOpts = {}): Promise<T> {
  const s = getSession()
  if (!s) throw new XrpcError(401, 'AuthenticationRequired', 'Sign in first')
  try {
    return await call<T>(nsid, { ...o, auth: `Bearer ${s.accessJwt}` })
  } catch (e) {
    if (!expired(e)) throw e
    await refresh()
    return call<T>(nsid, { ...o, auth: `Bearer ${getSession()!.accessJwt}` })
  }
}

/** An authenticated call as the signed-in account, whichever account is active (its characters, switching to one). */
export async function ocall<T = any>(nsid: string, o: CallOpts = {}): Promise<T> {
  if (!owner) throw new XrpcError(401, 'AuthenticationRequired', 'Sign in first')
  try {
    return await call<T>(nsid, { ...o, auth: `Bearer ${owner.accessJwt}` })
  } catch (e) {
    if (!expired(e)) throw e
    await refresh(true)
    return call<T>(nsid, { ...o, auth: `Bearer ${owner!.accessJwt}` })
  }
}

/** Uploads bytes as the active account (com.atproto.repo.uploadBlob); refreshes once on expiry. */
export async function auploadBlob(data: Blob): Promise<{ blob: unknown }> {
  const send = () =>
    fetch('/xrpc/com.atproto.repo.uploadBlob', {
      method: 'POST',
      headers: { Authorization: `Bearer ${getSession()!.accessJwt}`, 'Content-Type': data.type || 'application/octet-stream' },
      body: data,
    }).then(parse)
  if (!getSession()) throw new XrpcError(401, 'AuthenticationRequired', 'Sign in first')
  try {
    return await send()
  } catch (e) {
    if (!expired(e)) throw e
    await refresh()
    return send()
  }
}

/** Calls as one account: the signed-in one ([`selfCaller`]) or another it holds a session of. */
export type Caller = {
  call: <T = any>(nsid: string, o?: CallOpts) => Promise<T>
  upload: (data: Blob) => Promise<{ blob: unknown }>
}

export const selfCaller: Caller = { call: acall, upload: auploadBlob }

/**
 * A caller on a session held in memory only (a controlled account's session its controller
 * started, vlpds.account.createControlledSession); refreshes once on expiry.
 */
export function sessionCaller(start: { accessJwt: string; refreshJwt: string }): Caller {
  let tokens = { accessJwt: start.accessJwt, refreshJwt: start.refreshJwt }
  const retry = async <T>(send: (access: string) => Promise<T>): Promise<T> => {
    try {
      return await send(tokens.accessJwt)
    } catch (e) {
      if (!expired(e)) throw e
      const out = await call('com.atproto.server.refreshSession', { method: 'POST', auth: `Bearer ${tokens.refreshJwt}` })
      tokens = { accessJwt: out.accessJwt, refreshJwt: out.refreshJwt }
      return send(tokens.accessJwt)
    }
  }
  return {
    call: (nsid, o = {}) => retry((a) => call(nsid, { ...o, auth: `Bearer ${a}` })),
    upload: (data) =>
      retry((a) =>
        fetch('/xrpc/com.atproto.repo.uploadBlob', {
          method: 'POST',
          headers: { Authorization: `Bearer ${a}`, 'Content-Type': data.type || 'application/octet-stream' },
          body: data,
        }).then(parse)
      ),
  }
}

export async function signOut() {
  const s = owner
  const c = acting
  owner = null
  acting = null
  store(SKEY, null)
  store(CKEY, null)
  changed()
  if (c) {
    try {
      await call('com.atproto.server.deleteSession', { method: 'POST', auth: `Bearer ${c.refreshJwt}` })
    } catch {
      /* already gone */
    }
  }
  if (s) {
    try {
      await call('com.atproto.server.deleteSession', { method: 'POST', auth: `Bearer ${s.refreshJwt}` })
    } catch {
      /* already gone */
    }
  }
}

// ---------------------------------------------------------------- admin token

const AKEY = 'vlpds.admin'
let adminToken: string | null = (() => {
  try {
    return sessionStorage.getItem(AKEY)
  } catch {
    return null
  }
})()
const adminListeners = new Set<() => void>()

// The operator a proxy signed in (vlpds.admin.getSession said `proxy`). Memory only: the
// console asks again on load.
let adminOperator: string | null = null

export const getAdminToken = () => adminToken
export const getAdminOperator = () => adminOperator
/** What unlocks the console: the token, or a proxy's sign-in. */
export const getAdminUnlock = () => adminToken ?? (adminOperator ? `proxy:${adminOperator}` : null)

export function setAdminOperator(login: string | null) {
  adminOperator = login
  adminListeners.forEach((l) => l())
}

/** Headers for an admin call: the token's Basic auth, none behind a signing proxy, null when locked. */
export function adminHeaders(): Record<string, string> | null {
  if (adminToken) return { authorization: basic(adminToken) }
  return adminOperator ? {} : null
}

/** null also forgets a proxy's sign-in, so a 401 sends the console back to its gate. */
export function setAdminToken(t: string | null) {
  adminToken = t
  if (!t) adminOperator = null
  try {
    if (t) sessionStorage.setItem(AKEY, t)
    else sessionStorage.removeItem(AKEY)
  } catch {
    /* memory only */
  }
  adminListeners.forEach((l) => l())
}
export function subscribeAdmin(l: () => void) {
  adminListeners.add(l)
  return () => {
    adminListeners.delete(l)
  }
}

export const basic = (token: string) => `Basic ${btoa(`admin:${token}`)}`

export async function admin<T = any>(nsid: string, o: CallOpts = {}): Promise<T> {
  if (!adminHeaders()) throw new XrpcError(401, 'AuthenticationRequired', 'Enter the admin token')
  try {
    return await call<T>(nsid, { ...o, auth: adminToken ? basic(adminToken) : undefined })
  } catch (e) {
    if (e instanceof XrpcError && e.status === 401) setAdminToken(null)
    throw e
  }
}

export function errText(e: unknown): string {
  if (e instanceof XrpcError) {
    const friendly: Record<string, string> = {
      AuthFactorTokenRequired: 'Enter the code from your authenticator app.',
      InvalidToken: 'That code is not valid. Check it and try again.',
      ExpiredToken: 'That code has expired. Request a new one.',
      RateLimitExceeded: 'Too many attempts. Wait a few minutes and try again.',
    }
    return friendly[e.error] ?? e.message ?? e.error
  }
  if (e instanceof Error) return e.message
  return String(e)
}
