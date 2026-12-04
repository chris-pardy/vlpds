// Atmosphere Groups on the account page (--groups; server: src/xrpc/groups_account.rs). Every
// change goes through the server as the signed-in member, held to their roles in the group.

export type MyGroup = {
  did: string
  handle: string
  displayName: string
  description?: string
  joinPolicy: JoinPolicy
  public: boolean
  roles: string[]
  admin: boolean
  canManage: boolean
  /** Hosted on another server: the member's view of it, read from there. */
  remote?: boolean
  /** A group elsewhere: where the member stands (`unknown` when it couldn't be reached). */
  status?: RemoteStatus
  unreachable?: boolean
}

export type RemoteStatus = 'member' | 'pending' | 'former' | 'unknown'

export type JoinPolicy = 'open' | 'approval' | 'invite'

export type Role = {
  id: string
  displayName?: string
  description?: string
  default: boolean
  permissions: string[]
  canAssign: string[]
  admin: boolean
}

/** `confirmed`: whether the group has heard of their org.atgrp.confirmation. */
export type Member = { did: string; handle?: string | null; roles: string[]; createdAt: string; confirmed?: boolean }

export type PermissionSet = { id: string; title: string; detail: string }

/** What the signed-in member's roles let them do here (the server checks again on every write). */
export type Abilities = {
  members: boolean
  removeMembers: boolean
  roles: boolean
  about: boolean
  config: boolean
  invite: boolean
  requests: boolean
  /** Works the moderation queue (may export its history). */
  moderate: boolean
  /** Role IDs they may give out or take away; `*` for every role. */
  assign: string[]
}

export type Group = {
  did: string
  handle: string
  public: boolean
  member: { roles: string[]; createdAt: string } | null
  request: JoinRequest | null
  /** Live invites from this group in the signed-in account's inbox. */
  invites: string[]
  can: Abilities
  displayName?: string
  description?: string
  joinPolicy?: JoinPolicy
  roles?: Role[]
  members?: Member[]
  permissionSets?: PermissionSet[]
  /** Whether this server sends email (invites by email need it). */
  mail?: boolean
  /** The email notices the member's roles would get here, and whether each is on. */
  notices?: Partial<Record<NoticeKind, boolean>>
  /** vlpds.groups.getRemoteGroup: a group on another server, which is managed there. */
  remote?: boolean
  /** A group elsewhere: its group host's service DID. */
  host?: string
  /** Whether the signed-in account has blocked the group's invites. */
  blocked?: boolean
}

export type NoticeKind = 'joinRequests' | 'reports'

export const NOTICE_KINDS: { kind: NoticeKind; label: string; hint: string }[] = [
  { kind: 'joinRequests', label: 'Requests to join', hint: 'When someone asks to join and the group waits on an answer.' },
  { kind: 'reports', label: 'Reports', hint: 'When someone reports an account or a post in the group.' },
]

export type LinkState = 'live' | 'expired' | 'usedUp' | 'notFound'

/** A join link as the group's page lists it (the code itself is shown once, when it's made). */
export type JoinLink = {
  id: string
  createdBy: string
  createdByHandle?: string | null
  createdAt: string
  expiresAt?: string | null
  maxUses?: number | null
  uses: number
  roles: string[]
  email?: string | null
  /** The code's last four letters. */
  hint: string
  state: LinkState
}

/** vlpds.groups.getJoinLink: what the join page shows. */
export type LinkPeek = {
  group: { did: string; handle: string; public: boolean; displayName?: string; description?: string | null; joinPolicy?: JoinPolicy }
  state: LinkState
  expiresAt?: string | null
  roles?: string[]
  single?: boolean
  /** Someone on another server, back from signing in there: their visitor session. */
  viewer?: Viewer
}

/** A visitor session's person (getJoinLink): whether they're in the group, and the CSRF token their joinByLink sends. */
export type Viewer = { did: string; handle: string; member: boolean; confirmed: boolean; csrf: string }

export type JoinRequest = { member: string; handle?: string | null; createdAt: string; message?: string }

export type Invite = {
  uri: string
  invitee: string
  handle?: string | null
  createdAt: string
  expiresAt?: string | null
  message?: string | null
  live: boolean
  group?: { did: string; handle: string; displayName: string; description?: string | null; remote?: boolean }
}

/** A group whose invites the signed-in account blocked (listMyInvites' `blocked`). */
export type BlockedGroup = { did: string; handle?: string | null; blockedAt?: string }

/** org.atgrp.mod.defs#eventView: as the subject sees it, nobody is named and notes are left out. */
export type ModEvent = {
  eventId: string
  createdAt: string
  /** A DID, or a record's at:// URI. */
  subject: string
  cid?: string
  createdBy?: string
  createdByHandle?: string | null
  event: { $type: string; [k: string]: unknown }
}

/** org.atgrp.mod.defs#subjectView, with a DID subject's handle. */
export type ModSubject = {
  subject: string
  handle?: string | null
  status: 'open' | 'resolved'
  createdAt: string
  updatedAt: string
  reportCount: number
  tags: string[]
  cid?: string
}

/** An app signed in to the group (vlpds.groups.listSessions), for the member it acts for. */
export type GroupSession = {
  /** `oauth:…` or `legacy:…`, for revokeSession. */
  id: string
  kind: 'oauth' | 'appPassword'
  member: string
  handle?: string | null
  /** OAuth: the app's client ID and the scope it holds. */
  clientId?: string
  scope?: string
  /** An app password's session: the app password's name. */
  appPassword?: string | null
  /** Milliseconds since the epoch. */
  signedInAt?: number | null
  refreshedAt?: number | null
  expiresAt?: number | null
}

/** One of the group's app passwords (vlpds.groups.listAppPasswords), never the password. */
export type GroupAppPassword = {
  name: string
  member: string
  handle?: string | null
  createdAt: string
  privileged: boolean
  scopes?: string
}

export const JOIN_POLICIES: { value: JoinPolicy; label: string; hint: string }[] = [
  { value: 'open', label: 'Open', hint: 'Anyone can join at once.' },
  { value: 'approval', label: 'By approval', hint: 'People ask to join, and members who manage members let them in.' },
  { value: 'invite', label: 'Invite only', hint: 'Only people the group invites can join.' },
]

export function joinPolicyLabel(p?: string): string {
  return JOIN_POLICIES.find((x) => x.value === p)?.label ?? p ?? 'Unknown'
}

/** org.atgrp.role IDs: 3 to 64 lowercase letters or dashes. */
export function validRoleId(id: string): boolean {
  return /^[a-z-]{3,64}$/.test(id)
}

/** Whether `assign` (a member's `can.assign`) covers role `id`. */
export function assigns(assign: string[], id: string): boolean {
  return assign.includes('*') || assign.includes(id)
}

/** A role's name as people read it: its display name, else its ID. */
export function roleName(roles: Role[] | undefined, id: string): string {
  return roles?.find((r) => r.id === id)?.displayName || id
}

/**
 * A role's permissions split into the picker's sets (by their `include:` ID) and the rest, which
 * the editor keeps as they are.
 */
export function splitPermissions(permissions: string[], sets: PermissionSet[]): { picked: string[]; other: string[] } {
  const ids = new Set(sets.map((s) => s.id))
  return { picked: permissions.filter((p) => ids.has(p)), other: permissions.filter((p) => !ids.has(p)) }
}

/** A permission as a short label: a known set's title, else the permission itself. */
export function permissionLabel(p: string, sets: PermissionSet[] | undefined): string {
  return sets?.find((s) => s.id === p)?.title ?? p
}

/** An invite's URI's record key (the last segment). */
export function inviteKey(uri: string): string {
  return uri.slice(uri.lastIndexOf('/') + 1)
}

/** ISO time `days` days from `now`, or undefined for no expiry. */
export function expiryIn(days: number, now = Date.now()): string | undefined {
  return days > 0 ? new Date(now + days * 86_400_000).toISOString() : undefined
}

/** A person as the lists show them: @handle, else the DID. */
export function who(p: { did?: string; member?: string; invitee?: string; handle?: string | null }): string {
  return p.handle ? `@${p.handle}` : (p.did ?? p.member ?? p.invitee ?? '')
}

/** What a group session is, as the list names it: the app's host for OAuth, else the app password. */
export function sessionApp(s: GroupSession): string {
  if (s.kind === 'appPassword') return `App password “${s.appPassword ?? '?'}”`
  try {
    const u = new URL(s.clientId ?? '')
    return u.hostname === 'localhost' || u.hostname === '127.0.0.1' ? 'An app on this device' : u.hostname
  } catch {
    return s.clientId ?? 'An app'
  }
}

/** What a group app password may do, in a few words: the member's roles, narrowed by its scopes. */
export function appPasswordAccess(p: Pick<GroupAppPassword, 'privileged' | 'scopes'>): string {
  const scopes = p.scopes?.split(' ').filter((s) => s && s !== 'atproto') ?? []
  const what = scopes.length === 0 ? 'As far as the roles go' : `Only ${scopes.length} permission${scopes.length === 1 ? '' : 's'}, within the roles`
  return p.privileged ? `${what}, with DMs` : what
}

/** How many more people a link lets in, in words. */
export function usesLabel(l: Pick<JoinLink, 'uses' | 'maxUses'>): string {
  if (l.maxUses == null) return l.uses === 1 ? 'used once' : `used ${l.uses} times`
  return `${l.uses} of ${l.maxUses} used`
}

/** A link's state in words. */
export function linkStateLabel(state: LinkState): string {
  return { live: 'works', expired: 'expired', usedUp: 'used up', notFound: 'no longer works' }[state] ?? state
}

/** The join page for a code: /groups/join/{group}/{code}. */
export function joinPath(group: string, code: string): string {
  return `/groups/join/${encodeURIComponent(group)}/${encodeURIComponent(code)}`
}

/** A group's leave page, for members on other servers: /groups/leave/{group}. */
export function leavePath(group: string): string {
  return `/groups/leave/${encodeURIComponent(group)}`
}

/** Signing in at one's own server to join with a link or to leave a group (the server's /oauth/owner/start). */
export function elsewhereUrl(identifier: string, to: { purpose: 'join'; group: string; code: string } | { purpose: 'leave'; group: string }): string {
  const q = new URLSearchParams({ identifier: identifier.trim().replace(/^@/, ''), ...to })
  return `/oauth/owner/start?${q}`
}

const ELSEWHERE_ERRORS: Record<string, string> = {
  Cancelled: 'Signing in at your server was cancelled.',
  NotElsewhere: "That account isn't on another server we can find. If it's on this server, sign in here instead.",
  ServerUnreachable: "We couldn't reach your server to sign you in. Please try again in a while.",
  SignInRefused: 'Your server turned down the sign-in from this site. Please try again, or ask its admin.',
  SignInFailed: "Signing in at your server didn't work. Please try again.",
  JoinLinkExpired: 'This link has expired.',
  JoinLinkUsedUp: 'This link has already let in as many people as it may.',
  JoinLinkNotFound: "This link doesn't work: it was revoked, whoever made it can no longer invite, or it was never one.",
  NotAMember: "You weren't a member of this group.",
  LastConfigurer: "You're the group's last admin: make someone else an admin before you leave.",
  GroupNotFound: "This group isn't on this server, or it was deleted.",
  RepoDeactivated: 'This group is deactivated.',
  RepoTakendown: 'This group was taken down.',
  RateLimitExceeded: 'Too many tries. Please wait a while and try again.',
}

/**
 * What came of signing in at one's own server, as the server's redirect back says (`?joined=1`,
 * `&unconfirmed=1`, `?left=1`, `&kept=1`, `?error=Code`). None when the page wasn't opened that way.
 */
export function elsewhereOutcome(q: URLSearchParams): { kind: 'ok' | 'warn' | 'err'; text: string; unconfirmed?: boolean } | undefined {
  const err = q.get('error')
  if (err) return { kind: 'err', text: ELSEWHERE_ERRORS[err] ?? `That didn't work (${err}). Please try again.` }
  if (q.get('joined') === '1') return { kind: 'ok', text: "You're in.", unconfirmed: q.get('unconfirmed') === '1' }
  if (q.get('left') === '1')
    return q.get('kept') === '1'
      ? {
          kind: 'warn',
          text: "You've left the group. Your server didn't let us delete your confirmation record there: apps ignore it without a membership, and you can delete it from an app on your server.",
        }
      : { kind: 'ok', text: "You've left the group." }
  return undefined
}

/**
 * Where to go after signing up from the join page (`?next=`): a page of this app's own, or
 * nowhere. Never another site.
 */
export function safeNext(next: string | null | undefined): string | undefined {
  if (!next || !next.startsWith('/') || next.startsWith('//') || next.includes('\\')) return undefined
  return next.startsWith('/groups/join/') || next === '/account' || next.startsWith('/account/') ? next : undefined
}

/** Where the signed-in account stands with a group on another server, in words (none for a member). */
export function remoteStatusLabel(g: Pick<MyGroup, 'status' | 'unreachable'>): string | undefined {
  if (g.unreachable || g.status === 'unknown') return "Its server can't be reached right now"
  return { pending: 'Asked to join', former: 'No longer a member', member: undefined }[g.status ?? 'member']
}

/** org.atgrp.mod.defs#reasonType's known values, by name. */
const REASONS: Record<string, string> = {
  reasonSpam: 'spam',
  reasonViolation: 'a rule broken',
  reasonMisleading: 'misleading',
  reasonNsfw: 'not safe for work',
  reasonRude: 'rude',
  reasonOther: 'other',
}

/** A report's reason type in words. */
export function reasonLabel(t: unknown): string {
  const s = String(t ?? '')
  const name = s.slice(s.lastIndexOf('#') + 1)
  return REASONS[name] ?? (name.replace(/^reason/, '').toLowerCase() || 'no reason given')
}

/** One moderation event in words, for a history list. */
export function eventText(e: Pick<ModEvent, 'event'>): string {
  const ev = e.event
  const type = ev.$type.slice(ev.$type.lastIndexOf('#') + 1)
  const list = (v: unknown) => (Array.isArray(v) ? v.join(', ') : '')
  switch (type) {
    case 'reportEvent':
      return `Reported: ${reasonLabel(ev.reasonType)}${ev.reason ? ` (“${ev.reason}”)` : ''}`
    case 'appealEvent':
      return `Appealed${ev.note ? `: “${ev.note}”` : ''}`
    case 'statusEvent': {
      const st = ev.status === 'resolved' ? 'Resolved' : 'Opened'
      return `${st}${ev.note ? `, noting “${ev.note}”` : ''}`
    }
    case 'tagEvent': {
      const parts = [ev.add && `tagged ${list(ev.add)}`, ev.remove && `untagged ${list(ev.remove)}`].filter(Boolean)
      const t = parts.join('; ')
      return t ? t[0].toUpperCase() + t.slice(1) : 'Tags changed'
    }
    case 'labelEvent':
      return `${ev.deleted ? 'Label taken off' : 'Labeled'} “${ev.val}”`
    case 'ejectEvent':
      return 'Removed from the group'
    default:
      return type
  }
}

/** The subjects of a history the subject may appeal, each once, newest first (a report never is one). */
export function appealable(events: ModEvent[]): string[] {
  const out: string[] = []
  for (const e of events) {
    const type = e.event.$type.slice(e.event.$type.lastIndexOf('#') + 1)
    if (type === 'appealEvent' || type === 'reportEvent') continue
    if (!out.includes(e.subject)) out.push(e.subject)
  }
  return out
}

/** A subject as the queue shows it: @handle or the DID for an account, else "a record by …". */
export function subjectLabel(s: { subject: string; handle?: string | null }): string {
  if (s.subject.startsWith('did:')) return s.handle ? `@${s.handle}` : s.subject
  const m = /^at:\/\/([^/]+)\/([^/]+)\/([^/]+)$/.exec(s.subject)
  if (!m) return s.subject
  const what = m[2] === 'app.bsky.feed.post' ? 'A post' : 'A record'
  return `${what} by ${s.handle ? `@${s.handle}` : m[1]}`
}

/** Tags typed into a box: split on commas and spaces, lowercase letters and dashes only, each once. */
export function parseTags(v: string): { tags: string[]; bad: string[] } {
  const words = v.split(/[\s,]+/).filter(Boolean)
  const tags = [...new Set(words.filter((w) => /^[a-z-]+$/.test(w)))]
  return { tags, bad: words.filter((w) => !/^[a-z-]+$/.test(w)) }
}
