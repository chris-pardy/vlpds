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
}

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

export type Member = { did: string; handle?: string | null; roles: string[]; createdAt: string }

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
}

export type JoinRequest = { member: string; handle?: string | null; createdAt: string; message?: string }

export type Invite = {
  uri: string
  invitee: string
  handle?: string | null
  createdAt: string
  expiresAt?: string | null
  message?: string | null
  live: boolean
  group?: { did: string; handle: string; displayName: string; description?: string | null }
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
