// Managed accounts (--managed-accounts): what their page shows and how it words it.

export type Access = 'none' | 'limited' | 'full'

export type ManagedApp = { clientId: string; default: boolean; access: Access; allow: string[] }

export type ManagedView = {
  did: string
  handle: string
  controllers: string[]
  managed: boolean
  blocked?: string[]
  apps?: ManagedApp[]
  passkeys?: { id: string; name: string; createdAt: string; lastUsedAt?: string; suspectAt?: string }[]
  setupLink?: { name: string; expiresAt: string } | null
  asks?: { clientId: string; name: string; askedAt: string }[]
  /** Where apps can be found by name (--app-directory): its host. */
  appDirectory?: string
}

/** An app as the directory lists it. */
export type ListedApp = { uri: string; name: string; tagline?: string }

/** previewManagedApp: what an app asks for, against this account's blocked list. */
export type AppPreview = {
  clientId: string
  name: string
  url: string | null
  asksFor: string[]
  wantsEverything: boolean
  worksWithFullAccess: boolean
}

/** Blocked entries people know by another name. */
export const KNOWN: { entry: string; label: string }[] = [
  { entry: 'app.bsky.feed.post', label: 'Bluesky posts and replies' },
  { entry: 'rpc:chat.bsky.*', label: 'Bluesky direct messages' },
  { entry: 'app.bsky.feed.like', label: 'Bluesky likes' },
  { entry: 'app.bsky.graph.follow', label: 'Bluesky follows' },
]

/** A blocked entry in words; its own name when it has no better one. */
export function entryLabel(entry: string): string {
  const known = KNOWN.find((k) => k.entry === entry)
  if (known) return known.label
  const method = entry.startsWith('rpc:')
  const name = method ? entry.slice(4) : entry
  return `${method ? 'Calls to' : 'Records of type'} ${name}`
}

/** An entry as typed, or why it can't be one. The server checks it again. */
export function parseEntry(typed: string): { entry: string } | { error: string } {
  const entry = typed.trim()
  const name = entry.replace(/^rpc:/, '')
  const seg = '[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?'
  if (new RegExp(`^${seg}(\\.${seg})+\\.([a-zA-Z][a-zA-Z0-9]*|\\*)$`).test(name)) return { entry }
  return { error: 'Use a full name such as com.example.type, or com.example.* for all of them.' }
}

/** Where an app is from: the host of its client ID, which only its owner can publish. */
export function appHost(clientId: string): string {
  try {
    return new URL(clientId).host
  } catch {
    return clientId
  }
}

/** Whether what was typed to find an app is its client ID rather than a name. */
export function isClientId(typed: string): boolean {
  return /^https?:\/\//i.test(typed.trim())
}

/** What an app may do, in a few words. */
export function accessLabel(a: Pick<ManagedApp, 'access' | 'allow'>, blocked: string[]): string {
  if (a.access === 'none') return 'Not allowed'
  if (a.access === 'full') return 'Full access'
  // an entry lifted here but no longer blocked says nothing
  const lifted = a.allow.filter((e) => blocked.includes(e))
  return lifted.length === 0 ? 'The blocked list applies' : `Also allowed: ${lifted.map(entryLabel).join(', ')}`
}
