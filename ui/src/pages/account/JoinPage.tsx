import { useState, type FormEvent, type ReactNode } from 'react'
import { BrandFooter, CopyText, ErrorNotice, Field, Loading, Notice, Spinner, Topbar } from '../../components/ui'
import { fmtTime } from '../../lib/format'
import { elsewhereOutcome, elsewhereUrl, joinPath, leavePath, NOTICE_KINDS, type LinkPeek, type LinkState } from '../../lib/groups'
import { useAction, useLoad, useSession } from '../../lib/hooks'
import { Link, navigate, useSearch } from '../../lib/router'
import { acall, call } from '../../lib/xrpc'

// Pages for people outside the account app (--groups): a group's join page, which a join link or
// an invite by email opens (/groups/join/{group}/{code}), the leave page for members on other
// servers (/groups/leave/{group}), and the page a notice email's "turn these emails off" link
// opens (/groups/notices). All work signed out.

const WHY: Record<Exclude<LinkState, 'live'>, string> = {
  expired: 'This link has expired.',
  usedUp: 'This link has already let in as many people as it may.',
  notFound: "This link doesn't work: it was revoked, whoever made it can no longer invite, or it was never one.",
}

function Card({ children }: { children: ReactNode }) {
  return (
    <>
      <Topbar where="Groups" />
      <main className="signin">
        <div className="card">
          <div className="inner">{children}</div>
        </div>
        <BrandFooter />
      </main>
    </>
  )
}

/**
 * Signing in at one's own server (an account on another one) to join with a link or leave: the
 * server asks there, and the browser comes back to this page. `/oauth/owner/where` says first
 * whether the handle is elsewhere at all.
 */
function Elsewhere({ to, label }: { to: Parameters<typeof elsewhereUrl>[1]; label: string }) {
  const [ident, setIdent] = useState('')
  const [err, setErr] = useState<string>()
  const go = useAction(async (e?: FormEvent) => {
    e?.preventDefault()
    setErr(undefined)
    const who = ident.trim().replace(/^@/, '')
    if (!who) return
    const r = await fetch(`/oauth/owner/where?identifier=${encodeURIComponent(who)}`, { credentials: 'omit' })
    const w = r.ok ? await r.json() : {}
    if (!w.host) {
      setErr(`We can't find @${who} on another server. If your account is on ${location.hostname}, sign in here instead.`)
      return
    }
    location.assign(elsewhereUrl(who, to))
  })
  return (
    <form className="inline-form" onSubmit={(e) => go.run(e)}>
      <Field label="Your handle on your own server">
        <input type="text" value={ident} onChange={(e) => setIdent(e.target.value)} placeholder="alice.bsky.social" autoComplete="username" autoCapitalize="none" spellCheck={false} required />
      </Field>
      <button type="submit" className="btn" disabled={go.busy || !ident.trim()}>
        {go.busy && <Spinner />}
        {label}
      </button>
      {err && <Notice kind="warn">{err}</Notice>}
      <ErrorNotice error={go.error} />
    </form>
  )
}

/**
 * The join page's one question for someone signed out: their handle. An account on another server
 * signs in there (it tells this server who they are); an account here signs in here; anything
 * else gets told so, never pushed into making an account.
 */
function JoinStart({ group, code, onHere }: { group: string; code: string; onHere: () => void }) {
  const [ident, setIdent] = useState('')
  const [err, setErr] = useState<string>()
  const go = useAction(async (e?: FormEvent) => {
    e?.preventDefault()
    setErr(undefined)
    const who = ident.trim().replace(/^@/, '')
    if (!who) return
    const r = await fetch(`/oauth/owner/where?identifier=${encodeURIComponent(who)}`, { credentials: 'omit' })
    const w = r.ok ? await r.json() : {}
    if (w.host) {
      location.assign(elsewhereUrl(who, { purpose: 'join', group, code }))
      return
    }
    const known =
      who.startsWith('did:') ||
      !!(await call('com.atproto.identity.resolveHandle', { params: { handle: who } }).catch(() => undefined))?.did
    if (known) {
      onHere()
      return
    }
    setErr(`We can't find @${who}. Check the handle: it's the one your own server gave you, such as alice.bsky.social or alice.example.com.`)
  })
  return (
    <form className="inline-form" onSubmit={(e) => go.run(e)}>
      <Field label="Your handle">
        <input type="text" value={ident} onChange={(e) => setIdent(e.target.value)} placeholder="alice.bsky.social" autoComplete="username" autoCapitalize="none" spellCheck={false} autoFocus required />
      </Field>
      <button type="submit" className="btn primary" disabled={go.busy || !ident.trim()}>
        {go.busy && <Spinner />}
        Continue
      </button>
      {err && <Notice kind="warn">{err}</Notice>}
      <ErrorNotice error={go.error} />
    </form>
  )
}

/** You're in, but your server didn't take your side of it. */
function Unconfirmed() {
  return (
    <Notice kind="warn">
      Your membership is unconfirmed: your server didn't let us save the record on your side that says you joined (an <code>org.atgrp.confirmation</code>).
      You're in the group all the same. Until that record is there, the group's member list shows you as unconfirmed, and apps may leave you out of it.
    </Notice>
  )
}

/**
 * The join page: the group's public face (nothing of a private group's unless the link works),
 * then joining in one click when signed in, or signing in or up here first, or signing in at one's
 * own server for an account elsewhere. `signIn` is the account app's sign-in form, shown in place
 * so the page comes back once it's done.
 */
export function JoinLanding({ group, code, signIn }: { group: string; code: string; signIn: ReactNode }) {
  const s = useSession()
  const q = useSearch()
  const peek = useLoad<LinkPeek>(() => call('vlpds.groups.getJoinLink', { params: { group, code } }), [group, code])
  const [signingIn, setSigningIn] = useState(false)
  const join = useAction(async () => {
    await acall('vlpds.groups.joinByLink', { body: { group, code } })
    navigate(`/account/groups/${encodeURIComponent(group)}`)
  })
  if (!s && signingIn) return <>{signIn}</>
  if (!peek.data)
    return <Card>{peek.error ? <ErrorNotice error={peek.error} /> : <Loading />}</Card>
  const p = peek.data
  const g = p.group
  const name = g.displayName ?? `@${g.handle}`
  const host = location.hostname
  // someone on another server, back from signing in there (or turned back before it)
  const v = s ? undefined : p.viewer
  const outcome = s ? undefined : elsewhereOutcome(q)
  const inGroup = !!v?.member
  // what the write at their server came to, else whether the group has heard of it since
  const unconfirmed = inGroup && (q.get('joined') === '1' ? q.get('unconfirmed') === '1' : !v.confirmed)
  // a link that doesn't work says so once
  const said = !inGroup && p.state !== 'live' && !!q.get('error')?.startsWith('JoinLink')
  const toJoin = { purpose: 'join' as const, group, code }
  return (
    <Card>
      <h1>{inGroup ? name : p.state === 'live' ? `Join ${name}` : g.displayName ? name : 'A group'}</h1>
      <p className="sub">
        @{g.handle} · {g.public ? 'public' : 'private'} group on {host}
      </p>
      {g.description && <p style={{ whiteSpace: 'pre-wrap' }}>{g.description}</p>}
      {outcome && !said && !(inGroup && outcome.kind === 'ok') && <Notice kind={outcome.kind}>{outcome.text}</Notice>}
      {v && inGroup ? (
        <>
          <Notice kind="ok">
            You're in, as <b>@{v.handle}</b>. Use the group from your apps, signed in to your own server.
          </Notice>
          {unconfirmed && <Unconfirmed />}
          <p className="small muted">
            Changed your mind? <Link to={leavePath(group)}>Leave the group</Link>.
          </p>
        </>
      ) : p.state !== 'live' ? (
        <Notice kind="warn">{WHY[p.state]} Ask whoever sent it for a new one.</Notice>
      ) : (
        <>
          <p className="small muted">
            {p.single ? 'This link lets one person in' : 'This link lets you in'}
            {g.joinPolicy === 'approval' ? ' without waiting for an answer' : ''}
            {p.expiresAt ? `, until ${fmtTime(p.expiresAt)}` : ''}.
          </p>
          <ErrorNotice error={join.error} />
          {s ? (
            <div className="row between">
              <span className="small">
                Joining as <b>@{s.handle}</b>
              </span>
              <button type="button" className="btn primary" disabled={join.busy} onClick={() => join.run()}>
                {join.busy && <Spinner />}
                Join group
              </button>
            </div>
          ) : v ? (
            <>
              <div className="row between">
                <span className="small">
                  Signed in at your server as <b>@{v.handle}</b>
                </span>
                <a className="btn primary" href={elsewhereUrl(v.did, toJoin)}>
                  Join as @{v.handle}
                </a>
              </div>
              <div className="passkey-alt">
                <p className="small muted">Someone else? Join with another account on another server.</p>
                <Elsewhere to={toJoin} label="Join" />
              </div>
            </>
          ) : (
            <>
              <JoinStart group={group} code={code} onHere={() => setSigningIn(true)} />
              <p className="small muted">
                Use the account you already have, wherever it is. You sign in at your own server, which tells {host} who you are and saves the record on your side that says you joined. Nothing else is shared, and the sign-in ends once you're in.
              </p>
              <p className="small muted">
                No account anywhere yet? <Link to={`/account/signup?next=${encodeURIComponent(joinPath(group, code))}`}>Create one on {host}</Link>.
              </p>
              <p className="small muted">
                You can also ask to join from your own server's app, by the group's handle @{g.handle} or its DID <CopyText text={g.did} />
              </p>
            </>
          )}
        </>
      )}
    </Card>
  )
}

/**
 * Leaving a group here for a member whose account is on another server: they sign in there, and
 * the server takes them out and deletes their confirmation on their server.
 */
export function LeavePage({ group }: { group: string }) {
  const s = useSession()
  const q = useSearch()
  const repo = useLoad<{ handle?: string }>(() => call('com.atproto.repo.describeRepo', { params: { repo: group } }).catch(() => ({})), [group])
  const outcome = elsewhereOutcome(q)
  const handle = repo.data?.handle
  const name = handle ? `@${handle}` : 'this group'
  const done = q.get('left') === '1'
  return (
    <Card>
      <h1>Leave {name}</h1>
      <p className="sub">
        {handle ? `@${handle} · ` : ''}group on {location.hostname}
      </p>
      {outcome && <Notice kind={outcome.kind}>{outcome.text}</Notice>}
      {!done &&
        (s ? (
          <p>
            You're signed in here as <b>@{s.handle}</b>: leave from <Link to={`/account/groups/${encodeURIComponent(group)}`}>the group's page</Link>.
          </p>
        ) : (
          <>
            <p className="small muted">
              Your account is on another server? Sign in there to leave: you lose your roles in the group at once, and the record on your side that says you
              joined is deleted.
            </p>
            <Elsewhere to={{ purpose: 'leave', group }} label="Leave" />
          </>
        ))}
    </Card>
  )
}

/** A notice email's "turn these emails off" link: one kind, one group, one member, signed by the server. */
export function NoticesOff() {
  const q = useSearch()
  const body = { group: q.get('group') ?? '', member: q.get('member') ?? '', kind: q.get('kind') ?? '', sig: q.get('sig') ?? '' }
  const what = NOTICE_KINDS.find((k) => k.kind === body.kind)?.label.toLowerCase() ?? 'this'
  const [done, setDone] = useState<string>()
  const off = useAction(async () => {
    const r = await call('vlpds.groups.turnOffNotices', { body })
    setDone(r.group?.displayName ?? 'the group')
  })
  return (
    <Card>
      <h1>Stop these emails?</h1>
      {done ? (
        <Notice kind="ok">
          Done: no more emails about {what} from {done}. You can turn them on again on the group's page.
        </Notice>
      ) : (
        <>
          <p className="sub">You'll stop getting emails about {what} in this group. The other members who get them still will.</p>
          <ErrorNotice error={off.error} />
          <div className="row end">
            <button type="button" className="btn primary" disabled={off.busy} onClick={() => off.run()}>
              {off.busy && <Spinner />}
              Turn off
            </button>
          </div>
        </>
      )}
    </Card>
  )
}
