import { useState, type ReactNode } from 'react'
import { BrandFooter, CopyText, ErrorNotice, Loading, Notice, Spinner, Topbar } from '../../components/ui'
import { fmtTime } from '../../lib/format'
import { joinPath, NOTICE_KINDS, type LinkPeek, type LinkState } from '../../lib/groups'
import { useAction, useLoad, useSession } from '../../lib/hooks'
import { Link, navigate, useSearch } from '../../lib/router'
import { acall, call } from '../../lib/xrpc'

// Pages for people outside the account app (--groups): a group's join page, which a join link or
// an invite by email opens (/groups/join/{group}/{code}), and the page a notice email's "turn these
// emails off" link opens (/groups/notices). Both work signed out.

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
 * The join page: the group's public face (nothing of a private group's unless the link works),
 * then joining in one click when signed in, or signing in or up here first. `signIn` is the
 * account app's sign-in form, shown in place so the page comes back once it's done.
 */
export function JoinLanding({ group, code, signIn }: { group: string; code: string; signIn: ReactNode }) {
  const s = useSession()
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
  return (
    <Card>
      <h1>{p.state === 'live' ? `Join ${name}` : g.displayName ? name : 'A group'}</h1>
      <p className="sub">
        @{g.handle} · {g.public ? 'public' : 'private'} group on {host}
      </p>
      {g.description && <p style={{ whiteSpace: 'pre-wrap' }}>{g.description}</p>}
      {p.state !== 'live' ? (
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
          ) : (
            <>
              <div className="row between">
                <Link to={`/account/signup?next=${encodeURIComponent(joinPath(group, code))}`} className="btn">
                  Create an account
                </Link>
                <button type="button" className="btn primary" onClick={() => setSigningIn(true)}>
                  Sign in to join
                </button>
              </div>
              <p className="small muted passkey-alt">
                Your account is on another server? This link needs an account on {host}. From your own server's app you can still ask to join, by the group's
                handle @{g.handle} or its DID <CopyText text={g.did} />
              </p>
            </>
          )}
        </>
      )}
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
