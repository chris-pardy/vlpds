import { useMemo, useState, type FormEvent } from 'react'
import { Empty, ErrorNotice, Field, Loading, Notice, PageHead, Panel, Spinner } from '../../components/ui'
import { fmtTime } from '../../lib/format'
import { useAction, useLoad } from '../../lib/hooks'
import { Link } from '../../lib/router'
import { acall, call, sessionCaller } from '../../lib/xrpc'
import { ProfileEditor } from './Profile'
import { AppPasswords } from './Security'

// Controlled accounts (--controlled-accounts): accounts this one controls, with no password
// or email of their own, such as a game's characters.

export type Character = { did: string; handle: string; controllers: string[]; createdAt: string; active: boolean }

export function listCharacters(): Promise<{ accounts: Character[]; limit: number }> {
  return acall('vlpds.account.listControlledAccounts')
}

/** Whether this server has controlled accounts (describeServer's vlpds.controlledAccounts). */
export async function serverRunsCharacters(): Promise<boolean> {
  try {
    return (await call('com.atproto.server.describeServer'))?.vlpds?.controlledAccounts === true
  } catch {
    return false
  }
}

export function Characters() {
  const list = useLoad(listCharacters, [])
  const [handle, setHandle] = useState('')
  const [name, setName] = useState('')
  const [created, setCreated] = useState<string>()
  const create = useAction(async () => {
    const r = await acall('vlpds.account.createControlledAccount', {
      body: { handle: handle.trim(), ...(name.trim() ? { displayName: name.trim() } : {}) },
    })
    setCreated(r.handle)
    setHandle('')
    setName('')
    list.reload()
  })
  const submit = (e: FormEvent) => {
    e.preventDefault()
    setCreated(undefined)
    void create.run()
  }
  const accounts = list.data?.accounts ?? []
  const limit = list.data?.limit ?? 0
  const full = limit > 0 && accounts.length >= limit
  return (
    <>
      <PageHead
        title="Characters"
        desc="Accounts you control, such as a game's characters. They have no password or email of their own: you edit them here, and games sign them in with an app password you make on the character."
      />
      <Panel title="Your characters" id="characters" flush={accounts.length > 0}>
        <ErrorNotice error={list.error} />
        {list.loading && !list.data ? (
          <Loading />
        ) : accounts.length === 0 ? (
          <Empty title="No characters yet">Create one below.</Empty>
        ) : (
          <div className="table-wrap">
            <table className="data">
              <thead>
                <tr>
                  <th>Handle</th>
                  <th>Created</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {accounts.map((a) => (
                  <tr key={a.did}>
                    <td className="break">
                      <b>@{a.handle}</b>
                      <div className="mono small muted">{a.did}</div>
                    </td>
                    <td className="nowrap">{fmtTime(a.createdAt)}</td>
                    <td className="num">
                      <Link className="btn sm" to={`/account/characters/${encodeURIComponent(a.did)}`}>
                        Edit profile
                      </Link>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Panel>
      <Panel title="New character" id="new-character">
        {created && <Notice kind="ok">@{created} created.</Notice>}
        <ErrorNotice error={create.error} />
        {full ? (
          <Notice kind="warn">You have {accounts.length} characters, this server's limit. Ask its operator for more.</Notice>
        ) : (
          <form onSubmit={submit} className="stack">
            <Field label="Handle" hint="A full handle on this server, e.g. goblin-rider.cavu.social">
              <input type="text" value={handle} onChange={(e) => setHandle(e.target.value)} required autoComplete="off" />
            </Field>
            <Field label="Display name" hint="Optional; you can change it later.">
              <input type="text" value={name} onChange={(e) => setName(e.target.value)} maxLength={64} />
            </Field>
            <div className="row end">
              <button className="btn primary" disabled={create.busy}>
                {create.busy && <Spinner />}
                Create character
              </button>
            </div>
          </form>
        )}
        <p className="small muted">
          {limit > 0 ? `Up to ${limit} characters. ` : ''}A game signs a character in with its handle and an app password made on the character's
          page: it acts as that character only, never as you.
        </p>
      </Panel>
    </>
  )
}

/** One character's profile and app passwords, edited through a session of it this account starts. */
export function CharacterProfile({ did }: { did: string }) {
  const sess = useLoad(() => acall('vlpds.account.createControlledSession', { body: { account: did } }), [did])
  const caller = useMemo(() => (sess.data ? sessionCaller(sess.data) : undefined), [sess.data])
  const handle = sess.data?.handle
  return (
    <>
      <PageHead
        title={handle ? `@${handle}` : 'Character'}
        desc="This character's name, bio and pictures, and the app passwords games sign it in with."
        crumbs={[{ to: '/account/characters', label: 'Characters' }]}
      />
      <ErrorNotice error={sess.error} />
      {caller ? (
        <>
          <ProfileEditor did={did} caller={caller} />
          <AppPasswords
            caller={caller}
            desc="Passwords a game or app signs this character in with, using the character's handle. They act as this character only, never as you, and can't change its handle or identity."
          />
        </>
      ) : (
        !sess.error && <Loading />
      )}
    </>
  )
}
