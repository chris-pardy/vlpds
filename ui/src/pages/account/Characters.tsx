import { useState, type FormEvent } from 'react'
import { Empty, ErrorNotice, Field, Loading, Notice, PageHead, Panel, Spinner } from '../../components/ui'
import { fmtTime } from '../../lib/format'
import { useAction, useLoad } from '../../lib/hooks'
import { navigate } from '../../lib/router'
import { call, getOwnerSession, ocall, setActing } from '../../lib/xrpc'

// Controlled accounts (--controlled-accounts): accounts this one controls, with no password
// or email of their own, such as a game's characters.

export type Character = { did: string; handle: string; controllers: string[]; createdAt: string; active: boolean; managed?: boolean }

/** The signed-in account's characters and managed accounts, whichever account is active. */
export function listCharacters(): Promise<{ accounts: Character[]; limit: number; mayManage?: boolean }> {
  return ocall('vlpds.account.listControlledAccounts')
}

/**
 * Makes `did` the active account: a session of the character (its controller's full session
 * starts it), or the signed-in account itself.
 */
export async function switchTo(did: string) {
  const o = getOwnerSession()
  if (!o || did === o.did) return setActing(null)
  const out = await ocall('vlpds.account.createControlledSession', { body: { account: did } })
  setActing(out)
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
    const r = await ocall('vlpds.account.createControlledAccount', {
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
  const sw = useAction(async (did: string) => {
    await switchTo(did)
    navigate('/account/profile')
  })
  // managed ones have a page of their own (Managed.tsx), but count towards the limit
  const all = list.data?.accounts ?? []
  const accounts = all.filter((a) => !a.managed)
  const limit = list.data?.limit ?? 0
  const full = limit > 0 && all.length >= limit
  return (
    <>
      <PageHead
        title="Characters"
        desc="Accounts you control, such as a game's characters. They have no password or email of their own. Switch to one (here or at the top left) to edit its profile, records and app passwords; games sign a character in with one of its app passwords."
      />
      <Panel title="Your characters" id="characters" flush={accounts.length > 0}>
        <ErrorNotice error={list.error || sw.error} />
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
                      <button type="button" className="btn sm" disabled={sw.busy} onClick={() => sw.run(a.did)}>
                        Switch to
                      </button>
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
          <Notice kind="warn">You have {all.length} characters and managed accounts, this server's limit. Ask its operator for more.</Notice>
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
          {limit > 0 ? `Up to ${limit} characters. ` : ''}A game signs a character in with its handle and one of its app passwords (switch to
          the character, then Security): it acts as that character only, never as you.
        </p>
      </Panel>
    </>
  )
}
