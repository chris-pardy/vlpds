import { useEffect, useState, type FormEvent } from 'react'
import { QR } from '../../components/QR'
import { AddRow, Confirm, CopyText, DomainAffix, Empty, ErrorNotice, Field, Loading, Notice, PageHead, Panel, Spinner, Status } from '../../components/ui'
import { domainOf } from '../../lib/domains'
import { fmtTime } from '../../lib/format'
import { useAction, useLoad, useOwnerSession } from '../../lib/hooks'
import { accessLabel, appHost, entryLabel, isClientId, KNOWN, parseEntry, type AppPreview, type ListedApp, type ManagedApp, type ManagedView } from '../../lib/managed'
import { Link, navigate } from '../../lib/router'
import { call, ocall } from '../../lib/xrpc'
import { listCharacters, switchTo } from './Characters'

// Managed accounts (--managed-accounts): controlled accounts that sign in to apps themselves,
// for a child for instance. Their controller picks the apps, what those can't do, and the
// devices the account signs in on. Every call is the signed-in account's own (ocall).

const base = '/account/managed'
const pathOf = (did: string) => `${base}/${encodeURIComponent(did)}`
const load = (did: string): Promise<ManagedView> => ocall('vlpds.account.getManagedAccount', { params: { account: did } })

/** Whether this server has managed accounts (describeServer's vlpds.managedAccounts). */
export async function serverRunsManaged(): Promise<boolean> {
  try {
    return (await call('com.atproto.server.describeServer'))?.vlpds?.managedAccounts === true
  } catch {
    return false
  }
}

// ---------------------------------------------------------------- the list

export function ManagedHome() {
  const list = useLoad(listCharacters, [])
  const [handle, setHandle] = useState('')
  const [name, setName] = useState('')
  const [picked, setPicked] = useState<string>()
  const me = useOwnerSession()
  const domains = useLoad<{ availableUserDomains: string[] }>(() => call('com.atproto.server.describeServer'), []).data?.availableUserDomains ?? []
  const domain = picked ?? domains[0] ?? ''
  const label = handle.trim().replace(/^@/, '').toLowerCase()
  const under = domainOf(label, domains)
  const create = useAction(async () => {
    const r = await ocall('vlpds.account.createControlledAccount', {
      body: { handle: under || !domain ? label : `${label}${domain}`, managed: true, ...(name.trim() ? { displayName: name.trim() } : {}) },
    })
    navigate(pathOf(r.did))
  })
  const submit = (e: FormEvent) => {
    e.preventDefault()
    void create.run()
  }
  const accounts = (list.data?.accounts ?? []).filter((a) => a.managed)
  return (
    <>
      <PageHead
        title="Managed accounts"
        desc="Accounts for someone else to use, under rules you set. Each signs in on its own devices, only to the apps you allow, and those apps can't do what you block."
      />
      <Panel title="Accounts you manage" id="managed" flush={accounts.length > 0}>
        <ErrorNotice error={list.error} />
        {list.loading && !list.data ? (
          <Loading />
        ) : accounts.length === 0 ? (
          <Empty title="No managed accounts yet">{list.data?.mayManage ? 'Create one below.' : null}</Empty>
        ) : (
          <div className="table-wrap">
            <table className="data">
              <thead>
                <tr>
                  <th>Account</th>
                  <th className="hide-sm">Created</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {accounts.map((a) => (
                  <tr key={a.did} className="link" onClick={() => navigate(pathOf(a.did))}>
                    <td className="break">
                      <Link to={pathOf(a.did)} onClick={(e) => e.stopPropagation()}>
                        <b>@{a.handle}</b>
                      </Link>
                      <Waiting did={a.did} />
                    </td>
                    <td className="nowrap hide-sm">{fmtTime(a.createdAt)}</td>
                    <td className="num">
                      <Link className="btn sm" to={pathOf(a.did)} onClick={(e) => e.stopPropagation()}>
                        Manage
                      </Link>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Panel>
      {list.data && (
        <Panel title="New managed account" id="new-managed">
          {list.data.mayManage ? (
            <form onSubmit={submit} className="stack">
              <ErrorNotice error={create.error} />
              <Field label="Handle" hint="It's public, so think twice about a real name.">
                <span className="affix">
                  <input
                    type="text"
                    value={handle}
                    onChange={(e) => setHandle(e.target.value)}
                    minLength={3}
                    required
                    autoComplete="off"
                    autoCapitalize="none"
                    spellCheck={false}
                  />
                  <DomainAffix
                    domains={domains}
                    value={under ?? domain}
                    onChange={(x) => {
                      setPicked(x)
                      if (under) setHandle(label.slice(0, -under.length))
                    }}
                  />
                </span>
              </Field>
              <Field label="Display name" hint="Optional, and public too.">
                <input type="text" value={name} onChange={(e) => setName(e.target.value)} maxLength={64} autoComplete="off" />
              </Field>
              <div className="row end">
                <button className="btn primary" disabled={create.busy}>
                  {create.busy && <Spinner />}
                  Create account
                </button>
              </div>
            </form>
          ) : (
            <Notice>This server's operator decides who can have managed accounts. Ask them to approve @{me?.handle} first.</Notice>
          )}
        </Panel>
      )}
    </>
  )
}

/** "2 apps to answer", once known. */
function Waiting({ did }: { did: string }) {
  const n = useLoad(() => load(did), [did]).data?.asks?.length ?? 0
  if (n === 0) return null
  return (
    <div className="small">
      <Status kind="warn">
        {n} {n === 1 ? 'app' : 'apps'} to answer
      </Status>
    </div>
  )
}

// ---------------------------------------------------------------- one account

export function ManagedPage({ did }: { did: string }) {
  // a setup link was made here: watch for the device that uses it
  const [link, setLink] = useState<{ url: string; name: string; expiresAt: string }>()
  const page = useLoad(() => load(did), [did], link ? 4000 : undefined)
  const v = page.data
  if (!v) return page.error ? <ErrorNotice error={page.error} /> : <Loading />
  const crumbs = [{ to: base, label: 'Managed accounts' }]
  if (!v.managed)
    return (
      <>
        <PageHead title={`@${v.handle}`} crumbs={crumbs} />
        <Notice kind="warn">This account isn't managed any more. It's one of your characters now.</Notice>
      </>
    )
  return (
    <>
      <PageHead
        title={`@${v.handle}`}
        crumbs={crumbs}
        desc="It can sign in only to the apps below. What it posts is public, like any account's, and an allowed app shows whatever it shows anyone."
      />
      <ErrorNotice error={page.error} />
      <Asks v={v} onChange={page.reload} />
      <Apps v={v} onChange={page.reload} />
      <BlockedList v={v} onChange={page.reload} />
      <Devices v={v} link={link} setLink={setLink} onChange={page.reload} />
      <Unmanage v={v} onChange={page.reload} />
    </>
  )
}

type Part = { v: ManagedView; onChange: () => void }

function Asks({ v, onChange }: Part) {
  const asks = v.asks ?? []
  const [open, setOpen] = useState<string>()
  const dismiss = useAction(async (clientId: string) => {
    await ocall('vlpds.account.dismissManagedAsk', { body: { account: v.did, clientId } })
    onChange()
  })
  if (asks.length === 0) return null
  return (
    <Panel title="Asked for" desc={`Apps @${v.handle} tried to sign in to.`} id="asks">
      <ErrorNotice error={dismiss.error} />
      <div className="stack">
        {asks.map((a) => (
          <div key={a.clientId}>
            <div className="row between">
              <div className="break">
                <b>{a.name}</b>
                <div className="small muted">
                  {appHost(a.clientId)} · {fmtTime(a.askedAt)}
                </div>
              </div>
              {open !== a.clientId && (
                <div className="row">
                  <button type="button" className="btn sm" disabled={dismiss.busy} onClick={() => dismiss.run(a.clientId)}>
                    Dismiss
                  </button>
                  <button type="button" className="btn primary sm" onClick={() => setOpen(a.clientId)}>
                    Review
                  </button>
                </div>
              )}
            </div>
            {open === a.clientId && (
              <AppRules
                v={v}
                clientId={a.clientId}
                onCancel={() => setOpen(undefined)}
                onDone={() => {
                  setOpen(undefined)
                  onChange()
                }}
              />
            )}
          </div>
        ))}
      </div>
    </Panel>
  )
}

function Apps({ v, onChange }: Part) {
  const apps = (v.apps ?? []).filter((a) => a.access !== 'none')
  const removed = (v.apps ?? []).filter((a) => a.access === 'none')
  const [open, setOpen] = useState<string>()
  const [listed, setListed] = useState<ListedApp>()
  const [round, setRound] = useState(0)
  const [removing, setRemoving] = useState<ManagedApp>()
  const set = useAction(async (clientId: string, access: 'none' | 'limited') => {
    await ocall('vlpds.account.setManagedApp', { body: { account: v.did, clientId, access } })
    setRemoving(undefined)
    onChange()
  })
  const done = () => {
    setOpen(undefined)
    setRound((n) => n + 1)
    onChange()
  }
  const pick = (clientId: string, from?: ListedApp) => {
    setListed(from)
    setOpen(clientId)
  }
  const adding = open !== undefined && !apps.some((a) => a.clientId === open)
  return (
    <Panel title="Allowed apps" id="apps">
      <ErrorNotice error={set.error} />
      {apps.length === 0 ? (
        <Empty title="No apps yet">Until you allow one, this account can't sign in anywhere.</Empty>
      ) : (
        <div className="stack">
          {apps.map((a) => (
            <div key={a.clientId}>
              <div className="row between">
                <div className="break">
                  <b title={a.clientId}>{appHost(a.clientId)}</b>
                  <div className="small muted">
                    {accessLabel(a, v.blocked ?? [])}
                    {a.default && " · on this server's list"}
                  </div>
                </div>
                {open !== a.clientId && (
                  <div className="row">
                    <button type="button" className="btn sm" onClick={() => pick(a.clientId)}>
                      Change
                    </button>
                    <button type="button" className="btn danger sm" onClick={() => setRemoving(a)}>
                      Remove
                    </button>
                  </div>
                )}
              </div>
              {open === a.clientId && <AppRules v={v} clientId={a.clientId} current={a} listed={listed} onCancel={() => setOpen(undefined)} onDone={done} />}
            </div>
          ))}
        </div>
      )}
      {removed.length > 0 && (
        <p className="small muted">
          Removed from this server's list:{' '}
          {removed.map((a) => (
            <span key={a.clientId}>
              {appHost(a.clientId)}{' '}
              <button type="button" className="btn quiet sm" disabled={set.busy} onClick={() => set.run(a.clientId, 'limited')}>
                Allow again
              </button>{' '}
            </span>
          ))}
        </p>
      )}
      <div style={{ marginTop: 18 }}>
        {adding && (
          <>
            <b className="break">{appHost(open)}</b>
            <AppRules v={v} clientId={open} listed={listed} onCancel={() => setOpen(undefined)} onDone={done} />
          </>
        )}
        {/* stays mounted: cancelling a pick goes back to the results */}
        <div hidden={adding}>
          <FindApp key={round} v={v} onPick={pick} />
        </div>
      </div>
      <Confirm
        open={!!removing}
        title={`Remove ${removing ? appHost(removing.clientId) : 'the app'}?`}
        action="Remove app"
        danger
        busy={set.busy}
        onConfirm={() => removing && set.run(removing.clientId, 'none')}
        onClose={() => setRemoving(undefined)}
      >
        It's signed out of @{v.handle} now, and can't sign in again. What it already saved stays.
      </Confirm>
    </Panel>
  )
}

/** Finds an app to allow: by name in the server's directory if it has one, or by client ID. */
function FindApp({ v, onPick }: { v: ManagedView; onPick: (clientId: string, from?: ListedApp) => void }) {
  const dir = v.appDirectory
  const [typed, setTyped] = useState('')
  const [found, setFound] = useState<{ q: string; apps: ListedApp[] }>()
  const search = useAction(async (q: string) => {
    setFound(undefined)
    pick.setError(undefined)
    const r = await ocall<{ apps: ListedApp[] }>('vlpds.account.searchManagedApps', { params: { account: v.did, q } })
    setFound({ q, apps: r.apps })
  })
  const pick = useAction(async (a: ListedApp) => {
    const r = await ocall<{ clientId: string }>('vlpds.account.getListedApp', { params: { account: v.did, uri: a.uri } })
    onPick(r.clientId, a)
  })
  const submit = () => {
    const t = typed.trim()
    if (!t || search.busy) return
    if (!dir || isClientId(t)) onPick(t)
    else void search.run(t)
  }
  const ask = `open the app on the account's device, sign in as @${v.handle}, and choose "Ask for this app".`
  return (
    <div className="stack">
      <AddRow
        label={dir ? `Find an app on ${dir}` : 'Allow an app by its client ID'}
        hint={dir ? `Or paste its client ID. If it isn't listed, ${ask}` : `Easier: ${ask}`}
        error={search.error}
        submit={
          <button className="btn" disabled={search.busy}>
            {search.busy && <Spinner />}
            {dir && !isClientId(typed) ? 'Search' : 'Look up'}
          </button>
        }
        onSubmit={submit}
      >
        <input
          type="text"
          inputMode={dir ? 'search' : 'url'}
          value={typed}
          onChange={(e) => setTyped(e.target.value)}
          placeholder={dir ? 'App name' : 'https://app.example/client-metadata.json'}
          autoComplete="off"
          autoCapitalize="none"
          spellCheck={false}
        />
      </AddRow>
      {found && found.apps.length === 0 && <p className="muted" role="status">Nothing on {dir} matches “{found.q}”.</p>}
      {found && found.apps.length > 0 && (
        <>
          <ul className="found-apps" aria-label={`Apps on ${dir}`}>
            {found.apps.map((a) => (
              <li key={a.uri}>
                <div className="break">
                  <b>{a.name}</b>
                  {a.tagline && <div className="small muted">{a.tagline}</div>}
                </div>
                <button type="button" className="btn sm" aria-label={`Review ${a.name}`} disabled={pick.busy} onClick={() => pick.run(a)}>
                  Review
                </button>
              </li>
            ))}
          </ul>
          <ErrorNotice error={pick.error} />
          <p className="small muted">Being listed doesn't mean an app suits this account. Try it yourself first.</p>
        </>
      )}
    </div>
  )
}

/** What one app may do: a tick for each blocked thing it asks for, or everything. */
function AppRules({
  v,
  clientId,
  current,
  listed,
  onDone,
  onCancel,
}: {
  v: ManagedView
  clientId: string
  current?: ManagedApp
  /** The listing it was picked from. */
  listed?: ListedApp
  onDone: () => void
  onCancel: () => void
}) {
  const p = useLoad<AppPreview>(() => ocall('vlpds.account.previewManagedApp', { params: { account: v.did, clientId } }), [clientId, v.did])
  const [allow, setAllow] = useState<string[]>(current?.allow ?? [])
  const [full, setFull] = useState(current?.access === 'full')
  const save = useAction(async () => {
    await ocall('vlpds.account.setManagedApp', { body: { account: v.did, clientId, access: full ? 'full' : 'limited', allow } })
    onDone()
  })
  const cancel = (
    <button type="button" className="btn" onClick={onCancel}>
      Cancel
    </button>
  )
  if (!p.data)
    return (
      <div className="stack" style={{ marginTop: 12 }}>
        {p.error ? <ErrorNotice error={p.error} /> : <Loading />}
        <div className="row end">{cancel}</div>
      </div>
    )
  const { name, asksFor, wantsEverything, worksWithFullAccess } = p.data
  const toggle = (e: string, on: boolean) => setAllow((l) => (on ? [...l.filter((x) => x !== e), e] : l.filter((x) => x !== e)))
  return (
    <form
      className="stack"
      style={{ marginTop: 12 }}
      onSubmit={(e) => {
        e.preventDefault()
        void save.run()
      }}
    >
      <ErrorNotice error={save.error} />
      <p>
        It calls itself <b>{name}</b> and comes from <b>{appHost(clientId)}</b>.
      </p>
      {listed && listed.name.toLowerCase() !== name.toLowerCase() && (
        <Notice>
          You picked {listed.name}, which signs in as {name}. Allowing it allows everything else that signs in as {name} too.
        </Notice>
      )}
      {!worksWithFullAccess ? (
        <Notice kind="warn">It asks only for full control of the account, which a managed account never gives. It can't be used here.</Notice>
      ) : (
        <>
          {wantsEverything && (
            <Notice kind="warn">It also asks for full control of the account, which a managed account never gives. Parts of it may not work.</Notice>
          )}
          {asksFor.length === 0 ? (
            <p className="muted">Nothing it asks for is on this account's blocked list.</p>
          ) : (
            <fieldset disabled={full} style={{ border: 0, padding: 0, margin: 0, minWidth: 0 }}>
              <legend style={{ padding: 0, marginBottom: 8 }}>It asks for these, which you've blocked. Tick what it may do anyway.</legend>
              {asksFor.map((e) => (
                <label key={e} className="check">
                  <input type="checkbox" checked={full || allow.includes(e)} onChange={(ev) => toggle(e, ev.target.checked)} />
                  <span>{entryLabel(e)}</span>
                </label>
              ))}
            </fieldset>
          )}
          <label className="check">
            <input type="checkbox" checked={full} onChange={(e) => setFull(e.target.checked)} />
            <span>
              Full access
              <span className="small muted" style={{ display: 'block' }}>
                The blocked list doesn't apply to this app, including anything you block or it asks for later.
              </span>
            </span>
          </label>
        </>
      )}
      <div className="row end">
        {cancel}
        {worksWithFullAccess && (
          <button className="btn primary" disabled={save.busy}>
            {save.busy && <Spinner />}
            {current ? 'Save' : 'Allow app'}
          </button>
        )}
      </div>
    </form>
  )
}

function BlockedList({ v, onChange }: Part) {
  const blocked = v.blocked ?? []
  const [typed, setTyped] = useState('')
  const [bad, setBad] = useState<string>()
  const set = useAction(async (list: string[]) => {
    await ocall('vlpds.account.setManagedBlocked', { body: { account: v.did, blocked: list } })
    onChange()
  })
  const add = async () => {
    const r = parseEntry(typed)
    if ('error' in r) return setBad(r.error)
    setBad(undefined)
    if (!blocked.includes(r.entry)) await set.run([...blocked, r.entry])
    setTyped('')
  }
  const more = KNOWN.filter((k) => !blocked.includes(k.entry))
  return (
    <Panel title="Blocked" id="blocked" desc="What no app may do as this account, unless you let that app through. Existing records can still be deleted.">
      <ErrorNotice error={set.error} />
      {blocked.length === 0 ? (
        <Empty title="Nothing is blocked">Allowed apps can create anything they ask for.</Empty>
      ) : (
        <div className="stack">
          {blocked.map((e) => (
            <div key={e} className="row between">
              <div className="break">
                <b>{entryLabel(e)}</b>
                <div className="mono small muted">{e}</div>
              </div>
              <button type="button" className="btn sm" disabled={set.busy} onClick={() => set.run(blocked.filter((x) => x !== e))} aria-label={`Unblock ${entryLabel(e)}`}>
                Unblock
              </button>
            </div>
          ))}
        </div>
      )}
      {more.length > 0 && (
        <div className="row" style={{ marginTop: 18 }}>
          <span className="small muted">Block:</span>
          {more.map((k) => (
            <button key={k.entry} type="button" className="btn sm" disabled={set.busy} onClick={() => set.run([...blocked, k.entry])}>
              {k.label}
            </button>
          ))}
        </div>
      )}
      <div style={{ marginTop: 18 }}>
        <AddRow
          label="Block something else"
          hint="A record type, such as com.example.comment, or com.example.* for all of an app's. For a method, put rpc: in front."
          error={bad}
          submit={
            <button className="btn" disabled={set.busy}>
              Block
            </button>
          }
          onSubmit={add}
        >
          <input type="text" value={typed} onChange={(e) => setTyped(e.target.value)} autoComplete="off" autoCapitalize="none" spellCheck={false} />
        </AddRow>
      </div>
    </Panel>
  )
}

type SetupLink = { url: string; name: string; expiresAt: string }

function Devices({ v, link, setLink, onChange }: Part & { link?: SetupLink; setLink: (l?: SetupLink) => void }) {
  const keys = v.passkeys ?? []
  const [name, setName] = useState('')
  const [added, setAdded] = useState<string>()
  const [removing, setRemoving] = useState<{ id: string; name: string }>()
  const make = useAction(async () => {
    setAdded(undefined)
    setLink(await ocall('vlpds.account.createManagedSetupLink', { body: { account: v.did, name: name.trim() || undefined } }))
    setName('')
    onChange()
  })
  const cancel = useAction(async () => {
    await ocall('vlpds.account.revokeManagedSetupLink', { body: { account: v.did } })
    setLink(undefined)
    onChange()
  })
  const remove = useAction(async () => {
    await ocall('vlpds.account.removeManagedPasskey', { body: { account: v.did, id: removing!.id } })
    setRemoving(undefined)
    onChange()
  })
  // the link shown here is spent once the server has a passkey made since, and no link
  const spent = !!link && !v.setupLink && keys.some((k) => k.name === link.name && Date.parse(k.createdAt) > Date.parse(link.expiresAt) - 3600_000 - 1000)
  useEffect(() => {
    if (!spent) return
    setAdded(link!.name)
    setLink(undefined)
  }, [spent])
  return (
    <Panel title="Devices" id="devices" desc="The account has no password. Each device it uses gets a passkey, unlocked with that device's PIN, fingerprint or face.">
      <ErrorNotice error={make.error || cancel.error} />
      {added && <Notice kind="ok">{added} is set up. It can sign in to the allowed apps with its passkey.</Notice>}
      {keys.length === 0
        ? !link && <Empty title="No devices yet">Set one up so the account can sign in.</Empty>
        : (
          <div className="stack">
            {keys.map((k) => (
              <div key={k.id} className="row between">
                <div className="break">
                  <b>{k.name}</b> {k.suspectAt && <Status kind="bad">Refused: looks copied</Status>}
                  <div className="small muted">
                    Added {fmtTime(k.createdAt)} · {k.lastUsedAt ? `last used ${fmtTime(k.lastUsedAt)}` : 'not used yet'}
                  </div>
                </div>
                <button type="button" className="btn danger sm" onClick={() => setRemoving(k)}>
                  Remove
                </button>
              </div>
            ))}
          </div>
        )}
      <div style={{ marginTop: 18 }}>
        {link ? (
          <div className="row" style={{ alignItems: 'flex-start', gap: 24 }}>
            <QR text={link.url} label="Setup link" />
            <div className="stack" style={{ flex: '1 1 260px', minWidth: 0 }}>
              <p>
                Scan this with the device <b>@{v.handle}</b> will use, and save the passkey there.
              </p>
              <p className="small muted">
                It works once, until {fmtTime(link.expiresAt)}. Anyone who has it can sign in as this account, so don't post it anywhere. If the device shares
                its passkeys with yours, they'll show up on both.
              </p>
              <CopyText text={link.url} display="Copy the link instead" label="Copy the setup link" mono={false} />
              <div className="row">
                <button type="button" className="btn sm" disabled={cancel.busy} onClick={() => cancel.run()}>
                  Cancel this link
                </button>
                <Spinner label="Waiting for the device" />
              </div>
            </div>
          </div>
        ) : (
          <>
            {v.setupLink && (
              <Notice>
                A setup link is still open until {fmtTime(v.setupLink.expiresAt)}. A new one replaces it.{' '}
                <button type="button" className="btn quiet sm" disabled={cancel.busy} onClick={() => cancel.run()}>
                  Cancel it
                </button>
              </Notice>
            )}
            <AddRow
              label="Set up a device"
              hint="A name for this list, such as Sam's tablet."
              submit={
                <button className="btn primary" disabled={make.busy}>
                  {make.busy && <Spinner />}
                  Show setup code
                </button>
              }
              onSubmit={() => make.run()}
            >
              <input type="text" value={name} onChange={(e) => setName(e.target.value)} maxLength={64} autoComplete="off" />
            </AddRow>
          </>
        )}
      </div>
      <Confirm
        open={!!removing}
        title={`Remove ${removing?.name ?? 'the device'}?`}
        action="Remove device"
        danger
        busy={remove.busy}
        onConfirm={() => remove.run()}
        onClose={() => setRemoving(undefined)}
      >
        <ErrorNotice error={remove.error} />
        Apps it signed in to are signed out, and its passkey stops working.
      </Confirm>
    </Panel>
  )
}

function Unmanage({ v, onChange }: Part) {
  const [asking, setAsking] = useState(false)
  const act = useAction(async () => {
    await switchTo(v.did)
    navigate('/account/profile')
  })
  const stop = useAction(async () => {
    await ocall('vlpds.account.setManaged', { body: { account: v.did, managed: false } })
    setAsking(false)
    onChange()
  })
  return (
    <Panel title="The account itself" id="account">
      <ErrorNotice error={act.error} />
      <div className="stack">
        <div className="row between">
          <span>Edit its profile, look through its records or delete them, as the account.</span>
          <button type="button" className="btn sm" disabled={act.busy} onClick={() => act.run()}>
            Switch to it
          </button>
        </div>
        <div className="row between">
          <span>Stop managing it. It becomes one of your characters, with none of these rules.</span>
          <button type="button" className="btn danger sm" onClick={() => setAsking(true)}>
            Stop managing
          </button>
        </div>
      </div>
      <Confirm open={asking} title={`Stop managing @${v.handle}?`} action="Stop managing" danger busy={stop.busy} onConfirm={() => stop.run()} onClose={() => setAsking(false)}>
        <ErrorNotice error={stop.error} />
        Its devices are removed and it's signed out of every app. You keep control of it.
      </Confirm>
    </Panel>
  )
}
