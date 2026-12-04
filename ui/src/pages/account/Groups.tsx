import { useState, type FormEvent } from 'react'
import { Confirm, CopyText, DomainAffix, Empty, ErrorNotice, Field, Loading, Notice, PageHead, Panel, saveBlob, Spinner } from '../../components/ui'
import { domainOf } from '../../lib/domains'
import { fmtTime, short } from '../../lib/format'
import {
  appealable,
  appPasswordAccess,
  assigns,
  eventText,
  expiryIn,
  inviteKey,
  JOIN_POLICIES,
  joinPolicyLabel,
  linkStateLabel,
  NOTICE_KINDS,
  parseTags,
  permissionLabel,
  remoteStatusLabel,
  roleName,
  sessionApp,
  splitPermissions,
  subjectLabel,
  usesLabel,
  validRoleId,
  who,
  type BlockedGroup,
  type Group,
  type GroupAppPassword,
  type GroupSession,
  type Invite,
  type JoinLink,
  type NoticeKind,
  type JoinPolicy,
  type JoinRequest,
  type Member,
  type ModEvent,
  type ModSubject,
  type MyGroup,
  type PermissionSet,
  type Role,
} from '../../lib/groups'
import { useAction, useLoad } from '../../lib/hooks'
import { Link, navigate } from '../../lib/router'
import { acall, call, XrpcError } from '../../lib/xrpc'

// Atmosphere Groups (--groups): the groups the active account belongs to, on this server and on
// others, its invites, and each group's page. Members run a group hosted here as far as their
// roles allow; a group elsewhere is run at its own server, and here they join, leave, read what
// its moderators decided about them and appeal. Every change is made by the server as the
// signed-in member, never with more than their roles.

const base = '/account/groups'
const groupPath = (did: string) => `${base}/${encodeURIComponent(did)}`

/** Whether this server hosts groups (describeServer's vlpds.groups). */
export async function serverRunsGroups(): Promise<boolean> {
  try {
    return (await call('com.atproto.server.describeServer'))?.vlpds?.groups === true
  } catch {
    return false
  }
}

function RolePills({ ids, roles }: { ids: string[]; roles?: Role[] }) {
  if (ids.length === 0) return <span className="muted">none</span>
  return (
    <span className="row" style={{ gap: 4, flexWrap: 'wrap' }}>
      {ids.map((id) => (
        <span key={id} className={`pill${roles?.find((r) => r.id === id)?.admin ? ' accent' : ''}`} title={id}>
          {roleName(roles, id)}
        </span>
      ))}
    </span>
  )
}

function Person({ p }: { p: { did?: string; member?: string; invitee?: string; handle?: string | null } }) {
  const did = p.did ?? p.member ?? p.invitee ?? ''
  return (
    <>
      <b>{p.handle ? `@${p.handle}` : short(did, 12)}</b>
      <div className="mono small muted">{did}</div>
    </>
  )
}

// ---------------------------------------------------------------- the list

export function GroupsHome() {
  const list = useLoad<{ groups: MyGroup[] }>(() => acall('vlpds.groups.listMyGroups'), [])
  const groups = list.data?.groups ?? []
  return (
    <>
      <PageHead
        title="Groups"
        desc={`Groups you belong to, on ${location.hostname} and on other servers. A group is an account of its own, with no password: its members run it, each as far as their roles allow.`}
      />
      <Inbox />
      <Panel title="Your groups" id="groups" flush={groups.length > 0}>
        <ErrorNotice error={list.error} />
        {list.loading && !list.data ? (
          <Loading />
        ) : groups.length === 0 ? (
          <Empty title="No groups yet">Make one below, or find one to join.</Empty>
        ) : (
          <div className="table-wrap">
            <table className="data">
              <thead>
                <tr>
                  <th>Group</th>
                  <th>Your roles</th>
                  <th className="hide-sm">Joining</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {groups.map((g) => (
                  <tr key={g.did} className="link" onClick={() => navigate(groupPath(g.did))}>
                    <td className="break">
                      <Link to={groupPath(g.did)} onClick={(e) => e.stopPropagation()}>
                        <b>{g.displayName}</b>
                      </Link>
                      <div className="small muted">
                        @{g.handle}
                        {g.remote ? ' · on another server' : !g.public && ' · private'}
                      </div>
                      {remoteStatusLabel(g) && <div className="small">{remoteStatusLabel(g)}</div>}
                    </td>
                    <td>
                      <RolePills ids={g.roles} />
                    </td>
                    <td className="hide-sm nowrap">{joinPolicyLabel(g.joinPolicy)}</td>
                    <td className="num">
                      <Link className="btn sm" to={groupPath(g.did)} onClick={(e) => e.stopPropagation()}>
                        {g.canManage ? 'Manage' : 'Open'}
                      </Link>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        <p className="small muted panel-foot">
          Groups on other servers are listed from what they show you there, and are run there: here you can leave them, see their moderators' decisions about
          you, and appeal.
        </p>
      </Panel>
      <FindGroup />
      <NewGroup onMade={(did) => navigate(groupPath(did))} />
    </>
  )
}

/**
 * Invites to the active account from groups here, and its inbox, where groups elsewhere deliver
 * theirs. An invite can be ignored (hidden here) or its group blocked (no more invites from it).
 */
function Inbox() {
  const d = useLoad<{ inbox: { space: string; exists: boolean }; invites: Invite[]; blocked?: BlockedGroup[] }>(() => acall('vlpds.groups.listMyInvites'), [])
  const [blocking, setBlocking] = useState<Invite>()
  const make = useAction(async () => {
    await acall('vlpds.groups.createInbox', { body: {} })
    d.reload()
  })
  const accept = useAction(async (i: Invite) => {
    await acall('vlpds.groups.join', { body: { group: i.group!.did, invite: i.uri } })
    navigate(groupPath(i.group!.did))
  })
  const ignore = useAction(async (i: Invite) => {
    await acall('vlpds.groups.ignoreInvite', { body: { uri: i.uri } })
    d.reload()
  })
  const block = useAction(async (group: string) => {
    await acall('vlpds.groups.blockGroup', { body: { group } })
    setBlocking(undefined)
    d.reload()
  })
  const unblock = useAction(async (group: string) => {
    await acall('vlpds.groups.unblockGroup', { body: { group } })
    d.reload()
  })
  const invites = d.data?.invites ?? []
  const blocked = d.data?.blocked ?? []
  if (!d.data) return d.error ? <ErrorNotice error={d.error} /> : null
  if (invites.length === 0 && blocked.length === 0 && d.data.inbox.exists) return null
  const busy = accept.busy || ignore.busy || block.busy
  return (
    <Panel title="Invites" id="group-invites" flush={invites.length > 0} desc={invites.length > 0 ? `${invites.length} waiting` : undefined}>
      <ErrorNotice error={accept.error || make.error || ignore.error || unblock.error} />
      {invites.length > 0 && (
        <div className="table-wrap">
          <table className="data">
            <thead>
              <tr>
                <th>Group</th>
                <th className="hide-sm">Invited</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {invites.map((i) => (
                <tr key={i.uri}>
                  <td className="break">
                    <Link to={groupPath(i.group!.did)}>
                      <b>{i.group!.displayName}</b>
                    </Link>
                    <div className="small muted">
                      @{i.group!.handle}
                      {i.group!.remote && ' · on another server'}
                    </div>
                    {i.message && <div className="small">“{i.message}”</div>}
                  </td>
                  <td className="hide-sm nowrap">
                    {fmtTime(i.createdAt)}
                    {i.expiresAt && <div className="small muted">until {fmtTime(i.expiresAt)}</div>}
                  </td>
                  <td className="num">
                    <span className="row end" style={{ gap: 6, flexWrap: 'wrap' }}>
                      <button type="button" className="btn sm primary" disabled={busy} onClick={() => accept.run(i)}>
                        {accept.busy && <Spinner />}
                        Accept
                      </button>
                      <button type="button" className="btn sm" disabled={busy} onClick={() => ignore.run(i)} title="Hide this invite">
                        Ignore
                      </button>
                      <button type="button" className="btn sm danger" disabled={busy} onClick={() => setBlocking(i)} title="No more invites from this group">
                        Block
                      </button>
                    </span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {blocked.length > 0 && (
        <div className="panel-foot">
          <p className="small muted">Blocked: these groups can't invite you.</p>
          <ul className="plain stack">
            {blocked.map((b) => (
              <li key={b.did} className="row" style={{ justifyContent: 'space-between' }}>
                <span className="break">
                  <b>{b.handle ? `@${b.handle}` : short(b.did, 16)}</b>
                  {b.blockedAt && <span className="small muted"> since {fmtTime(b.blockedAt)}</span>}
                </span>
                <button type="button" className="btn sm" disabled={unblock.busy} onClick={() => unblock.run(b.did)}>
                  Unblock
                </button>
              </li>
            ))}
          </ul>
        </div>
      )}
      {!d.data.inbox.exists && (
        <div className={invites.length > 0 || blocked.length > 0 ? 'panel-foot' : undefined}>
          <p className="small">
            You have no inbox for group invites yet. Groups on this server can invite you without one, but groups on other servers deliver their invites to
            your inbox: a space only you read, where any group can leave an invite and read back only its own.
          </p>
          <div className="row end">
            <button type="button" className="btn" disabled={make.busy} onClick={() => make.run()}>
              {make.busy && <Spinner />}
              Create inbox
            </button>
          </div>
        </div>
      )}
      <Confirm
        open={!!blocking}
        title="Block this group?"
        action="Block"
        danger
        busy={block.busy}
        onConfirm={() => blocking && block.run(blocking.group!.did)}
        onClose={() => setBlocking(undefined)}
      >
        <ErrorNotice error={block.error} />
        {blocking?.group?.displayName ?? 'The group'} can't invite you again until you unblock it, and its invites waiting here go away. You can still
        find it and ask to join.
      </Confirm>
    </Panel>
  )
}

function FindGroup() {
  const [q, setQ] = useState('')
  const find = useAction(async () => {
    const v = q.trim().replace(/^@/, '')
    const did = v.startsWith('did:') ? v : (await call('com.atproto.identity.resolveHandle', { params: { handle: v.toLowerCase() } })).did
    navigate(groupPath(did))
  })
  const submit = (e: FormEvent) => {
    e.preventDefault()
    void find.run()
  }
  return (
    <Panel title="Find a group" id="find-group">
      <ErrorNotice error={find.error} />
      <form onSubmit={submit} className="inline-form">
        <Field label="Group handle or DID">
          <input type="text" value={q} onChange={(e) => setQ(e.target.value)} placeholder="gardeners.example.com" autoCapitalize="none" spellCheck={false} required />
        </Field>
        <button className="btn" disabled={find.busy}>
          {find.busy && <Spinner />}
          Open
        </button>
      </form>
    </Panel>
  )
}

function NewGroup({ onMade }: { onMade: (did: string) => void }) {
  const d = useLoad<{ availableUserDomains: string[] }>(() => call('com.atproto.server.describeServer'), [])
  const domains = d.data?.availableUserDomains ?? []
  const [handle, setHandle] = useState('')
  const [picked, setPicked] = useState<string>()
  const [name, setName] = useState('')
  const [desc, setDesc] = useState('')
  const [policy, setPolicy] = useState<JoinPolicy>('approval')
  const [isPublic, setPublic] = useState(true)
  const domain = picked ?? domains[0] ?? ''
  const label = handle.trim().replace(/^@/, '').toLowerCase()
  const under = domainOf(label, domains)
  const create = useAction(async () => {
    const r = await acall('vlpds.groups.createGroup', {
      body: {
        handle: under || !domain ? label : `${label}${domain}`,
        displayName: name.trim() || undefined,
        description: desc.trim() || undefined,
        joinPolicy: policy,
        publicRead: isPublic,
      },
    })
    onMade(r.did)
  })
  const submit = (e: FormEvent) => {
    e.preventDefault()
    void create.run()
  }
  return (
    <Panel title="New group" id="new-group" desc="You'll be its first admin. The group gets its own handle; it has no password or email, and acts only through its members.">
      <ErrorNotice error={create.error} />
      <form onSubmit={submit} className="stack">
        <Field label="Handle">
          <span className="affix">
            <input
              type="text"
              value={handle}
              onChange={(e) => {
                setHandle(e.target.value)
                const u = domainOf(e.target.value.trim().replace(/^@/, '').toLowerCase(), domains)
                if (u) setPicked(u)
              }}
              autoCapitalize="none"
              autoComplete="off"
              spellCheck={false}
              minLength={3}
              required
            />
            <DomainAffix
              domains={domains}
              value={domain}
              onChange={(x) => {
                setPicked(x)
                if (under) setHandle(label.slice(0, -under.length))
              }}
            />
          </span>
        </Field>
        <Field label="Display name" hint="Optional; the handle's first part if you leave it empty.">
          <input type="text" value={name} onChange={(e) => setName(e.target.value)} maxLength={64} />
        </Field>
        <Field label="Description" hint="Optional.">
          <textarea rows={3} value={desc} onChange={(e) => setDesc(e.target.value)} />
        </Field>
        <Field label="Joining" hint={JOIN_POLICIES.find((p) => p.value === policy)?.hint}>
          <select value={policy} onChange={(e) => setPolicy(e.target.value as JoinPolicy)}>
            {JOIN_POLICIES.map((p) => (
              <option key={p.value} value={p.value}>
                {p.label}
              </option>
            ))}
          </select>
        </Field>
        <label className="check">
          <input type="checkbox" checked={isPublic} onChange={(e) => setPublic(e.target.checked)} />
          <span>
            Public
            <span className="small muted" style={{ display: 'block' }}>
              Anyone can read its name, description and how to join, and apps can find it. Unticked, only members can.
            </span>
          </span>
        </label>
        <div className="row end">
          <button className="btn primary" disabled={create.busy}>
            {create.busy && <Spinner />}
            Create group
          </button>
        </div>
      </form>
    </Panel>
  )
}

// ---------------------------------------------------------------- one group

/** A group hosted here, else as the member sees one on another server. */
async function loadGroup(did: string): Promise<Group> {
  try {
    return await acall('vlpds.groups.getGroup', { params: { group: did } })
  } catch (e) {
    if (e instanceof XrpcError && e.error === 'GroupNotFound') return await acall('vlpds.groups.getRemoteGroup', { params: { group: did } })
    throw e
  }
}

export function GroupPage({ did }: { did: string }) {
  const g = useLoad<Group>(() => loadGroup(did), [did])
  const head = (title: string, desc?: string) => <PageHead title={title} desc={desc} crumbs={[{ to: base, label: 'Groups' }]} />
  if (!g.data)
    return (
      <>
        {head('Group')}
        {g.error ? <ErrorNotice error={g.error} /> : <Loading />}
      </>
    )
  const d = g.data
  const desc = [
    `@${d.handle}`,
    d.remote ? 'on another server' : d.public ? 'public' : 'private',
    d.joinPolicy && joinPolicyLabel(d.joinPolicy).toLowerCase(),
  ]
    .filter(Boolean)
    .join(' · ')
  return (
    <>
      {head(d.displayName ?? `@${d.handle}`, desc)}
      <ErrorNotice error={g.error} />
      {d.description && (
        <Panel>
          <p style={{ whiteSpace: 'pre-wrap', margin: 0 }}>{d.description}</p>
        </Panel>
      )}
      {d.remote && (
        <Notice>
          This group is hosted on another server, and is run there: its members, roles and settings are managed with an app signed in to it. Here you can join
          or leave it, and see and appeal what its moderators decided about you.
        </Notice>
      )}
      {d.blocked && <Notice kind="warn">You've blocked this group's invites. Unblock it under Invites on the Groups page.</Notice>}
      {d.member ? <You g={d} /> : <Join g={d} reload={g.reload} />}
      {(d.member || d.remote) && <SelfHistory g={d} />}
      {d.members && <Members g={d} reload={g.reload} />}
      {d.can.requests && <Requests g={d} reload={g.reload} />}
      {d.can.invite && <Invites g={d} />}
      {d.member && <Apps g={d} />}
      {d.can.invite && <JoinLinks g={d} />}
      {d.notices && Object.keys(d.notices).length > 0 && <Notices g={d} />}
      {d.can.moderate && <ModerationQueue g={d} />}
      {d.can.moderate && <ModerationExport g={d} />}
      {d.roles && <Roles g={d} reload={g.reload} />}
      {(d.can.about || d.can.config) && <Settings g={d} reload={g.reload} />}
    </>
  )
}

/** For someone not in the group: join, ask to, take up an invite, or withdraw a request. */
function Join({ g, reload }: { g: Group; reload: () => void }) {
  const [message, setMessage] = useState('')
  const [outcome, setOutcome] = useState<string>()
  const join = useAction(async () => {
    const r = await acall('vlpds.groups.join', { body: { group: g.did, invite: g.invites[0], message: message.trim() || undefined } })
    setOutcome(r.status === 'pending' ? 'Your request is in. Members who manage members will see it.' : undefined)
    reload()
  })
  const cancel = useAction(async () => {
    await acall('vlpds.groups.cancelJoinRequest', { body: { group: g.did } })
    setOutcome(undefined)
    reload()
  })
  if (g.request)
    return (
      <Panel title="Your request to join" id="group-join">
        {outcome && <Notice kind="ok">{outcome}</Notice>}
        <ErrorNotice error={cancel.error} />
        <p>
          Sent {fmtTime(g.request.createdAt)}. The group hasn't answered yet.
          {g.request.message && <span className="muted"> Your message: “{g.request.message}”</span>}
        </p>
        <div className="row end">
          <button type="button" className="btn" disabled={cancel.busy} onClick={() => cancel.run()}>
            {cancel.busy && <Spinner />}
            Withdraw request
          </button>
        </div>
      </Panel>
    )
  const invited = g.invites.length > 0
  const policy = g.joinPolicy
  return (
    <Panel title={invited ? "You're invited" : 'Join this group'} id="group-join">
      <ErrorNotice error={join.error} />
      {invited ? (
        <p>This group has invited you. Accepting makes you a member with its default roles.</p>
      ) : policy === 'invite' ? (
        <p>This group is invite only. A member who manages members can invite you.</p>
      ) : policy === 'open' ? (
        <p>Anyone can join this group.</p>
      ) : policy === 'approval' ? (
        <p>Ask to join: members who manage members will see your request and can let you in.</p>
      ) : (
        <p>This group is private: only its members can read about it. You can still ask to join.</p>
      )}
      {!invited && policy !== 'invite' && policy !== 'open' && (
        <Field label="Message" hint="Optional, for whoever reads your request.">
          <textarea rows={2} value={message} onChange={(e) => setMessage(e.target.value)} maxLength={2000} />
        </Field>
      )}
      {(invited || policy !== 'invite') && (
        <div className="row end">
          <button type="button" className="btn primary" disabled={join.busy} onClick={() => join.run()}>
            {join.busy && <Spinner />}
            {invited ? 'Accept invite' : policy === 'open' ? 'Join' : 'Ask to join'}
          </button>
        </div>
      )}
    </Panel>
  )
}

function You({ g }: { g: Group }) {
  const [open, setOpen] = useState(false)
  const leave = useAction(async () => {
    try {
      await acall('vlpds.groups.leave', { body: { group: g.did } })
    } catch (e) {
      // already out (put out, or left from another app): what's left here is cleared all the same
      if (!(e instanceof XrpcError && e.error === 'NotAMember')) throw e
    }
    setOpen(false)
    navigate(base)
  })
  return (
    <Panel title="Your membership" id="group-you">
      <dl className="dl" style={{ marginBottom: 14 }}>
        <dt>Your roles</dt>
        <dd>
          <RolePills ids={g.member!.roles} roles={g.roles} />
        </dd>
        <dt>Member since</dt>
        <dd>{fmtTime(g.member!.createdAt)}</dd>
      </dl>
      <div className="row end">
        <button type="button" className="btn danger" onClick={() => setOpen(true)}>
          Leave group
        </button>
      </div>
      <Confirm open={open} title="Leave this group?" action="Leave" danger busy={leave.busy} onConfirm={() => leave.run()} onClose={() => setOpen(false)}>
        <ErrorNotice error={leave.error} />
        You'll lose your roles in {g.displayName ?? `@${g.handle}`}
        {g.remote ? '' : ', and apps signed in to the group for you stop working'}. Joining again{' '}
        {g.joinPolicy === 'open' ? 'is open to anyone' : g.joinPolicy === 'invite' ? 'takes a new invite' : 'takes a new request'}.
      </Confirm>
    </Panel>
  )
}

function Members({ g, reload }: { g: Group; reload: () => void }) {
  const members = g.members ?? []
  const [editing, setEditing] = useState<string>()
  const [removing, setRemoving] = useState<Member>()
  const remove = useAction(async (m: Member) => {
    await acall('vlpds.groups.removeMember', { body: { group: g.did, member: m.did } })
    setRemoving(undefined)
    reload()
  })
  const editable = g.can.members || g.can.removeMembers
  return (
    <Panel title="Members" desc={`${members.length} ${members.length === 1 ? 'member' : 'members'}`} flush id="group-members">
      {members.length === 0 ? (
        <Empty title="No members" />
      ) : (
        <div className="table-wrap">
          <table className="data">
            <thead>
              <tr>
                <th>Member</th>
                <th>Roles</th>
                <th className="hide-sm">Joined</th>
                {editable && (
                  <th>
                    <span className="sr-only">Change</span>
                  </th>
                )}
              </tr>
            </thead>
            <tbody>
              {members.map((m) => [
                <tr key={m.did}>
                  <td className="break">
                    <Person p={m} />
                    {m.confirmed === false && (
                      <span className="pill" title="The group hasn't heard of their confirmation, the record on their side that says they joined. Apps may leave them out of the member list.">
                        unconfirmed
                      </span>
                    )}
                  </td>
                  <td>
                    <RolePills ids={m.roles} roles={g.roles} />
                  </td>
                  <td className="hide-sm nowrap">{fmtTime(m.createdAt)}</td>
                  {editable && (
                    <td className="num nowrap">
                      {g.can.members && (
                        <button type="button" className="btn sm" onClick={() => setEditing(editing === m.did ? undefined : m.did)} aria-expanded={editing === m.did}>
                          Roles
                        </button>
                      )}{' '}
                      {g.can.removeMembers && (
                        <button type="button" className="btn sm danger" onClick={() => setRemoving(m)}>
                          Remove
                        </button>
                      )}
                    </td>
                  )}
                </tr>,
                editing === m.did && (
                  <tr key={`${m.did}#roles`}>
                    <td colSpan={4}>
                      <MemberRoles
                        g={g}
                        m={m}
                        onDone={() => {
                          setEditing(undefined)
                          reload()
                        }}
                      />
                    </td>
                  </tr>
                ),
              ])}
            </tbody>
          </table>
        </div>
      )}
      <Confirm
        open={!!removing}
        title="Remove this member?"
        action="Remove"
        danger
        busy={remove.busy}
        onConfirm={() => removing && remove.run(removing)}
        onClose={() => setRemoving(undefined)}
      >
        <ErrorNotice error={remove.error} />
        {removing && <b>{who(removing)}</b>} loses every role in the group, and apps signed in to the group for them stop working.
      </Confirm>
    </Panel>
  )
}

/** Roles for one member: only the ones the signed-in member may assign can change. */
function MemberRoles({ g, m, onDone }: { g: Group; m: Member; onDone: () => void }) {
  const [roles, setRoles] = useState<string[]>(m.roles)
  const save = useAction(async () => {
    await acall('vlpds.groups.putMember', { body: { group: g.did, member: m.did, roles } })
    onDone()
  })
  const toggle = (id: string, on: boolean) => setRoles((r) => (on ? [...r, id] : r.filter((x) => x !== id)))
  return (
    <form
      onSubmit={(e) => {
        e.preventDefault()
        void save.run()
      }}
    >
      <ErrorNotice error={save.error} />
      {(g.roles ?? []).map((r) => {
        const can = assigns(g.can.assign, r.id)
        return (
          <label key={r.id} className="check" style={{ marginBottom: 8 }}>
            <input type="checkbox" checked={roles.includes(r.id)} disabled={!can} onChange={(e) => toggle(r.id, e.target.checked)} />
            <span>
              {r.displayName || r.id} <span className="mono small muted">{r.id}</span>
              {!can && <span className="small muted"> · your roles can't assign this one</span>}
            </span>
          </label>
        )
      })}
      <div className="row end">
        <button type="button" className="btn quiet" onClick={onDone}>
          Cancel
        </button>
        <button className="btn primary" disabled={save.busy}>
          {save.busy && <Spinner />}
          Save roles
        </button>
      </div>
    </form>
  )
}

function Requests({ g, reload }: { g: Group; reload: () => void }) {
  const list = useLoad<{ requests: JoinRequest[]; cursor?: string }>(() => acall('vlpds.groups.listJoinRequests', { params: { group: g.did, limit: 100 } }), [g.did])
  const approve = useAction(async (r: JoinRequest) => {
    await acall('vlpds.groups.putMember', { body: { group: g.did, member: r.member } })
    list.reload()
    reload()
  })
  const deny = useAction(async (r: JoinRequest) => {
    await acall('vlpds.groups.denyJoinRequest', { body: { group: g.did, member: r.member } })
    list.reload()
  })
  const reqs = list.data?.requests ?? []
  const busy = approve.busy || deny.busy
  return (
    <Panel title="Requests to join" desc={list.data ? `${reqs.length}${list.data.cursor ? '+' : ''} waiting, newest first` : undefined} flush={reqs.length > 0} id="group-requests">
      <ErrorNotice error={list.error || approve.error || deny.error} />
      {list.loading && !list.data ? (
        <Loading />
      ) : reqs.length === 0 ? (
        <Empty title="No requests">{g.joinPolicy === 'approval' ? 'New requests show up here.' : `Joining is ${joinPolicyLabel(g.joinPolicy).toLowerCase()}.`}</Empty>
      ) : (
        <div className="table-wrap">
          <table className="data">
            <thead>
              <tr>
                <th>Who</th>
                <th className="hide-sm">Asked</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {reqs.map((r) => (
                <tr key={r.member}>
                  <td className="break">
                    <Person p={r} />
                    {r.message && <div className="small">“{r.message}”</div>}
                  </td>
                  <td className="hide-sm nowrap">{fmtTime(r.createdAt)}</td>
                  <td className="num nowrap">
                    <button type="button" className="btn sm primary" disabled={busy} onClick={() => approve.run(r)}>
                      Approve
                    </button>{' '}
                    <button type="button" className="btn sm" disabled={busy} onClick={() => deny.run(r)}>
                      Deny
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </Panel>
  )
}

const EXPIRY = [
  { days: 0, label: 'Never' },
  { days: 1, label: 'In a day' },
  { days: 7, label: 'In a week' },
  { days: 30, label: 'In 30 days' },
]

function Invites({ g }: { g: Group }) {
  const list = useLoad<{ invites: Invite[] }>(() => acall('vlpds.groups.listInvites', { params: { group: g.did } }), [g.did])
  const [invitee, setInvitee] = useState('')
  const [message, setMessage] = useState('')
  const [days, setDays] = useState(0)
  const [sent, setSent] = useState<string>()
  const send = useAction(async () => {
    await acall('vlpds.groups.invite', {
      body: { group: g.did, invitee: invitee.trim().replace(/^@/, ''), message: message.trim() || undefined, expiresAt: expiryIn(days) },
    })
    setSent(invitee.trim())
    setInvitee('')
    setMessage('')
    list.reload()
  })
  const revoke = useAction(async (i: Invite) => {
    await acall('vlpds.groups.revokeInvite', { body: { group: g.did, uri: i.uri } })
    list.reload()
  })
  const invites = list.data?.invites ?? []
  return (
    <>
      <Panel title="Invites" desc="An invite lets its recipient join whatever the joining rule. Revoke one to take it back." flush={invites.length > 0} id="group-invites-sent">
        <ErrorNotice error={list.error || revoke.error} />
        {list.loading && !list.data ? (
          <Loading />
        ) : invites.length === 0 ? (
          <Empty title="No open invites" />
        ) : (
          <div className="table-wrap">
            <table className="data">
              <thead>
                <tr>
                  <th>To</th>
                  <th className="hide-sm">Sent</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {invites.map((i) => (
                  <tr key={i.uri}>
                    <td className="break">
                      <Person p={i} />
                      {i.message && <div className="small">“{i.message}”</div>}
                    </td>
                    <td className="hide-sm nowrap">
                      {fmtTime(i.createdAt)}
                      {i.expiresAt && <div className={`small ${i.live ? 'muted' : ''}`}>{i.live ? `until ${fmtTime(i.expiresAt)}` : 'expired'}</div>}
                    </td>
                    <td className="num">
                      <button type="button" className="btn sm danger" disabled={revoke.busy} onClick={() => revoke.run(i)} title={inviteKey(i.uri)}>
                        Revoke
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Panel>
      <Panel title="Invite someone" id="group-invite">
        {sent && <Notice kind="ok">Invited {sent}.</Notice>}
        <ErrorNotice error={send.error} />
        <form
          onSubmit={(e) => {
            e.preventDefault()
            setSent(undefined)
            void send.run()
          }}
          className="stack"
        >
          <Field label="Handle or DID" hint="On this server or any other.">
            <input type="text" value={invitee} onChange={(e) => setInvitee(e.target.value)} placeholder="alice.example.com" autoCapitalize="none" spellCheck={false} required />
          </Field>
          <Field label="Message" hint="Optional.">
            <textarea rows={2} value={message} onChange={(e) => setMessage(e.target.value)} maxLength={2000} />
          </Field>
          <Field label="Expires">
            <select value={days} onChange={(e) => setDays(Number(e.target.value))}>
              {EXPIRY.map((x) => (
                <option key={x.days} value={x.days}>
                  {x.label}
                </option>
              ))}
            </select>
          </Field>
          <div className="row end">
            <button className="btn primary" disabled={send.busy}>
              {send.busy && <Spinner />}
              Send invite
            </button>
          </div>
        </form>
      </Panel>
    </>
  )
}

// ---------------------------------------------------------------- apps signed in as the group

/**
 * The apps signed in to the group (over OAuth, or with one of its app passwords), and its app
 * passwords: the member's own, or everyone's for a member who manages the group. Each acts for the
 * member who signed it in or made it, as far as their roles go at each request, and stops when they
 * leave.
 */
function Apps({ g }: { g: Group }) {
  const sessions = useLoad<{ sessions: GroupSession[]; all: boolean }>(() => acall('vlpds.groups.listSessions', { params: { group: g.did } }), [g.did])
  const passwords = useLoad<{ passwords: GroupAppPassword[]; all: boolean }>(() => acall('vlpds.groups.listAppPasswords', { params: { group: g.did } }), [g.did])
  const [name, setName] = useState('')
  const [custom, setCustom] = useState(false)
  const [scopes, setScopes] = useState('')
  const [privileged, setPrivileged] = useState(false)
  const [created, setCreated] = useState<{ name: string; password: string }>()
  const [revoking, setRevoking] = useState<GroupAppPassword>()
  const create = useAction(async () => {
    const body = { group: g.did, name: name.trim(), privileged, ...(custom && scopes.trim() ? { scopes: scopes.trim() } : {}) }
    setCreated(await acall('vlpds.groups.createAppPassword', { body }))
    setName('')
    setCustom(false)
    setScopes('')
    setPrivileged(false)
    passwords.reload()
  })
  const end = useAction(async (s: GroupSession) => {
    await acall('vlpds.groups.revokeSession', { body: { group: g.did, id: s.id } })
    sessions.reload()
  })
  const revoke = useAction(async (p: GroupAppPassword) => {
    await acall('vlpds.groups.revokeAppPassword', { body: { group: g.did, name: p.name } })
    setRevoking(undefined)
    passwords.reload()
    sessions.reload()
  })
  const all = sessions.data?.all ?? passwords.data?.all ?? false
  const ss = sessions.data?.sessions ?? []
  const pws = passwords.data?.passwords ?? []
  const whose = all ? "Everyone's in the group, as you manage it." : 'Yours. A member who manages the group sees everyone’s.'
  return (
    <>
      <Panel title="Apps signed in as the group" desc={`Apps acting as @${g.handle} for a member, as far as that member's roles go. ${whose}`} flush={ss.length > 0} id="group-sessions">
        <ErrorNotice error={sessions.error || end.error} />
        {sessions.loading && !sessions.data ? (
          <Loading />
        ) : ss.length === 0 ? (
          <Empty title="No apps signed in">Sign an app in as the group by choosing it when the app asks you to sign in, or with an app password below.</Empty>
        ) : (
          <div className="table-wrap">
            <table className="data">
              <thead>
                <tr>
                  <th>App</th>
                  {all && <th>For</th>}
                  <th className="hide-sm">Last used</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {ss.map((s) => (
                  <tr key={s.id}>
                    <td className="break">
                      <b>{sessionApp(s)}</b>
                      <div className="small muted">Signed in {fmtTime(s.signedInAt)}</div>
                    </td>
                    {all && (
                      <td className="break">
                        <Person p={s} />
                      </td>
                    )}
                    <td className="hide-sm nowrap">{fmtTime(s.refreshedAt)}</td>
                    <td className="num">
                      <button type="button" className="btn sm danger" disabled={end.busy} onClick={() => end.run(s)}>
                        Sign out
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Panel>
      <Panel
        title="Group app passwords"
        desc={`For apps that sign in with a password instead of OAuth: the app signs in with @${g.handle} and the password, and acts for you. It's never full access, and it stops working when you leave the group.`}
        id="group-app-passwords"
      >
        {created && (
          <Notice kind="ok">
            <p>
              <b>{created.name}</b> created. Copy it now: it won't be shown again.
            </p>
            <div className="password-once">
              <CopyText text={created.password} />
            </div>
            <button type="button" className="btn sm" onClick={() => setCreated(undefined)}>
              Done
            </button>
          </Notice>
        )}
        <ErrorNotice error={passwords.error || revoke.error} />
        {passwords.loading && !passwords.data ? (
          <Loading />
        ) : pws.length === 0 ? (
          <Empty title="No app passwords" />
        ) : (
          <div className="table-wrap" style={{ margin: '0 -18px 16px' }}>
            <table className="data">
              <thead>
                <tr>
                  <th>Name</th>
                  {all && <th>For</th>}
                  <th className="hide-sm">Access</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {pws.map((p) => (
                  <tr key={p.name}>
                    <td className="break">
                      <b>{p.name}</b>
                      <div className="small muted">Created {fmtTime(p.createdAt)}</div>
                    </td>
                    {all && (
                      <td className="break">
                        <Person p={p} />
                      </td>
                    )}
                    <td className="hide-sm" title={p.scopes}>
                      {appPasswordAccess(p)}
                    </td>
                    <td className="num">
                      <button type="button" className="btn sm danger" onClick={() => setRevoking(p)}>
                        Revoke
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        <ErrorNotice error={create.error} />
        <form
          onSubmit={(e) => {
            e.preventDefault()
            setCreated(undefined)
            void create.run()
          }}
          className="stack"
        >
          <Field label="New app password name">
            <input type="text" value={name} onChange={(e) => setName(e.target.value)} placeholder="e.g. The club's posting bot" maxLength={64} required />
          </Field>
          <label className="check">
            <input type="checkbox" checked={custom} onChange={(e) => setCustom(e.target.checked)} />
            <span>Allow less than my roles do</span>
          </label>
          {custom && (
            <Field
              label="Permissions"
              hint={
                <>
                  Space-separated OAuth scopes, e.g. <span className="mono">repo:app.bsky.feed.post blob:image/*</span>. The app gets these only where your roles allow them too.
                </>
              }
            >
              <textarea className="mono" value={scopes} onChange={(e) => setScopes(e.target.value)} rows={3} required maxLength={2048} />
            </Field>
          )}
          <label className="check">
            <input type="checkbox" checked={privileged} onChange={(e) => setPrivileged(e.target.checked)} />
            <span>Allow access to direct messages</span>
          </label>
          <div className="row end">
            <button className="btn primary" disabled={create.busy}>
              {create.busy && <Spinner />}
              Create password
            </button>
          </div>
        </form>
        <Confirm
          open={!!revoking}
          title="Revoke this app password?"
          action="Revoke"
          danger
          busy={revoke.busy}
          onConfirm={() => revoking && revoke.run(revoking)}
          onClose={() => setRevoking(undefined)}
        >
          <ErrorNotice error={revoke.error} />
          Apps signed in with <b>{revoking?.name}</b> stop working at once.
        </Confirm>
      </Panel>
    </>
  )
}

const USES = [
  { n: 0, label: 'Any number of people' },
  { n: 1, label: 'One person' },
  { n: 10, label: '10 people' },
  { n: 100, label: '100 people' },
]

/** Join links (and invites by email, which are links for one person): for members who may invite. */
function JoinLinks({ g }: { g: Group }) {
  const list = useLoad<{ links: JoinLink[] }>(() => acall('vlpds.groups.listJoinLinks', { params: { group: g.did } }), [g.did])
  const [days, setDays] = useState(7)
  const [uses, setUses] = useState(0)
  const [extra, setExtra] = useState<string[]>([])
  const [made, setMade] = useState<string>()
  const [email, setEmail] = useState('')
  const [message, setMessage] = useState('')
  const [mailed, setMailed] = useState<string>()
  const make = useAction(async () => {
    const r = await acall('vlpds.groups.createJoinLink', {
      body: { group: g.did, expiresAt: expiryIn(days), maxUses: uses || undefined, roles: extra },
    })
    setMade(r.url)
    list.reload()
  })
  const send = useAction(async () => {
    await acall('vlpds.groups.inviteByEmail', { body: { group: g.did, email: email.trim(), message: message.trim() || undefined } })
    setMailed(email.trim())
    setEmail('')
    setMessage('')
    list.reload()
  })
  const revoke = useAction(async (l: JoinLink) => {
    await acall('vlpds.groups.revokeJoinLink', { body: { group: g.did, id: l.id } })
    list.reload()
  })
  const links = list.data?.links ?? []
  // roles a link may give on top of the default ones
  const grantable = (g.roles ?? []).filter((r) => !r.default && assigns(g.can.assign, r.id))
  return (
    <>
      <Panel
        title="Join links"
        desc="Whoever opens a link and signs in here joins, whatever the joining rule. A link stops working when it expires, runs out of uses or is revoked, or when whoever made it may no longer invite."
        flush={links.length > 0}
        id="group-links"
      >
        <ErrorNotice error={list.error || revoke.error} />
        {list.loading && !list.data ? (
          <Loading />
        ) : links.length === 0 ? (
          <Empty title="No join links" />
        ) : (
          <div className="table-wrap">
            <table className="data">
              <thead>
                <tr>
                  <th>Link</th>
                  <th className="hide-sm">Made</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {links.map((l) => (
                  <tr key={l.id}>
                    <td className="break">
                      <b>{l.email ? `Emailed to ${l.email}` : <span className="mono">…{l.hint}</span>}</b>
                      <div className="small muted">
                        {usesLabel(l)} · {linkStateLabel(l.state)}
                        {l.state === 'live' && l.expiresAt && ` until ${fmtTime(l.expiresAt)}`}
                      </div>
                      {l.roles.length > 0 && (
                        <div className="small">
                          Also gives <RolePills ids={l.roles} roles={g.roles} />
                        </div>
                      )}
                    </td>
                    <td className="hide-sm nowrap">
                      {fmtTime(l.createdAt)}
                      <div className="small muted">by {who({ did: l.createdBy, handle: l.createdByHandle })}</div>
                    </td>
                    <td className="num">
                      <button type="button" className="btn sm danger" disabled={revoke.busy} onClick={() => revoke.run(l)}>
                        Revoke
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Panel>
      <Panel title="Make a join link" id="group-link-new">
        {made && (
          <Notice kind="ok">
            Copy it now: it isn't shown again. <CopyText text={made} />
          </Notice>
        )}
        <ErrorNotice error={make.error} />
        <form
          onSubmit={(e) => {
            e.preventDefault()
            setMade(undefined)
            void make.run()
          }}
          className="stack"
        >
          <Field label="Lets in">
            <select value={uses} onChange={(e) => setUses(Number(e.target.value))}>
              {USES.map((x) => (
                <option key={x.n} value={x.n}>
                  {x.label}
                </option>
              ))}
            </select>
          </Field>
          <Field label="Expires">
            <select value={days} onChange={(e) => setDays(Number(e.target.value))}>
              {EXPIRY.map((x) => (
                <option key={x.days} value={x.days}>
                  {x.label}
                </option>
              ))}
            </select>
          </Field>
          {grantable.length > 0 && (
            <Field label="Also gives" hint="On top of the roles every new member gets.">
              <div className="stack" style={{ gap: 4 }}>
                {grantable.map((r) => (
                  <label key={r.id} className="check">
                    <input
                      type="checkbox"
                      checked={extra.includes(r.id)}
                      onChange={(e) => setExtra(e.target.checked ? [...extra, r.id] : extra.filter((x) => x !== r.id))}
                    />
                    <span>{r.displayName || r.id}</span>
                  </label>
                ))}
              </div>
            </Field>
          )}
          <div className="row end">
            <button className="btn primary" disabled={make.busy}>
              {make.busy && <Spinner />}
              Make link
            </button>
          </div>
        </form>
      </Panel>
      {g.mail && (
        <Panel title="Invite by email" id="group-invite-email" desc="We email a link that lets one person join, for a week. It joins whoever signs in with it, and they can make an account here first if they need one.">
          {mailed && <Notice kind="ok">Sent to {mailed}.</Notice>}
          <ErrorNotice error={send.error} />
          <form
            onSubmit={(e) => {
              e.preventDefault()
              setMailed(undefined)
              void send.run()
            }}
            className="stack"
          >
            <Field label="Email">
              <input type="email" value={email} onChange={(e) => setEmail(e.target.value)} placeholder="friend@example.com" required />
            </Field>
            <Field label="Message" hint="Optional, in the email.">
              <textarea rows={2} value={message} onChange={(e) => setMessage(e.target.value)} maxLength={1000} />
            </Field>
            <div className="row end">
              <button className="btn primary" disabled={send.busy}>
                {send.busy && <Spinner />}
                Send invite
              </button>
            </div>
          </form>
        </Panel>
      )}
    </>
  )
}

/** The email notices the member's roles get here, each on or off. */
function Notices({ g }: { g: Group }) {
  const [on, setOn] = useState(g.notices ?? {})
  const set = useAction(async (kind: NoticeKind, value: boolean) => {
    const r = await acall('vlpds.groups.setNotices', { body: { group: g.did, [kind]: value } })
    setOn(r.notices)
  })
  return (
    <Panel title="Email notices" id="group-notices" desc="At most one email an hour of each kind, to your confirmed address.">
      <ErrorNotice error={set.error} />
      <div className="stack" style={{ gap: 8 }}>
        {NOTICE_KINDS.filter((n) => n.kind in on).map((n) => (
          <label key={n.kind} className="check">
            <input type="checkbox" checked={!!on[n.kind]} disabled={set.busy} onChange={(e) => void set.run(n.kind, e.target.checked)} />
            <span>
              {n.label}
              <span className="small muted" style={{ display: 'block' }}>
                {n.hint}
              </span>
            </span>
          </label>
        ))}
      </div>
    </Panel>
  )
}

/** What the group's moderators decided about the signed-in account and its records, with appeals. */
function SelfHistory({ g }: { g: Group }) {
  const h = useLoad<{ events: ModEvent[] }>(() => acall('vlpds.groups.querySelfHistory', { params: { group: g.did, limit: 50 } }), [g.did])
  const [subject, setSubject] = useState<string>()
  const [note, setNote] = useState('')
  const [sent, setSent] = useState(false)
  const appeal = useAction(async () => {
    await acall('vlpds.groups.submitAppeal', { body: { group: g.did, subject, note: note.trim() || undefined } })
    setSubject(undefined)
    setNote('')
    setSent(true)
    h.reload()
  })
  const events = h.data?.events ?? []
  // nothing to say: no panel (a group that can't be asked shows its error)
  if (!h.error && events.length === 0) return null
  const subjects = appealable(events)
  return (
    <Panel title="Moderation about you" id="group-self-history" desc="What the group's moderators decided about your account and your posts in it. Who decided isn't shown.">
      <ErrorNotice error={h.error} />
      {sent && <Notice kind="ok">Your appeal is in. The group's moderators will see it.</Notice>}
      {events.length > 0 && (
        <ul className="plain stack">
          {events.map((e) => (
            <li key={e.eventId}>
              <b>{eventText(e)}</b>
              <span className="small muted">
                {' '}
                · {e.subject.startsWith('did:') ? 'your account' : 'your record'} · {fmtTime(e.createdAt)}
              </span>
              {!e.subject.startsWith('did:') && <div className="mono small muted break">{e.subject}</div>}
            </li>
          ))}
        </ul>
      )}
      {subjects.length > 0 && (
        <div className="row end" style={{ marginTop: 10 }}>
          <button type="button" className="btn" onClick={() => setSubject(subjects[0])}>
            Appeal
          </button>
        </div>
      )}
      <Confirm open={!!subject} title="Appeal a decision" action="Send appeal" busy={appeal.busy} onConfirm={() => appeal.run()} onClose={() => setSubject(undefined)}>
        <ErrorNotice error={appeal.error} />
        {subjects.length > 1 && (
          <Field label="About">
            <select value={subject} onChange={(e) => setSubject(e.target.value)}>
              {subjects.map((s) => (
                <option key={s} value={s}>
                  {s.startsWith('did:') ? 'Your account' : s}
                </option>
              ))}
            </select>
          </Field>
        )}
        <Field label="Why it should be looked at again" hint="Optional. The moderators see it.">
          <textarea rows={3} value={note} onChange={(e) => setNote(e.target.value)} maxLength={2000} />
        </Field>
      </Confirm>
    </Panel>
  )
}

/** The group's moderation queue, for members whose roles work it: subjects, their history, and resolving, notes and tags. */
function ModerationQueue({ g }: { g: Group }) {
  const [status, setStatus] = useState<'open' | 'resolved' | ''>('open')
  const q = useLoad<{ subjects: ModSubject[]; cursor?: string }>(
    () => acall('vlpds.groups.querySubjects', { params: { group: g.did, status: status || undefined, limit: 50 } }),
    [g.did, status],
  )
  const [picked, setPicked] = useState<ModSubject>()
  const subjects = q.data?.subjects ?? []
  return (
    <Panel
      title="Moderation queue"
      id="group-moderation"
      flush={subjects.length > 0}
      desc="Accounts and records reported in the group, and what was done about them."
      actions={
        <select value={status} onChange={(e) => setStatus(e.target.value as typeof status)} aria-label="Show">
          <option value="open">Open</option>
          <option value="resolved">Resolved</option>
          <option value="">All</option>
        </select>
      }
    >
      <ErrorNotice error={q.error} />
      {q.loading && !q.data ? (
        <Loading />
      ) : subjects.length === 0 ? (
        <Empty title={status === 'open' ? 'Nothing open' : 'Nothing here'}>{status === 'open' ? 'No reports are waiting.' : undefined}</Empty>
      ) : (
        <div className="table-wrap">
          <table className="data">
            <thead>
              <tr>
                <th>Subject</th>
                <th className="hide-sm">Reports</th>
                <th className="hide-sm">Updated</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {subjects.map((s) => (
                <tr key={s.subject}>
                  <td className="break">
                    <b>{subjectLabel(s)}</b>
                    <div className="small muted">
                      {s.status}
                      {s.tags.length > 0 && ` · ${s.tags.join(', ')}`}
                    </div>
                  </td>
                  <td className="hide-sm num">{s.reportCount}</td>
                  <td className="hide-sm nowrap">{fmtTime(s.updatedAt)}</td>
                  <td className="num">
                    <button type="button" className="btn sm" onClick={() => setPicked(s)}>
                      Open
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {picked && (
        <SubjectDetail
          g={g}
          s={picked}
          onDone={(changed) => {
            setPicked(undefined)
            if (changed) q.reload()
          }}
        />
      )}
    </Panel>
  )
}

function SubjectDetail({ g, s, onDone }: { g: Group; s: ModSubject; onDone: (changed: boolean) => void }) {
  const h = useLoad<{ events: ModEvent[] }>(() => acall('vlpds.groups.querySubjectHistory', { params: { group: g.did, subject: s.subject, limit: 50 } }), [g.did, s.subject])
  const [note, setNote] = useState('')
  const [tags, setTags] = useState(s.tags.join(', '))
  const parsed = parseTags(tags)
  const update = useAction(async (next?: 'open' | 'resolved') => {
    const add = parsed.tags.filter((t) => !s.tags.includes(t))
    const remove = s.tags.filter((t) => !parsed.tags.includes(t))
    await acall('vlpds.groups.updateSubject', {
      body: {
        group: g.did,
        subject: s.subject,
        cid: s.cid,
        status: next,
        note: note.trim() || undefined,
        addTags: add.length ? add : undefined,
        removeTags: remove.length ? remove : undefined,
      },
    })
    onDone(true)
  })
  const flip = s.status === 'open' ? 'resolved' : 'open'
  return (
    <Confirm
      open
      title={subjectLabel(s)}
      action={s.status === 'open' ? 'Resolve' : 'Reopen'}
      busy={update.busy}
      onConfirm={() => update.run(flip)}
      onClose={() => onDone(false)}
    >
      <ErrorNotice error={update.error || h.error} />
      {!s.subject.startsWith('did:') && <div className="mono small muted break">{s.subject}</div>}
      {h.loading && !h.data ? (
        <Loading />
      ) : (
        <ul className="plain stack" style={{ maxHeight: 240, overflow: 'auto' }}>
          {(h.data?.events ?? []).map((e) => (
            <li key={e.eventId}>
              {eventText(e)}
              <span className="small muted">
                {' '}
                · {e.createdByHandle ? `@${e.createdByHandle}` : e.createdBy ? short(e.createdBy, 12) : ''} · {fmtTime(e.createdAt)}
              </span>
            </li>
          ))}
        </ul>
      )}
      <Field label="Note" hint="For the moderators only; the subject never sees it.">
        <textarea rows={2} value={note} onChange={(e) => setNote(e.target.value)} maxLength={2000} />
      </Field>
      <Field label="Tags" hint={parsed.bad.length ? `Not a tag (lowercase letters and dashes): ${parsed.bad.join(', ')}` : 'Lowercase letters and dashes, comma separated.'}>
        <input type="text" value={tags} onChange={(e) => setTags(e.target.value)} autoCapitalize="none" spellCheck={false} />
      </Field>
      <div className="row end">
        <button type="button" className="btn" disabled={update.busy || parsed.bad.length > 0} onClick={() => update.run(undefined)}>
          Save note and tags
        </button>
      </div>
    </Confirm>
  )
}

/** The group's moderation history as a file, for members who work the queue. */
function ModerationExport({ g }: { g: Group }) {
  const dl = useAction(async () => {
    const r: Response = await acall('vlpds.groups.exportModeration', { params: { group: g.did }, raw: true })
    saveBlob(await r.blob(), `moderation-${g.handle}.jsonl`)
  })
  return (
    <Panel title="Moderation history" id="group-moderation-export" desc="Every report, appeal, status change, note, tag, label and ejection, oldest first, one JSON object a line.">
      <ErrorNotice error={dl.error} />
      <div className="row end">
        <button type="button" className="btn" disabled={dl.busy} onClick={() => dl.run()}>
          {dl.busy && <Spinner />}
          Download
        </button>
      </div>
    </Panel>
  )
}

function Roles({ g, reload }: { g: Group; reload: () => void }) {
  const roles = g.roles ?? []
  const sets = g.permissionSets ?? []
  const [editing, setEditing] = useState<Role | 'new'>()
  return (
    <Panel
      title="Roles"
      desc="What each role lets its members do as the group. Permissions inside one space are that space's own settings."
      flush
      id="group-roles"
      actions={
        g.can.roles &&
        !editing && (
          <button type="button" className="btn sm" onClick={() => setEditing('new')}>
            New role
          </button>
        )
      }
    >
      {editing && (
        <div className="panel-foot">
          <RoleEditor
            g={g}
            role={editing === 'new' ? undefined : editing}
            sets={sets}
            onDone={(changed) => {
              setEditing(undefined)
              if (changed) reload()
            }}
          />
        </div>
      )}
      <div className="table-wrap">
        <table className="data">
          <thead>
            <tr>
              <th>Role</th>
              <th>Permissions</th>
              <th className="hide-sm">Can assign</th>
              {g.can.roles && (
                <th>
                  <span className="sr-only">Edit</span>
                </th>
              )}
            </tr>
          </thead>
          <tbody>
            {roles.map((r) => (
              <tr key={r.id}>
                <td className="break">
                  <b>{r.displayName || r.id}</b> {r.admin && <span className="pill accent">admin</span>} {r.default && <span className="pill">default</span>}
                  <div className="mono small muted">{r.id}</div>
                  {r.description && <div className="small muted">{r.description}</div>}
                </td>
                <td>
                  {r.permissions.length === 0 ? (
                    <span className="muted">none</span>
                  ) : (
                    <span className="row" style={{ gap: 4, flexWrap: 'wrap' }}>
                      {r.permissions.map((p) => (
                        <span key={p} className="pill scope" title={p}>
                          {permissionLabel(p, sets)}
                        </span>
                      ))}
                    </span>
                  )}
                </td>
                <td className="hide-sm">{r.canAssign.includes('*') ? 'every role' : r.canAssign.length ? r.canAssign.map((id) => roleName(roles, id)).join(', ') : '—'}</td>
                {g.can.roles && (
                  <td className="num">
                    <button type="button" className="btn sm" disabled={!!editing} onClick={() => setEditing(r)}>
                      Edit
                    </button>
                  </td>
                )}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </Panel>
  )
}

function RoleEditor({ g, role, sets, onDone }: { g: Group; role?: Role; sets: PermissionSet[]; onDone: (changed: boolean) => void }) {
  const split = splitPermissions(role?.permissions ?? [], sets)
  const [id, setId] = useState(role?.id ?? '')
  const [name, setName] = useState(role?.displayName ?? '')
  const [desc, setDesc] = useState(role?.description ?? '')
  const [isDefault, setDefault] = useState(role?.default ?? false)
  const [picked, setPicked] = useState<string[]>(split.picked)
  const [other, setOther] = useState<string[]>(split.other)
  const [canAssign, setCanAssign] = useState<string[]>(role?.canAssign ?? [])
  const [deleting, setDeleting] = useState(false)
  const save = useAction(async () => {
    await acall('vlpds.groups.putRole', {
      body: { group: g.did, id, displayName: name.trim() || undefined, description: desc.trim() || undefined, default: isDefault, permissions: [...picked, ...other], canAssign },
    })
    onDone(true)
  })
  const del = useAction(async () => {
    await acall('vlpds.groups.deleteRole', { body: { group: g.did, id } })
    setDeleting(false)
    onDone(true)
  })
  const flip = (list: string[], set: (v: string[]) => void, v: string, on: boolean) => set(on ? [...list, v] : list.filter((x) => x !== v))
  const idOk = validRoleId(id) && (role || !(g.roles ?? []).some((r) => r.id === id))
  const every = canAssign.includes('*')
  return (
    <form
      className="stack"
      onSubmit={(e) => {
        e.preventDefault()
        void save.run()
      }}
    >
      <h3 className="sub-h">{role ? `Edit ${role.displayName || role.id}` : 'New role'}</h3>
      <ErrorNotice error={save.error || del.error} />
      {!role && (
        <Field label="Role ID" hint="3 to 64 lowercase letters or dashes, e.g. moderator. It can't change later.">
          <input type="text" className="mono" value={id} onChange={(e) => setId(e.target.value.toLowerCase())} autoCapitalize="none" spellCheck={false} required aria-invalid={(id !== '' && !idOk) || undefined} />
        </Field>
      )}
      <Field label="Display name">
        <input type="text" value={name} onChange={(e) => setName(e.target.value)} maxLength={64} />
      </Field>
      <Field label="Description">
        <textarea rows={2} value={desc} onChange={(e) => setDesc(e.target.value)} />
      </Field>
      <fieldset className="stack" style={{ border: 0, padding: 0, margin: 0 }}>
        <legend className="label">Permissions</legend>
        {sets.map((s) => (
          <label key={s.id} className="check">
            <input type="checkbox" checked={picked.includes(s.id)} onChange={(e) => flip(picked, setPicked, s.id, e.target.checked)} />
            <span>
              {s.title}
              <span className="small muted" style={{ display: 'block' }}>
                {s.detail}
              </span>
            </span>
          </label>
        ))}
        {other.length > 0 && (
          <div>
            <span className="small muted">Other permissions (kept unless you untick them):</span>
            {split.other.map((p) => (
              <label key={p} className="check" style={{ marginBottom: 4 }}>
                <input type="checkbox" checked={other.includes(p)} onChange={(e) => flip(other, setOther, p, e.target.checked)} />
                <span className="mono small break">{p}</span>
              </label>
            ))}
          </div>
        )}
      </fieldset>
      <fieldset className="stack" style={{ border: 0, padding: 0, margin: 0 }}>
        <legend className="label">Can assign</legend>
        <label className="check">
          <input type="checkbox" checked={every} onChange={(e) => setCanAssign(e.target.checked ? ['*'] : [])} />
          <span>Every role</span>
        </label>
        {!every &&
          (g.roles ?? []).map((r) => (
            <label key={r.id} className="check">
              <input type="checkbox" checked={canAssign.includes(r.id)} onChange={(e) => flip(canAssign, setCanAssign, r.id, e.target.checked)} />
              <span>
                {r.displayName || r.id} <span className="mono small muted">{r.id}</span>
              </span>
            </label>
          ))}
      </fieldset>
      <label className="check">
        <input type="checkbox" checked={isDefault} onChange={(e) => setDefault(e.target.checked)} />
        <span>
          Given to new members
          <span className="small muted" style={{ display: 'block' }}>
            People who join, or whose request is approved, get this role.
          </span>
        </span>
      </label>
      <p className="small muted">You can only give a role permissions your own roles hold, and only change roles your roles can assign.</p>
      <div className="row between">
        {role ? (
          <button type="button" className="btn danger" onClick={() => setDeleting(true)}>
            Delete role
          </button>
        ) : (
          <span />
        )}
        <span className="row">
          <button type="button" className="btn quiet" onClick={() => onDone(false)}>
            Cancel
          </button>
          <button className="btn primary" disabled={save.busy || !idOk}>
            {save.busy && <Spinner />}
            {role ? 'Save role' : 'Create role'}
          </button>
        </span>
      </div>
      <Confirm open={deleting} title="Delete this role?" action="Delete role" danger busy={del.busy} onConfirm={() => del.run()} onClose={() => setDeleting(false)}>
        <ErrorNotice error={del.error} />
        Members who hold <b>{role?.displayName || id}</b> lose what it lets them do. Their memberships still name it until someone changes their roles.
      </Confirm>
    </form>
  )
}

function Settings({ g, reload }: { g: Group; reload: () => void }) {
  const [name, setName] = useState(g.displayName ?? '')
  const [desc, setDesc] = useState(g.description ?? '')
  const [policy, setPolicy] = useState<JoinPolicy>(g.joinPolicy ?? 'approval')
  const [saved, setSaved] = useState(false)
  const save = useAction(async () => {
    await acall('vlpds.groups.updateGroup', {
      body: {
        group: g.did,
        ...(g.can.about ? { displayName: name.trim(), description: desc.trim() } : {}),
        ...(g.can.config ? { joinPolicy: policy } : {}),
      },
    })
    setSaved(true)
    reload()
  })
  return (
    <Panel title="About and joining" id="group-settings">
      {saved && <Notice kind="ok">Saved.</Notice>}
      <ErrorNotice error={save.error} />
      <form
        className="stack"
        onSubmit={(e) => {
          e.preventDefault()
          setSaved(false)
          void save.run()
        }}
      >
        {g.can.about && (
          <>
            <Field label="Display name">
              <input type="text" value={name} onChange={(e) => setName(e.target.value)} maxLength={64} required />
            </Field>
            <Field label="Description">
              <textarea rows={3} value={desc} onChange={(e) => setDesc(e.target.value)} />
            </Field>
          </>
        )}
        {g.can.config && (
          <Field label="Joining" hint={JOIN_POLICIES.find((p) => p.value === policy)?.hint}>
            <select value={policy} onChange={(e) => setPolicy(e.target.value as JoinPolicy)}>
              {JOIN_POLICIES.map((p) => (
                <option key={p.value} value={p.value}>
                  {p.label}
                </option>
              ))}
            </select>
          </Field>
        )}
        <div className="row end">
          <button className="btn primary" disabled={save.busy}>
            {save.busy && <Spinner />}
            Save
          </button>
        </div>
      </form>
    </Panel>
  )
}
