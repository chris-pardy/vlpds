import { test } from 'node:test'
import assert from 'node:assert/strict'
import {
  appealable,
  appPasswordAccess,
  assigns,
  elsewhereOutcome,
  elsewhereUrl,
  eventText,
  expiryIn,
  inviteKey,
  joinPath,
  joinPolicyLabel,
  leavePath,
  linkStateLabel,
  parseTags,
  permissionLabel,
  reasonLabel,
  remoteStatusLabel,
  roleName,
  safeNext,
  sessionApp,
  splitPermissions,
  subjectLabel,
  usesLabel,
  validRoleId,
  who,
  type ModEvent,
} from '../src/lib/groups.ts'

const SETS = [
  { id: 'include:org.atgrp.authManageMembers', title: 'Group members', detail: 'Manage members.' },
  { id: 'include:org.atgrp.authModerate', title: 'Group moderation', detail: 'Moderate.' },
]

test('role IDs are 3 to 64 lowercase letters or dashes', () => {
  for (const ok of ['mod', 'event-host', 'a'.repeat(64)]) assert.ok(validRoleId(ok), ok)
  for (const bad of ['', 'ab', 'Mod', 'mod1', 'mod_s', 'a'.repeat(65)]) assert.ok(!validRoleId(bad), bad)
})

test('assigning follows canAssign, with * for every role', () => {
  assert.ok(assigns(['*'], 'admin'))
  assert.ok(assigns(['member'], 'member'))
  assert.ok(!assigns(['member'], 'admin'))
  assert.ok(!assigns([], 'member'))
})

test('a role editor keeps the permissions outside the picker', () => {
  const perms = ['include:org.atgrp.authModerate', 'repo:*', 'space:*?collection=*']
  assert.deepEqual(splitPermissions(perms, SETS), { picked: ['include:org.atgrp.authModerate'], other: ['repo:*', 'space:*?collection=*'] })
  assert.equal(permissionLabel('include:org.atgrp.authManageMembers', SETS), 'Group members')
  assert.equal(permissionLabel('repo:*', SETS), 'repo:*')
})

test('names read as people see them', () => {
  const roles = [{ id: 'admin', displayName: 'Admin', default: false, permissions: [], canAssign: ['*'], admin: true }]
  assert.equal(roleName(roles, 'admin'), 'Admin')
  assert.equal(roleName(roles, 'gone'), 'gone')
  assert.equal(joinPolicyLabel('invite'), 'Invite only')
  assert.equal(who({ did: 'did:plc:a', handle: 'a.test' }), '@a.test')
  assert.equal(who({ member: 'did:plc:b' }), 'did:plc:b')
  assert.equal(inviteKey('at:space/did:plc:b/org.atgrp.inbox/self/did:plc:g/org.atgrp.invite/3jzf'), '3jzf')
})

test('invites expire a number of days out, or never', () => {
  assert.equal(expiryIn(0), undefined)
  assert.equal(expiryIn(1, Date.UTC(2026, 0, 1)), '2026-01-02T00:00:00.000Z')
})

test('the apps signed in as the group read as what they are', () => {
  const base = { id: 'oauth:1', member: 'did:plc:a' }
  assert.equal(sessionApp({ ...base, kind: 'oauth', clientId: 'https://app.example.com/client-metadata.json' }), 'app.example.com')
  assert.equal(sessionApp({ ...base, kind: 'oauth', clientId: 'http://localhost?scope=atproto' }), 'An app on this device')
  assert.equal(sessionApp({ ...base, kind: 'oauth', clientId: 'not a url' }), 'not a url')
  assert.equal(sessionApp({ ...base, id: 'legacy:1', kind: 'appPassword', appPassword: 'bot' }), 'App password “bot”')
})

test("a group app password is the member's roles, narrowed by its scopes", () => {
  assert.equal(appPasswordAccess({ privileged: false }), 'As far as the roles go')
  assert.equal(appPasswordAccess({ privileged: true, scopes: 'atproto repo:app.bsky.feed.like' }), 'Only 1 permission, within the roles, with DMs')
  assert.equal(appPasswordAccess({ privileged: false, scopes: 'atproto repo:a blob:*' }), 'Only 2 permissions, within the roles')
})

test('join links read as people see them', () => {
  assert.equal(usesLabel({ uses: 0, maxUses: null }), 'used 0 times')
  assert.equal(usesLabel({ uses: 1 }), 'used once')
  assert.equal(usesLabel({ uses: 1, maxUses: 1 }), '1 of 1 used')
  assert.equal(linkStateLabel('usedUp'), 'used up')
  assert.equal(linkStateLabel('notFound'), 'no longer works')
  assert.equal(joinPath('did:plc:g', 'abcd-efgh-ijkl-mnop'), '/groups/join/did%3Aplc%3Ag/abcd-efgh-ijkl-mnop')
})

test('after signing up from a join page, back to it and nowhere else', () => {
  assert.equal(safeNext('/groups/join/did%3Aplc%3Ag/abcd'), '/groups/join/did%3Aplc%3Ag/abcd')
  assert.equal(safeNext('/account/groups'), '/account/groups')
  assert.equal(safeNext('/account'), '/account')
  for (const bad of [null, undefined, '', 'https://evil.example', '//evil.example/groups/join/x', '/\\evil.example', '/admin', 'groups/join/x', '/accounts'])
    assert.equal(safeNext(bad), undefined, String(bad))
})

test('a group elsewhere says where you stand with it', () => {
  assert.equal(remoteStatusLabel({ status: 'member' }), undefined)
  assert.equal(remoteStatusLabel({}), undefined)
  assert.equal(remoteStatusLabel({ status: 'pending' }), 'Asked to join')
  assert.equal(remoteStatusLabel({ status: 'former' }), 'No longer a member')
  assert.equal(remoteStatusLabel({ status: 'unknown', unreachable: true }), "Its server can't be reached right now")
})

const ev = (subject: string, $type: string, rest: Record<string, unknown> = {}): ModEvent => ({
  eventId: `e-${$type}`,
  createdAt: '2026-11-01T00:00:00.000Z',
  subject,
  event: { $type: `org.atgrp.mod.defs#${$type}`, ...rest },
})

test('moderation events read as what happened', () => {
  assert.equal(eventText(ev('did:plc:a', 'reportEvent', { reasonType: 'org.atgrp.mod.defs#reasonSpam', reason: 'ads' })), 'Reported: spam (“ads”)')
  assert.equal(eventText(ev('did:plc:a', 'reportEvent', { reasonType: 'org.atgrp.mod.defs#reasonFuture' })), 'Reported: future')
  assert.equal(eventText(ev('did:plc:a', 'appealEvent', { note: 'it was a joke' })), 'Appealed: “it was a joke”')
  assert.equal(eventText(ev('did:plc:a', 'statusEvent', { status: 'resolved' })), 'Resolved')
  assert.equal(eventText(ev('did:plc:a', 'statusEvent', { status: 'open', note: 'look again' })), 'Opened, noting “look again”')
  assert.equal(eventText(ev('did:plc:a', 'tagEvent', { add: ['spam', 'bot'], remove: ['new'] })), 'Tagged spam, bot; untagged new')
  assert.equal(eventText(ev('did:plc:a', 'labelEvent', { val: 'hide' })), 'Labeled “hide”')
  assert.equal(eventText(ev('did:plc:a', 'labelEvent', { val: 'hide', deleted: true })), 'Label taken off “hide”')
  assert.equal(eventText(ev('did:plc:a', 'ejectEvent')), 'Removed from the group')
  assert.equal(reasonLabel(undefined), 'no reason given')
})

test('what a member may appeal: each subject decided on, once', () => {
  const post = 'at://did:plc:a/app.bsky.feed.post/3k'
  const events = [ev(post, 'labelEvent', { val: 'hide' }), ev('did:plc:a', 'appealEvent'), ev('did:plc:a', 'ejectEvent'), ev(post, 'statusEvent', { status: 'resolved' })]
  assert.deepEqual(appealable(events), [post, 'did:plc:a'])
  assert.deepEqual(appealable([ev('did:plc:a', 'reportEvent')]), [])
})

test('the moderation queue names its subjects and takes tags as typed', () => {
  assert.equal(subjectLabel({ subject: 'did:plc:a', handle: 'a.test' }), '@a.test')
  assert.equal(subjectLabel({ subject: 'did:plc:a' }), 'did:plc:a')
  assert.equal(subjectLabel({ subject: 'at://did:plc:a/app.bsky.feed.post/3k', handle: 'a.test' }), 'A post by @a.test')
  assert.equal(subjectLabel({ subject: 'at://did:plc:a/org.example.thing/3k' }), 'A record by did:plc:a')
  assert.deepEqual(parseTags('spam, bot  spam'), { tags: ['spam', 'bot'], bad: [] })
  assert.deepEqual(parseTags('Spam,ok-tag,x1'), { tags: ['ok-tag'], bad: ['Spam', 'x1'] })
})

test('joining and leaving from another server', () => {
  assert.equal(leavePath('did:plc:g'), '/groups/leave/did%3Aplc%3Ag')
  assert.equal(
    elsewhereUrl(' @alice.bsky.social ', { purpose: 'join', group: 'did:plc:g', code: 'abcd-efgh-ijkl-mnop' }),
    '/oauth/owner/start?identifier=alice.bsky.social&purpose=join&group=did%3Aplc%3Ag&code=abcd-efgh-ijkl-mnop',
  )
  assert.equal(elsewhereUrl('did:plc:a', { purpose: 'leave', group: 'did:plc:g' }), '/oauth/owner/start?identifier=did%3Aplc%3Aa&purpose=leave&group=did%3Aplc%3Ag')
  const o = (s: string) => elsewhereOutcome(new URLSearchParams(s))
  assert.equal(o(''), undefined)
  assert.deepEqual(o('joined=1'), { kind: 'ok', text: "You're in.", unconfirmed: false })
  assert.equal(o('joined=1&unconfirmed=1')?.unconfirmed, true)
  assert.equal(o('left=1')?.kind, 'ok')
  assert.equal(o('left=1&kept=1')?.kind, 'warn')
  assert.equal(o('error=JoinLinkUsedUp')?.text, 'This link has already let in as many people as it may.')
  assert.equal(o('error=Cancelled')?.kind, 'err')
  for (const e of ['ServerUnreachable', 'SignInRefused', 'SignInFailed']) assert.doesNotMatch(o(`error=${e}`)!.text, new RegExp(e))
  assert.match(o('error=Whatever')!.text, /Whatever/)
})
