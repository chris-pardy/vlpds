import { test } from 'node:test'
import assert from 'node:assert/strict'
import { appPasswordAccess, assigns, expiryIn, inviteKey, joinPath, joinPolicyLabel, linkStateLabel, permissionLabel, roleName, safeNext, sessionApp, splitPermissions, usesLabel, validRoleId, who } from '../src/lib/groups.ts'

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
