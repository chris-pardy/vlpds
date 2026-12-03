import { test } from 'node:test'
import assert from 'node:assert/strict'
import { assigns, expiryIn, inviteKey, joinPolicyLabel, permissionLabel, roleName, splitPermissions, validRoleId, who } from '../src/lib/groups.ts'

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
