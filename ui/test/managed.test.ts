import { test } from 'node:test'
import assert from 'node:assert/strict'
import { accessLabel, appHost, entryLabel, isClientId, parseEntry } from '../src/lib/managed.ts'

test('blocked entries read as what they stop', () => {
  assert.equal(entryLabel('rpc:chat.bsky.*'), 'Bluesky direct messages')
  assert.equal(entryLabel('com.example.save'), 'Records of type com.example.save')
  assert.equal(entryLabel('rpc:com.example.*'), 'Calls to com.example.*')
})

test('entries are checked before they are sent', () => {
  for (const ok of ['app.bsky.feed.post', ' app.bsky.feed.* ', 'rpc:chat.bsky.*', 'a-b.example.thing'])
    assert.deepEqual(parseEntry(ok), { entry: ok.trim() })
  for (const bad of ['', '*', 'com.*', 'posts', 'app.bsky.feed.', 'app..post', 'rpc:', 'app.bsky feed.post']) assert.ok('error' in parseEntry(bad), bad)
})

test('an app is named by its host', () => {
  assert.equal(appHost('https://game.example/oauth/client-metadata.json'), 'game.example')
  assert.equal(appHost('nonsense'), 'nonsense')
})

test('access in words', () => {
  const blocked = ['app.bsky.feed.post']
  assert.equal(accessLabel({ access: 'full', allow: [] }, blocked), 'Full access')
  assert.equal(accessLabel({ access: 'limited', allow: [] }, blocked), 'The blocked list applies')
  assert.equal(accessLabel({ access: 'limited', allow: ['app.bsky.feed.post', 'com.example.gone'] }, blocked), 'Also allowed: Bluesky posts and replies')
})

test('a client ID is told from a name to search for', () => {
  assert.ok(isClientId(' https://game.example/client-metadata.json'))
  for (const name of ['Bird Game', 'game.example', 'https', '']) assert.ok(!isClientId(name), name)
})
