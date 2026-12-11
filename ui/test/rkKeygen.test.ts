import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import { secp256k1 } from '@noble/curves/secp256k1.js'
import { checkDidKey, didKeyOf } from '../src/lib/didkey.ts'

// The OAuth recovery key step's hand-written key math (src/oauth/rk_keygen.js),
// which runs inline on that page with no libraries.
type Made = { didKey: string; privateMultikey: string; privateHex: string }
const RK = new Function(`${readFileSync(new URL('../../src/oauth/rk_keygen.js', import.meta.url), 'utf8')}; return RK`)() as {
  fromSecret(sk: Uint8Array): Made | null
  generate(): Made
}

const hex = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('')
/** Base58btc, the plain way round. */
function unb58(s: string): string {
  let n = 0n
  for (const c of s) n = n * 58n + BigInt('123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'.indexOf(c))
  return n.toString(16)
}
const N = BigInt('0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141')
const be32 = (v: bigint) => Uint8Array.from({ length: 32 }, (_, i) => Number((v >> BigInt(8 * (31 - i))) & 0xffn))

test('the inline key math matches @noble/curves', () => {
  const secrets = [be32(1n), be32(2n), be32(N - 1n), be32(0xdeadbeefn), ...Array.from({ length: 40 }, () => secp256k1.utils.randomSecretKey())]
  for (const sk of secrets) {
    const made = RK.fromSecret(sk)
    assert.ok(made)
    assert.equal(made.didKey, didKeyOf(secp256k1.getPublicKey(sk, true)), hex(sk))
    // a multikey of secp256k1-priv (varint 0x1301: 0x81 0x26), then the 32 bytes
    assert.equal(made.privateMultikey[0], 'z')
    assert.equal(unb58(made.privateMultikey.slice(1)), `8126${hex(sk)}`)
    assert.equal(made.privateHex, hex(sk))
    assert.deepEqual(checkDidKey(made.didKey), { ok: true, curve: 'secp256k1' })
  }
})

test('out-of-range secrets are refused', () => {
  assert.equal(RK.fromSecret(be32(0n)), null)
  assert.equal(RK.fromSecret(be32(N)), null)
})

test('generate gives a usable key each time', () => {
  const a = RK.generate()
  const b = RK.generate()
  assert.notEqual(a.privateHex, b.privateHex)
  assert.equal(a.didKey, didKeyOf(secp256k1.getPublicKey(Uint8Array.from(Buffer.from(a.privateHex, 'hex')), true)))
  // a multikey of secp256k1-priv: z + base58(0x81 0x26 + 32 bytes)
  assert.match(a.privateMultikey, /^z[1-9A-HJ-NP-Za-km-z]+$/)
})
