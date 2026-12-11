// A secp256k1 key pair for a PLC rotation key, made in the browser: the
// private key is 32 bytes from crypto.getRandomValues, the public key one
// scalar multiplication. Only key generation (no signing), so plain affine
// arithmetic on BigInt is enough. Checked against @noble/curves in
// ui/test/rkKeygen.test.ts.
var RK = (function () {
  var P = 2n ** 256n - 2n ** 32n - 977n
  var N = BigInt('0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141')
  var G = {
    x: BigInt('0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798'),
    y: BigInt('0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8'),
  }
  function mod(a) {
    var r = a % P
    return r < 0n ? r + P : r
  }
  function pow(b, e) {
    var r = 1n
    b = mod(b)
    while (e > 0n) {
      if (e & 1n) r = (r * b) % P
      b = (b * b) % P
      e >>= 1n
    }
    return r
  }
  function inv(a) {
    return pow(a, P - 2n)
  }
  function add(a, b) {
    if (!a) return b
    if (!b) return a
    var l
    if (a.x === b.x) {
      if (mod(a.y + b.y) === 0n) return null
      l = mod(3n * a.x * a.x * inv(2n * a.y))
    } else {
      l = mod((b.y - a.y) * inv(b.x - a.x))
    }
    var x = mod(l * l - a.x - b.x)
    return { x: x, y: mod(l * (a.x - x) - a.y) }
  }
  function mul(k) {
    var r = null,
      a = G
    while (k > 0n) {
      if (k & 1n) r = add(r, a)
      a = add(a, a)
      k >>= 1n
    }
    return r
  }
  function hex(bytes) {
    var s = ''
    for (var i = 0; i < bytes.length; i++) s += (bytes[i] < 16 ? '0' : '') + bytes[i].toString(16)
    return s
  }
  function be32(v) {
    var out = new Uint8Array(32)
    for (var i = 31; i >= 0; i--) {
      out[i] = Number(v & 0xffn)
      v >>= 8n
    }
    return out
  }
  var B58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'
  function b58(bytes) {
    var v = BigInt('0x' + (hex(bytes) || '0')),
      s = ''
    while (v > 0n) {
      s = B58[Number(v % 58n)] + s
      v /= 58n
    }
    for (var i = 0; i < bytes.length && bytes[i] === 0; i++) s = '1' + s
    return s
  }
  function cat(prefix, body) {
    var out = new Uint8Array(prefix.length + body.length)
    out.set(prefix)
    out.set(body, prefix.length)
    return out
  }
  // sk: 32 bytes, 0 < sk < n
  function fromSecret(sk) {
    var k = BigInt('0x' + hex(sk))
    if (k === 0n || k >= N) return null
    var pt = mul(k)
    var pub = cat([pt.y & 1n ? 3 : 2], be32(pt.x))
    return {
      didKey: 'did:key:z' + b58(cat([0xe7, 0x01], pub)),
      // the multikey form (secp256k1-priv, 0x1301) that PDS MOOver and
      // @atcute/crypto read; hex too, for goat and older tools
      privateMultikey: 'z' + b58(cat([0x81, 0x26], sk)),
      privateHex: hex(sk),
    }
  }
  function generate() {
    for (;;) {
      var sk = new Uint8Array(32)
      crypto.getRandomValues(sk)
      var k = fromSecret(sk)
      sk.fill(0)
      if (k) return k
    }
  }
  return { fromSecret: fromSecret, generate: generate }
})();
