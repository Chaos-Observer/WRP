// Independent public-vector check using only Node.js standard modules.
// This file contains a tiny CBOR encoder for this fixed test schema and uses
// the established crypto library for Ed25519 verification.
import { readFileSync } from 'node:fs'
import { createHash, createPublicKey, verify } from 'node:crypto'
import assert from 'node:assert/strict'

const fixture = JSON.parse(readFileSync(new URL('../../specs/p2p/peer-advertisement-v1-vector.json', import.meta.url), 'utf8'))
const { announcement, sequence, public_key, signature } = fixture.advertisement
const integer = (major, value) => {
  const n = BigInt(value)
  assert(n >= 0n && n <= 0xffffffffffffffffn)
  const prefix = major << 5
  if (n < 24n) return Buffer.from([prefix | Number(n)])
  if (n <= 0xffn) return Buffer.from([prefix | 24, Number(n)])
  if (n <= 0xffffn) { const b = Buffer.alloc(3); b[0] = prefix | 25; b.writeUInt16BE(Number(n), 1); return b }
  if (n <= 0xffffffffn) { const b = Buffer.alloc(5); b[0] = prefix | 26; b.writeUInt32BE(Number(n), 1); return b }
  const b = Buffer.alloc(9); b[0] = prefix | 27; b.writeBigUInt64BE(n, 1); return b
}
const cbor = value => {
  if (Buffer.isBuffer(value)) return Buffer.concat([integer(2, value.length), value])
  if (typeof value === 'string') { const b = Buffer.from(value, 'utf8'); return Buffer.concat([integer(3, b.length), b]) }
  if (Array.isArray(value)) return Buffer.concat([integer(4, value.length), ...value.map(cbor)])
  return integer(0, value)
}
const transport = { QuicIpv6: 0, QuicIpv4: 1, WebTransport: 2, LocalIpc: 3 }
const bytes = cbor([
  'wrp-peer-advertisement/1', Buffer.from(announcement.node),
  [announcement.protocol.major, announcement.protocol.minor],
  announcement.endpoints.map(endpoint => [transport[endpoint.transport], endpoint.uri]),
  announcement.worlds.map(world => Buffer.from(world)),
  announcement.expires_at_unix, sequence, Buffer.from(public_key),
])
assert.equal(bytes.toString('hex'), fixture.signed_bytes_hex)
assert.equal(Buffer.from(signature).toString('hex'), fixture.signature_hex)
assert.equal(Buffer.from(public_key).toString('hex'), fixture.public_key_hex)
assert.deepEqual(createHash('sha256').update(Buffer.from(public_key)).digest(), Buffer.from(announcement.node))
const spkiPrefix = Buffer.from('302a300506032b6570032100', 'hex')
const key = createPublicKey({ key: Buffer.concat([spkiPrefix, Buffer.from(public_key)]), format: 'der', type: 'spki' })
assert(verify(null, bytes, key, Buffer.from(signature)))
const changed = Buffer.from(bytes); changed[changed.length - 1] ^= 1
assert.equal(verify(null, changed, key, Buffer.from(signature)), false)
process.stdout.write(JSON.stringify({ profile: fixture.profile, checks: ['independent_cbor_bytes', 'node_key_binding', 'ed25519_signature', 'changed_message_rejected'], passed: true }) + '\n')
