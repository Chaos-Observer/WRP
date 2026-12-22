// Independent deterministic CBOR + Ed25519 verification of route withdrawal fixtures.
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { createPublicKey, verify } from 'node:crypto'
const vectors = JSON.parse(readFileSync(new URL('../../specs/connectivity/route-withdrawal-v1-vectors.json', import.meta.url), 'utf8'))
const profile = 'wrp-route-withdrawal/1'
const route = 'wrp-zero-config/1'
const context = Buffer.from('wrp-route-withdrawal/1 signature')
const text = s => {
  const b = Buffer.from(s)
  assert(b.length < 24)
  return Buffer.concat([Buffer.of(0x60 + b.length), b])
}
function uint(s) {
  assert.equal(typeof s, 'string')
  assert(/^[1-9][0-9]{0,19}$/.test(s))
  const n = BigInt(s)
  assert(n <= 0xffffffffffffffffn)
  if (n < 24n) return Buffer.of(Number(n))
  const bytes = Buffer.alloc(8)
  bytes.writeBigUInt64BE(n)
  const size = n <= 0xffn ? 1 : n <= 0xffffn ? 2 : n <= 0xffffffffn ? 4 : 8
  return Buffer.concat([Buffer.of(24 + Math.log2(size)), bytes.subarray(8 - size)])
}

function signingInput(body) {
  assert.deepEqual(Object.keys(body).sort(), ['node_id', 'profile', 'signature', 'through'])
  assert.equal(body.profile, profile)
  assert.equal(typeof body.node_id, 'string')
  assert(/^[0-9a-f]{64}$/.test(body.node_id))
  return Buffer.concat([context, Buffer.of(0x84), text(profile), text(route), Buffer.of(0x58, 32),
    Buffer.from(body.node_id, 'hex'), uint(body.through)])
}
function check(body) {
  const input = signingInput(body)
  assert.equal(typeof body.signature, 'string')
  assert(/^[0-9a-f]{128}$/.test(body.signature))
  const key = createPublicKey({ format: 'der', type: 'spki',
    key: Buffer.from('302a300506032b6570032100' + body.node_id, 'hex') })
  assert(verify(null, input, key, Buffer.from(body.signature, 'hex')))
  return input.toString('hex')
}

assert.equal(vectors.profile, profile)
assert.deepEqual(vectors.cases.map(v => v.body.through), ['1','24','256','65536','4294967296','18446744073709551615'])
let negative = 0
for (const {body, signing_input} of vectors.cases) {
  assert.equal(check(body), signing_input)
  for (const change of [{profile: route}, {through: '0'}, {through: '01'}, {through: -1}, {through: '9'},
    {through: '18446744073709551616'}, {node_id: '00'.repeat(32)}, {signature: '00'.repeat(64)}, {extra: 1}]) {
    assert.throws(() => check({...body, ...change}))
    negative++
  }
}
console.log(JSON.stringify({profile, passed:true, vectors:vectors.cases.length, negative_checks:negative,
  scope:'CBOR and signature only. Directory policy, delivery and durability require separate trials.'}))
