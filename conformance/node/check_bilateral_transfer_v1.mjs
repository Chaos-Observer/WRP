// Public conformance data only. Production roots must come from local policy.
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { createHash, createPublicKey, verify } from 'node:crypto'

const fixture = JSON.parse(readFileSync(new URL('../../specs/architecture/bilateral-transfer-v1-candidate-vectors.json', import.meta.url), 'utf8'))
assert.equal(fixture.profile, 'wrp-bilateral-transfer/1-candidate')
const sha256 = bytes => createHash('sha256').update(bytes).digest('hex')

function fixed (s, n = 32) {
  assert.equal(typeof s, 'string')
  assert.match(s, /^[0-9a-f]+$/)
  assert.equal(s.length, 2 * n)
  assert.notEqual(s, '00'.repeat(n))
  return Buffer.from(s, 'hex')
}
function u64 (s) {
  assert.equal(typeof s, 'string')
  assert.match(s, /^(0|[1-9][0-9]{0,19})$/)
  const out = Buffer.alloc(8)
  out.writeBigUInt64BE(BigInt(s))
  return out
}
function domain (d) {
  const keys = [...d.governor_keys].sort()
  assert.equal(keys.length, new Set(keys).size)
  assert(keys.length >= 3 && keys.length <= 16)
  assert(Number.isInteger(d.threshold) && 2 * d.threshold > keys.length && d.threshold <= keys.length)
  assert.equal(d.governance, sha256(Buffer.concat([
    Buffer.from('wrp-managed-governors/1-candidate\0'), Buffer.of(d.threshold, keys.length),
    ...keys.map(k => fixed(k))
  ])))
  assert(BigInt(d.epoch) > 0n)
  return [fixed(d.id), u64(d.epoch), fixed(d.configuration), fixed(d.governance), fixed(d.rules), fixed(d.attestor)]
}

function check (v) {
  assert.notEqual(v.source.id, v.target.id)
  assert(BigInt(v.generation) < 18446744073709551615n)
  const duration = BigInt(v.expires) - BigInt(v.not_before)
  assert(BigInt(v.not_before) > 0n && duration > 0n && duration <= 3600n)
  const body = Buffer.concat([
    Buffer.from('wrp-bilateral-transfer/1-candidate\0wrp-transfer-receipt/1\0'),
    ...domain(v.source), ...domain(v.target), fixed(v.transfer, 16), fixed(v.asset), u64(v.generation),
    ...[v.beneficiary, v.object, v.mapping, v.permissions, v.remedy].map(x => fixed(x)),
    u64(v.not_before), u64(v.expires)
  ])
  assert.equal(sha256(body), v.commitment)
  for (const [i, d] of [v.source, v.target].entries()) {
    const seen = new Set()
    const bytes = Buffer.concat([body, Buffer.of(i + 1)])
    assert(d.approvals.length >= d.threshold && d.approvals.length <= d.governor_keys.length)
    for (const a of d.approvals) {
      assert(d.governor_keys.includes(a.key) && !seen.has(a.key))
      seen.add(a.key)
      const key = createPublicKey({ format: 'jwk', key: {
        kty: 'OKP', crv: 'Ed25519', x: fixed(a.key).toString('base64url')
      } })
      assert(verify(null, bytes, key, fixed(a.signature, 64)))
    }
  }
}

assert.equal(fixture.vectors.length, 2)
let refused = 0
for (const v of fixture.vectors) {
  check(v)
  for (const change of [
    x => { x.source.approvals.pop() },
    x => { x.target.approvals[1] = x.target.approvals[0] },
    x => { x.target.approvals = x.source.approvals },
    x => { x.target.approvals[1].signature = x.source.approvals[1].signature },
    x => { x.target.epoch = Number(x.target.epoch) },
    x => { x.target.id = x.source.id },
    x => { x.target.attestor = x.source.attestor },
    x => { x.source.rules = x.target.rules },
    x => { x.generation = '18446744073709551615' },
    x => { x.mapping = x.permissions },
    x => { x.permissions = x.remedy },
    x => { x.expires = String(BigInt(x.expires) + 1n) },
    x => { x.beneficiary = x.asset },
    x => { x.remedy = x.object }
  ]) {
    const bad = structuredClone(v)
    change(bad)
    assert.throws(() => check(bad))
    refused++
  }
}
console.log('PASS bilateral transfer terms, 2 commitments with approvals from both domains, %d negative checks', refused)
