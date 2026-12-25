// Independent reader for the candidate governance approval vectors.
// Test data only. This never contacts a live group or supplies production time.
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { createHash, createPublicKey, verify } from 'node:crypto'

const fixture = JSON.parse(readFileSync(new URL('../../specs/architecture/managed-seats-v1-candidate-vectors.json', import.meta.url), 'utf8'))
assert.equal(fixture.profile, 'wrp-managed-seats-approval/1-candidate')
function hex(text, length) {
  assert.equal(typeof text, 'string')
  assert.match(text, /^[0-9a-f]+$/)
  assert.equal(text.length, 2 * length)
  return Buffer.from(text, 'hex')
}
function u64(text) {
  assert.equal(typeof text, 'string')
  assert.match(text, /^(0|[1-9][0-9]{0,19})$/)
  const value = Buffer.alloc(8)
  value.writeBigUInt64BE(BigInt(text))
  return value
}
function positions(values) {
  assert.equal(values.length, 3)
  return Buffer.concat(values.map(u64))
}
function ids(items) {
  assert(items.length >= 3 && items.length <= 64)
  for (const [i, id] of items.entries()) {
    assert(BigInt(id) > 0n && (!i || BigInt(items[i - 1]) < BigInt(id)))
  }
  return Buffer.concat([Buffer.of(items.length), ...items.map(u64)])
}
const keys = fixture.governor_keys
assert.equal(new Set(keys).size, keys.length)
assert(keys.length >= 3 && keys.length <= 16)
assert(Number.isInteger(fixture.threshold) && 2 * fixture.threshold > keys.length && fixture.threshold <= keys.length)
const enrollment = Buffer.concat([
  Buffer.from('wrp-managed-governors/1-candidate\0'), Buffer.of(fixture.threshold, keys.length),
  ...[...keys].sort().map(key => hex(key, 32))
])
assert.equal(createHash('sha256').update(enrollment).digest('hex'), fixture.governor_commitment)
function statement(v) {
  const { arguments: args, voters, nodes } = v
  assert(voters.length === 1 || voters.length === 2)
  assert(voters.every(group => group.every(id => nodes.includes(id))))
  assert(BigInt(v.epoch[2]) <= BigInt(v.applied[2]))
  assert(BigInt(v.epoch[0]) <= BigInt(v.applied[0]))
  if (v.epoch[2] === v.applied[2]) assert.deepEqual(v.epoch, v.applied)
  assert.equal(v.window.length, 2)
  const length = BigInt(v.window[1]) - BigInt(v.window[0])
  assert(length > 0n && length <= 3600n)
  let code
  if (v.edit === 'learner') {
    code = 1
    assert(nodes.length < 64 && voters.length === 1 && args.length === 1 && args[0] !== '0' && !nodes.includes(args[0]))
  } else if (v.edit === 'replace') {
    code = 2
    assert(voters.length === 1 && args.length === 2 && voters[0].includes(args[0]) &&
      nodes.includes(args[1]) && !voters[0].includes(args[1]))
  } else {
    code = 3
    assert(v.edit === 'finish_joint' && voters.length === 2 && args.length === 0)
    for (const i of [0, 1]) assert.equal(voters[i].filter(id => !voters[1 - i].includes(id)).length, 1)
  }
  const refs = [v.domain, v.policy, v.reference].map(ref => hex(ref, 32))
  for (const ref of refs) assert(!ref.equals(Buffer.alloc(32)))
  return Buffer.concat([
    Buffer.from(fixture.profile + '\0'), ...refs, positions(v.epoch), positions(v.applied),
    ids(nodes), Buffer.of(voters.length), ...voters.map(ids), Buffer.of(code),
    ...args.map(u64), ...v.window.map(u64)
  ])
}
function check(v, now) {
  const payload = statement(v)
  const seen = new Set()
  assert(now >= BigInt(v.window[0]) && now < BigInt(v.window[1]))
  assert(v.approvals.length >= fixture.threshold && v.approvals.length <= keys.length)
  for (const a of v.approvals) {
    assert(keys.includes(a.key) && !seen.has(a.key))
    seen.add(a.key)
    const key = createPublicKey({ format: 'jwk', key: {
      kty: 'OKP', crv: 'Ed25519', x: hex(a.key, 32).toString('base64url')
    } })
    assert(verify(null, payload, key, hex(a.signature, 64)))
  }
  return payload
}
assert.deepEqual(fixture.vectors.map(v => v.edit), ['learner', 'replace', 'finish_joint'])
for (const v of fixture.vectors) {
  const now = BigInt(v.window[0])
  assert.equal(check(v, now).toString('hex'), v.signing_bytes)
  assert.throws(() => check(v, BigInt(v.window[1])))
  for (const modify of [
    x => { x.approvals.pop() },
    x => { x.approvals[1] = x.approvals[0] },
    x => { x.domain = '13'.repeat(32) },
    x => { x.policy = '7a'.repeat(32) },
    x => { x.applied[2] = (BigInt(x.applied[2]) + 1n).toString() },
    x => { x.epoch[2] = Number(x.epoch[2]) },
    x => { x.applied[2] = '18446744073709551616' },
    x => { x.nodes.reverse() },
    x => { x.nodes.push(x.nodes.at(-1)) },
    x => { x.edit = 'unknown' }
  ]) {
    const changed = structuredClone(v)
    modify(changed)
    assert.throws(() => check(changed, now))
  }
}
console.log('PASS managed seat approvals, 3 canonical statements, 33 negative checks')
