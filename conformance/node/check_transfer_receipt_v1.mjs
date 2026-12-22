// Independent interoperability verification using Node's established crypto.
import { readFileSync } from 'node:fs'
import { createPublicKey, verify } from 'node:crypto'
import assert from 'node:assert/strict'

const profile = 'wrp-transfer-receipt/1'
const fixture = JSON.parse(readFileSync(new URL('../../specs/transfers/receipt-v1-vectors.json', import.meta.url), 'utf8'))
assert.equal(fixture.profile, profile)
const integer = (major, value) => {
  const n = BigInt(value), prefix = major << 5
  assert(n >= 0n && n <= 0xffffffffffffffffn)
  if (n < 24n) return Buffer.from([prefix | Number(n)])
  if (n <= 255n) return Buffer.from([prefix | 24, Number(n)])
  const length = n <= 65535n ? 2 : n <= 4294967295n ? 4 : 8
  const b = Buffer.alloc(1 + length)
  b[0] = prefix | ({ 2: 25, 4: 26, 8: 27 })[length]
  if (length === 8) b.writeBigUInt64BE(n, 1)
  else if (length === 4) b.writeUInt32BE(Number(n), 1)
  else b.writeUInt16BE(Number(n), 1)
  return b
}
const cbor = value => {
  if (Buffer.isBuffer(value)) return Buffer.concat([integer(2, value.length), value])
  if (typeof value === 'string') {
    const b = Buffer.from(value, 'utf8')
    return Buffer.concat([integer(3, b.length), b])
  }
  if (Array.isArray(value)) return Buffer.concat([integer(4, value.length), ...value.map(cbor)])
  return integer(0, value)
}
const fixed = (value, size) => {
  assert(Array.isArray(value) && value.length === size)
  assert(value.every(b => Number.isInteger(b) && b >= 0 && b <= 255))
  return Buffer.from(value)
}
const decimal = value => {
  assert.equal(typeof value, 'string')
  assert(/^(0|[1-9][0-9]{0,19})$/.test(value))
  const n = BigInt(value)
  assert(n <= 0xffffffffffffffffn)
  return n
}
const phases = { Locked: 0, Prepared: 1, Exported: 2, Aborted: 3, Active: 4, Released: 5 }
function signingBytes(p) {
  const r = p.receipt, c = r.contract
  assert(Object.hasOwn(phases, r.phase))
  return cbor([
    profile, fixed(c.transfer, 16), fixed(c.source, 32), fixed(c.target, 32), fixed(c.asset, 32),
    decimal(c.generation), fixed(c.beneficiary, 32), fixed(c.terms, 32),
    fixed(c.source_configuration, 32), fixed(c.target_configuration, 32),
    phases[r.phase], fixed(r.domain, 32), decimal(r.revision),
    fixed(p.signer_domain, 32), fixed(p.checkpoint, 32), fixed(p.public_key, 32),
  ])
}
function accept(p, enrollment, checkpoint) {
  const r = p.receipt, c = r.contract
  assert(decimal(r.revision) > 0n && decimal(c.generation) < 0xffffffffffffffffn)
  assert.notDeepEqual(c.source, c.target)
  const sourceSide = ['Locked', 'Exported', 'Aborted'].includes(r.phase)
  assert.deepEqual(r.domain, sourceSide ? c.source : c.target)
  assert.deepEqual(r.domain, p.signer_domain)
  assert.deepEqual(p.signer_domain, enrollment.domain)
  assert.deepEqual(p.public_key, enrollment.public_key)
  assert.deepEqual(sourceSide ? c.source_configuration : c.target_configuration, enrollment.configuration)
  assert.deepEqual(p.checkpoint, checkpoint)
  assert(fixed(p.public_key, 32).some(x => x !== 0))
  assert(fixed(p.checkpoint, 32).some(x => x !== 0))
  const key = createPublicKey({ key: Buffer.concat([Buffer.from('302a300506032b6570032100', 'hex'), fixed(p.public_key, 32)]), format: 'der', type: 'spki' })
  assert(verify(null, signingBytes(p), key, fixed(p.signature, 64)))
}
let rejected = 0
for (const row of fixture.vectors) {
  assert.equal(signingBytes(row.proof).toString('hex'), row.signed_bytes_hex)
  accept(row.proof, row.enrollment, row.checkpoint)
  for (const mutate of [
    p => { p.receipt.revision = (BigInt(p.receipt.revision) === 1n ? 2n : 1n).toString() },
    p => { p.receipt.contract.terms[0] ^= 1 },
    p => { p.checkpoint[0] ^= 1 },
    p => { p.public_key[0] ^= 1 },
    p => { p.signer_domain[0] ^= 1 },
    p => { p.receipt.contract.source_configuration[0] ^= 1; p.receipt.contract.target_configuration[0] ^= 1 },
    p => { p.receipt.revision = Number(p.receipt.revision) },
    p => { p.receipt.revision = '01' },
    p => { p.receipt.revision = '18446744073709551616' },
  ]) {
    const changed = structuredClone(row.proof)
    mutate(changed)
    assert.throws(() => accept(changed, row.enrollment, row.checkpoint))
    rejected++
  }
}
process.stdout.write(JSON.stringify({ profile, passed: true, vectors: fixture.vectors.length, negative_checks: rejected,
  scope: 'independent CBOR/signature/enrollment functional vectors; no checkpoint inclusion or quorum certificate' }) + '\n')
