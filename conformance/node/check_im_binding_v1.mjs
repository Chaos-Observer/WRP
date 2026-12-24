// Independent encoder of public WRP application fields. MLS runs on the device.
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'

const fixture = JSON.parse(readFileSync(new URL('../../specs/im/binding-v1-vectors.json', import.meta.url), 'utf8'))
const profile = Buffer.from('wrp-im-mls/1', 'ascii')
assert.equal(fixture.profile, profile.toString())
const octet = n => Buffer.from([n])
const hex = parts => Buffer.concat(parts).toString('hex')
const field = (v, length) => {
  assert(typeof v === 'string' && /^[0-9a-f]+$/.test(v) && v.length === length * 2)
  assert(!/^0+$/.test(v))
  return Buffer.from(v, 'hex')
}
const encode = v => {
  const scope = { Direct: 1, Room: 2 }
  assert(Object.hasOwn(scope, v.scope))
  const group = Buffer.concat([profile, octet(scope[v.scope]), field(v.domain, 32),
    field(v.room, 16), field(v.controller, 32)])
  const epoch = Buffer.alloc(4)
  assert(Number.isInteger(v.epoch) && v.epoch > 0)
  epoch.writeUInt32BE(v.epoch)
  const incarnation = Buffer.alloc(8)
  assert(typeof v.control_epoch === 'string' && /^(0|[1-9][0-9]{0,19})$/.test(v.control_epoch))
  incarnation.writeBigUInt64BE(BigInt(v.control_epoch))
  const aad = (kind, sender) => hex([profile, octet(kind), group, epoch, field(sender, 32), field(v.operation, 16)])
  return {
    group_id: group.toString('hex'),
    basic_credential: hex([profile, octet(0), field(v.account, 32), field(v.device, 32), incarnation, field(v.enrollment, 16)]),
    commit_aad: aad(1, v.controller),
    message_aad: aad(2, v.device)
  }
}
assert.deepEqual(fixture.vectors.map(v => v.scope), ['Direct', 'Room'])
for (const v of fixture.vectors) {
  for (const [key, value] of Object.entries(encode(v))) assert.equal(value, v[key], key)
  for (const bad of [{ epoch: 0 }, { epoch: 2 ** 32 }, { scope: 'Other' },
    { operation: '00'.repeat(16) }, { room: v.room.slice(1) },
    { control_epoch: '00' }, { control_epoch: '18446744073709551616' }]) {
    assert.throws(() => encode({ ...v, ...bad }))
  }
}
console.log('PASS WRP MLS device, group and operation bindings')
