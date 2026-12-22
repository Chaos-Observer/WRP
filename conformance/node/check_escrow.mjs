import { readFileSync } from 'node:fs'
import assert from 'node:assert/strict'
import { Region, bytes } from './escrow_oracle.mjs'
import { cbor } from './check_wire.mjs'

const fixture = JSON.parse(readFileSync(new URL('../../specs/v0.6/escrow-1.json',import.meta.url)))
const peers = new Map()
for (const [i,[name,[task,...args],expected]] of fixture.steps.entries()) {
  if (task==='init') {
    assert.ok(!peers.has(name))
    peers.set(name,new Region(name,...args.map(bytes)))
    assert.equal(expected,'ok')
    continue
  }
  if (task==='send' && Number.isSafeInteger(args[2])) args[2] = BigInt(args[2])
  if (task==='spend' || task==='revoke') args[0] = bytes(args[0])
  if (['spend','accept','ack'].includes(task)) args[1] = bytes(args[1])
  const result = peers.get(name).apply([task,...args])
  assert.deepEqual(cbor(result),cbor(expected),'step '+(i+1))
}
assert.deepEqual([...peers.values()].map(r=>r.apply(['audit']).used),[32n,41n,27n])
console.log('PASS: Node.js E1 signatures, transfers, receipts and balances, '+fixture.steps.length+' steps')
