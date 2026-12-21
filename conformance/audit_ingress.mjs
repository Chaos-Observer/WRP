// Independent F2 fixture audit. Trust the externally supplied final W1 root.
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { cbor,decode } from './check_wire.mjs'
import { bytes,hex,hash,valid } from './escrow_oracle.mjs'
const tag = s => Buffer.from('WRP-'+s+'\0')
const data = JSON.parse(readFileSync(process.argv[2]))
const pin = process.argv[3]
assert.match(pin,/^[a-f0-9]{64}$/)
const expected = [
  [0,1,1,'take',0,'ACQUIRED'],[1,1,1,'take',0,'TAKEN'],[2,1,1,'take',0,'TAKEN'],
  [3,1,2,'revoke',1,'REVOKED'],[1,2,2,'take',1,'DENIED'],[2,2,2,'take',1,'ACQUIRED'],
  [2,3,3,'shoot',0,'HIT'],[0,2,3,'shoot',2,'HIT']
].map(row => row.map(n => typeof n === 'number' ? BigInt(n) : n))
const batches = [[0],[1,2],null,[4,5],[3],null,[6,7],null]
const lengths = [0,1,2,3,4,5,6,6,7,8]
function audit(input) {
  const [plan,fields] = decode(bytes(input.binding))
  const [scope,region,members,writers] = fields
  assert.deepEqual(scope,hash(tag('F2-PLAN'),cbor(plan)))
  assert.equal(region,'A')
  assert.deepEqual([plan.length,members.length,writers.length],[5,3,2])
  const keys = [...plan,...members,...writers]
  assert.ok(keys.every(k => Buffer.isBuffer(k) && k.length===32))
  assert.equal(new Set(keys.map(hex)).size,10)
  const config = hash(tag('W1-GROUP'),cbor(fields))
  let history = [], root
  assert.equal(input.commits.length,lengths.length)
  for(const [i,raw] of input.commits.entries()){
    const [term,entries,proof] = decode(bytes(raw))
    assert.equal(term,i<2 ? 1n : i<7 ? 2n : 3n)
    assert.equal(entries.length,lengths[i])
    assert.deepEqual(entries.slice(0,history.length),history)
    root = entries.reduce((h,e)=>hash(tag('W1-LINK'),h,hash(e)),hash(tag('W1-ROOT'),config))
    const seen = []
    for(const [key,body,sig] of proof){
      seen.push(members.findIndex(k=>k.equals(key)))
      assert.deepEqual(body,[config,term,BigInt(entries.length),root])
      assert.ok(valid(key,'W1-VOTE',body,sig))
    }
    assert.equal(seen.sort().join(''),i<2 ? '01' : i<7 ? '12' : '012')
    history = entries
  }
  assert.equal(hex(root),pin)
  let pending = [], tick = 1n
  const events = []
  for(const [i,raw] of history.entries()){
    const record = decode(raw)
    if(batches[i]){
      const [verb,packets] = record
      assert.equal(record.length,2)
      assert.equal(verb,'admit')
      assert.deepEqual(packets,packets.slice().sort(Buffer.compare))
      const commands = []
      for(const packet of packets){
        const [body,sig] = decode(packet)
        const [binding,cmd] = body
        assert.deepEqual(binding,config)
        assert.equal(cmd[2],tick)
        assert.ok(valid(plan[Number(cmd[0])+1],'F2-INPUT',body,sig))
        commands.push(hex(cbor(cmd)))
        pending.push(packet)
      }
      assert.deepEqual(commands.sort(),batches[i].map(j=>hex(cbor(expected[j].slice(0,5)))).sort())
    } else {
      assert.deepEqual(record,['close',tick,hash(tag('F2-SET'),cbor(pending.sort(Buffer.compare)))])
      events.push(expected.filter(r=>r[2]===tick).map(r=>[r[0],r[1],r[5]]))
      pending = []
      tick++
    }
  }
  assert.equal(pending.length,0)
  const scene = [3n,0n,[0n,2n,-1n],[false,true,false],true,expected]
  const report = [3n,3n,[scene,[]],events]
  assert.deepEqual(input.reports,Array(3).fill(hex(cbor(report))))
}
audit(data)
for(const field of ['reports','commits','binding']){
  const bad = structuredClone(data)
  if(field==='reports') bad.reports[2]='00'
  if(field==='commits') bad.commits[2]=bad.commits[1]
  if(field==='binding') bad.binding='80'
  assert.throws(()=>audit(bad))
}
console.log('PASS: F2 10 certificates, 23 votes, 8 signed inputs, 3 complete closes, 3 identical reports')
