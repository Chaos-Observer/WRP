// F1 fixed-trace independent audit. Expected adjudications are pinned here.
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { cbor,decode } from './check_wire.mjs'
import { bytes,hex,hash,valid } from './escrow_oracle.mjs'
const tag=s=>Buffer.from('WRP-'+s+'\0')
const data=JSON.parse(readFileSync(process.argv[2]))
const pin=process.argv[3]
assert.match(pin,/^[a-f0-9]{64}$/)
const [plan,fields]=decode(bytes(data.binding))
const [scope,region,members,writers]=fields
assert.deepEqual(scope,hash(tag('F1-PLAN'),cbor(plan)))
assert.equal(region,'A')
assert.equal(new Set([...plan,...members,...writers].map(hex)).size,10)
const config=hash(tag('W1-GROUP'),cbor(fields))
const terms=[1,1,2,2,3,3],lengths=[0,1,2,3,3,4],signers=['01','01','12','12','012','012']
const decisions=[
  [[0,1,1,'take',0,'ACQUIRED'],[1,1,1,'take',0,'TAKEN']],
  [[1,2,2,'take',1,'ACQUIRED'],[2,1,2,'take',2,'EXHAUSTED'],[0,2,2,'take',1,'TAKEN']],
  [[2,2,3,'shoot',0,'HIT'],[0,1,1,'take',0,'REPLAY_ACQUIRED'],[0,3,3,'shoot',2,'HIT']],
  [[3,1,4,'revoke',1,'REVOKED'],[0,1,4,'take',2,'ID_CONFLICT'],[0,4,4,'take',2,'INACTIVE'],
   [1,3,4,'take',2,'DENIED'],[2,3,2,'take',2,'LATE']]
]
function audit(input){
  let history=[],root
  assert.equal(input.commits.length,6)
  for(const [idx,encoded] of input.commits.entries()){
    const [term,entries,proof]=decode(bytes(encoded))
    assert.equal(term,BigInt(terms[idx]))
    assert.equal(entries.length,lengths[idx])
    assert.deepEqual(entries.slice(0,history.length),history)
    root=entries.reduce((h,e)=>hash(tag('W1-LINK'),h,hash(e)),hash(tag('W1-ROOT'),config))
    const seen=[]
    for(const [key,body,sig] of proof){
      seen.push(members.findIndex(k=>k.equals(key)))
      assert.deepEqual(body,[config,term,BigInt(entries.length),root])
      assert.ok(valid(key,'W1-VOTE',body,sig))
    }
    assert.equal(seen.sort().join(''),signers[idx])
    history=entries
  }
  assert.equal(hex(root),pin)
  const receipts=[],events=[],items=[-1n,-1n,-1n],alive=[true,true,true]
  let budget=2n,revoked=false
  for(const [i,frame] of history.entries()){
    const [tick,packets]=decode(frame)
    assert.equal(tick,BigInt(i+1))
    const expected=decisions[i].map(row=>row.map(x=>typeof x==='number'?BigInt(x):x))
    const actual=[]
    let last=Buffer.alloc(0)
    for(const packet of packets){
      assert.ok(last.compare(packet)<0)
      last=packet
      const [body,sig]=decode(packet)
      const [bound,cmd]=body
      assert.deepEqual(bound,scope)
      assert.ok(valid(plan[Number(cmd[0])+1],'F1-INPUT',body,sig))
      actual.push(hex(cbor(cmd)))
    }
    assert.deepEqual(actual.sort(),expected.map(r=>hex(cbor(r.slice(0,5)))).sort())
    const start=alive.slice()
    for(const row of expected){
      const [actor,op,at,verb,target,result]=row
      if(result==='ACQUIRED'){
        assert.equal(items[target],-1n)
        assert.ok(budget>0n)
        items[target]=actor
        budget--
      }
      if(result==='HIT'){
        assert.ok(start[actor] && start[target])
        alive[target]=false
      }
      if(result==='REVOKED')revoked=true
      if(at===tick && !receipts.some(r=>r[0]===actor && r[1]===op)) receipts.push(row)
    }
    events.push(expected.map(r=>[r[0],r[1],r[5]]))
  }
  const report=[3n,3n,[4n,budget,items,alive,revoked,receipts],events]
  assert.deepEqual(input.reports,Array(3).fill(hex(cbor(report))))
}
audit(data)
for(const what of ['reports','commits','order']){
  const bad=structuredClone(data)
  if(what==='reports')bad.reports=Array(3).fill('00')
  if(what==='commits')bad.commits[2]=bad.commits[1]
  if(what==='order')bad.commits.reverse()
  assert.throws(()=>audit(bad))
}
console.log('PASS: F1 6 certificates, 14 votes, 13 signed inputs, 4 frames, 3 exact reports')
