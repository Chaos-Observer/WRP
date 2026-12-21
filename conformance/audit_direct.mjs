// Independent audit of a completed W1 + O1 test, with an externally pinned last root.
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { cbor,decode } from './check_wire.mjs'
import { bytes,hex,hash,valid } from './escrow_oracle.mjs'

const tag=name=>Buffer.from('WRP-'+name+'\0')
const input=JSON.parse(readFileSync(process.argv[2]))
const expected=process.argv[3]
assert.match(expected,/^[a-f0-9]{64}$/)
const [plan,fields]=decode(bytes(input.binding))
const [binding,region,members,writers]=fields
assert.deepEqual(binding,hash(tag('O1-PLAN'),cbor(plan)))
assert.equal(region,'A')
assert.equal(members.length,3)
assert.equal(writers.length,2)
assert.equal(new Set([...members,...writers].map(hex)).size,5)
const config=hash(tag('W1-GROUP'),cbor(fields))
const rotate=input.fault==='rotate'
const terms=rotate?[1,1,4,4,4,4,4,6,7,7,8,8,9,9,10,10,11,11,12,12,14,14]:[1,1,4,4,4,4,4,6,6]
const lengths=rotate?[0,1,2,3,4,5,6,6,6,7,7,8,8,9,9,10,10,11,11,12,12,13]:[0,1,2,3,4,5,6,6,7]
const signers=['01','01','12','12','12','12','12','012',
  ...(rotate?[...Array(3).fill(['01','01','12','12']).flat(),'012']:[]),'012']
const certificates=input.commits.map(s=>decode(bytes(s)))
function check(items){
  let last=[],root
  assert.equal(items.length,terms.length)
  for(const [i,[term,history,proof]] of items.entries()){
    assert.equal(term,BigInt(terms[i]))
    assert.equal(history.length,lengths[i])
    assert.deepEqual(history.slice(0,last.length),last)
    root=history.reduce((parent,entry)=>hash(tag('W1-LINK'),parent,hash(entry)),hash(tag('W1-ROOT'),config))
    const seen=[]
    for(const [member,body,signature] of proof){
      seen.push(members.findIndex(k=>k.equals(member)))
      assert.deepEqual(body,[config,term,BigInt(history.length),root])
      assert.ok(valid(member,'W1-VOTE',body,signature))
    }
    assert.equal(seen.sort().join(''),signers[i])
    last=history
  }
  assert.equal(hex(root),expected)
  let balance=plan[4]
  assert.equal(balance,100n)
  const decisions=[],outcomes=[],rows=[]
  for(const action of last){
    const [verb,raw]=decode(action)
    const [body,sig]=decode(raw)
    assert.ok(valid(plan[1],'O1-ACTION',body,sig))
    const [scope,op,index,items]=body
    assert.deepEqual([verb,op,scope],['consume','consume',binding])
    assert.equal(items.length,1)
    const [[intent,units]]=items
    assert.deepEqual(intent,Buffer.alloc(32,Number(index)))
    assert.ok(units>0n)
    const prior=decisions[Number(index)-1]
    if(prior){
      outcomes.push(prior===units?'replay':'conflict')
    }else{
      assert.equal(index,BigInt(decisions.length+1))
      decisions.push(units)
      rows.push([intent,units,Number(units<=balance)])
      outcomes.push(units<=balance?'spent':'rejected')
      if(units<=balance)balance-=units
    }
  }
  const extra=rotate?Array(3).fill(['spent','replay']).flat():[]
  assert.deepEqual(outcomes,['spent','spent','replay','conflict','rejected','spent',...extra,'replay'])
  assert.deepEqual(decisions,[24n,8n,90n,6n,...(rotate?[7n,3n,11n]:[])])
  assert.equal(balance,rotate?41n:62n)
  // Rebuild all snapshot bytes from the signed history, independently of the Python replicas.
  const u64=n=>{const b=Buffer.alloc(8);b.writeBigUInt64BE(BigInt(n));return b}
  const expectedState=Buffer.concat([Buffer.from('WRO1'),binding,
    ...[100n,balance,0,decisions.length,0,0].map(u64),hash(tag('O1-ROOT'),binding),
    ...rows.map(([intent,units,ok],i)=>Buffer.concat([u64(i+1),intent,u64(units),Buffer.of(ok)]))])
  for(const pos of input.final) assert.equal(pos[4],hex(expectedState))
}
check(certificates)
function auditAdoptions(requests) {
  const adopted=certificates.filter(([term],i)=>!i || term!==certificates[i-1][0])
  assert.equal(requests.length,adopted.length)
  for(const [i,raw] of requests.entries()){
    const [body,sig]=decode(raw)
    const [term,history,votes]=adopted[i]
    const [group,t,verb,entries,proof]=body
    assert.deepEqual([group,t,verb,entries],[config,term,'adopt',history])
    assert.ok(valid(writers[Number((t-1n)%2n)],'W1-WRITER',body,sig))
    const seen=new Set()
    const candidates=[]
    for(const [k,p,s] of proof){
      assert.ok(members.some(m=>m.equals(k)) && !seen.has(hex(k)))
      seen.add(hex(k))
      assert.ok(valid(k,'W1-PROMISE',p,s))
      const [cfg,round,accepted,count,root]=p
      assert.deepEqual([cfg,round],[config,t])
      assert.ok(accepted>=0n && accepted<t && count>=0n && count<=128n)
      candidates.push({accepted,count,root})
    }
    assert.deepEqual(seen,new Set(votes.map(v=>hex(v[0]))))
    candidates.sort((a,b)=>Number(b.accepted-a.accepted || b.count-a.count))
    const chosen=candidates[0]
    assert.equal(chosen.count,BigInt(history.length))
    assert.deepEqual(chosen.root,votes[0][1][3])
    for(const c of candidates) if(c.accepted===chosen.accepted && c.count===chosen.count)
      assert.deepEqual(c.root,chosen.root)
  }
}
if(rotate){
  const requests=input.adoptions.map(bytes)
  auditAdoptions(requests)
  const swapped=requests.slice()
  swapped.splice(3,2,requests[4],requests[3])
  assert.throws(()=>auditAdoptions(swapped))
  assert.throws(()=>auditAdoptions(requests.slice(1)))
  const damaged=requests.map(r=>Buffer.from(r))
  damaged[5][damaged[5].length-1]^=1
  assert.throws(()=>auditAdoptions(damaged))
  console.log('PASS: adoption history, 10 writer signatures, swapped, missing and damaged transitions refused')
}
const nonce=bytes(input.challenge)
assert.equal(nonce.length,32)
const batch=certificates[6][1].slice(3)
const after=[config,bytes(input.commits[2]),nonce,batch]
const signature=bytes(input.batch_signature)
assert.ok(valid(plan[1],'DIRECT-AFTER',after,signature))
assert.ok(!valid(plan[1],'DIRECT-AFTER',[config,bytes(input.commits[1]),nonce,batch],signature))
assert.equal(input.final.length,3)
for(const pos of input.final) {
  assert.deepEqual(pos.slice(0,4),rotate?[14,14,13,41]:[6,6,7,62])
  assert.equal(pos[4],input.final[0][4])
}
for(const i of [0,1,2]){
  const changed=input.commits.map(s=>decode(bytes(s)))
  if(i===0) changed.at(-1)[2].pop()
  if(i===1) changed[2][2][0][2][0]^=1
  if(i===2) changed[5][1][0][0]^=1
  assert.throws(()=>check(changed))
}
console.log('PASS: 3 snapshots, certificates',terms.length,'votes',signers.join('').length,
  'terms',new Set(terms).size,'actions',lengths.at(-1),'balance',input.final[0][3])
