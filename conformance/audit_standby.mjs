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
const terms=[1,1,4,4,4,4,4,6,6]
const lengths=[0,1,2,3,4,5,6,6,7]
const signers=['01','01','12','12','12','12','12','012','012']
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
  const decisions=[],outcomes=[]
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
      outcomes.push(units<=balance?'spent':'rejected')
      if(units<=balance)balance-=units
    }
  }
  assert.deepEqual(outcomes,['spent','spent','replay','conflict','rejected','spent','replay'])
  assert.deepEqual(decisions,[24n,8n,90n,6n])
  assert.equal(balance,62n)
}
check(certificates)
for(const i of [0,1,2]){
  const changed=input.commits.map(s=>decode(bytes(s)))
  if(i===0) changed.at(-1)[2].pop()
  if(i===1) changed[2][2][0][2][0]^=1
  if(i===2) changed[5][1][0][0]^=1
  assert.throws(()=>check(changed))
}
console.log('PASS: 9 certificates, 20 votes, 3 successful terms, 7 operations, balance 62, 3 mutations rejected')
