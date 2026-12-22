// W1 offline verifier. No imports from Python and no network access.
import { readFileSync } from 'node:fs'
import assert from 'node:assert/strict'
import { bytes, hex, hash, valid, Region, key, pub } from './escrow_oracle.mjs'
import { decode, cbor } from './check_wire.mjs'

const v = JSON.parse(readFileSync(new URL('../../specs/v0.6/witness-1.json',import.meta.url)))
const [plan,region,members,writers] = decode(bytes(v.group))
assert.deepEqual(plan,hash(bytes(v.manifest)))
assert.equal(region,'A')
assert.deepEqual(members,[10,11,12].map(n=>pub(key(n))))
assert.deepEqual(writers,[7,8].map(n=>pub(key(n))))
const cfg = hash(Buffer.from('WRP-W1-GROUP\0'),bytes(v.group))
function cursor(log) {
  assert.ok(Array.isArray(log) && log.length<=128)
  let root = hash(Buffer.from('WRP-W1-ROOT\0'),cfg), size=0
  for (const entry of log) {
    assert.ok(Buffer.isBuffer(entry) && entry.length>0 && entry.length<=2048)
    size += entry.length
    root = hash(Buffer.from('WRP-W1-LINK\0'),root,hash(entry))
  }
  assert.ok(size<=12288)
  return root
}
function termCheck(t) {
  assert.ok(typeof t==='bigint' && t>0n && t<2n**63n)
}
function signature(row,term,promise) {
  assert.ok(Array.isArray(row) && row.length===3)
  const [who,body,sig] = row
  assert.ok(members.some(k=>k.equals(who)))
  assert.ok(valid(who,promise?'W1-PROMISE':'W1-VOTE',body,sig))
  assert.deepEqual(body.slice(0,2),[cfg,term])
  assert.equal(body.length,promise?5:4)
  if (promise) {
    const [, ,prior,n,root] = body
    assert.ok(typeof prior==='bigint' && 0n<=prior && prior<term && typeof n==='bigint' &&
              n>=0n && n<=128n && Buffer.isBuffer(root) && root.length===32)
    if (!prior) assert.deepEqual([n,root],[0n,cursor([])])
  }
  return body.slice(2)
}
function checkProof(term,log,proof,promise=false) {
  termCheck(term)
  assert.ok(Array.isArray(proof) && proof.length>=2 && proof.length<=3)
  assert.equal(new Set(proof.map(r=>hex(r[0]))).size,proof.length)
  const expected = [BigInt(log.length),cursor(log)]
  const rows = proof.map(row=>signature(row,term,promise))
  if (!promise) {
    for (const row of rows) assert.deepEqual(row,expected)
  } else {
    const greater = ([a,b],[x,y])=>a>x || (a===x && b>y)
    const chosen = rows.reduce((a,b)=>greater(a,b)?a:b)
    for (const row of rows) if (!greater(chosen,row)) assert.deepEqual(row,chosen)
    assert.deepEqual(chosen.slice(1),expected)
  }
}

for (const [index,req,res] of v.packets) {
  const [body,sig] = decode(bytes(req))
  const [group,t,verb,log,proof] = body
  termCheck(t)
  assert.deepEqual(group,cfg)
  assert.ok(valid(writers[Number((t-1n)%2n)],'W1-WRITER',body,sig))
  const answer = decode(bytes(res))
  if (verb==='prepare') {
    assert.deepEqual([log,proof],[null,null])
    const [row,history] = answer
    assert.deepEqual(row[0],members[index])
    const [,n,root] = signature(row,t,true)
    assert.deepEqual([n,root],[BigInt(history.length),cursor(history)])
  } else {
    assert.ok(verb==='adopt' || (verb==='append' && log.length))
    checkProof(t,verb==='adopt'?log:log.slice(0,-1),proof,verb==='adopt')
    assert.deepEqual(answer[0],members[index])
    assert.deepEqual(signature(answer,t,false),[BigInt(log.length),cursor(log)])
  }
}
let prior = [], lastTerm = 0n
for (const raw of v.certificates) {
  const [t,log,proof] = decode(bytes(raw))
  checkProof(t,log,proof)
  assert.ok(t>=lastTerm)
  assert.deepEqual(log.slice(0,prior.length),prior)
  assert.throws(()=>checkProof(t,log,[proof[0]]))
  assert.throws(()=>checkProof(t,log,[proof[0],proof[0]]))
  assert.throws(()=>checkProof(t+1n,log,proof))
  assert.throws(()=>checkProof(t,[...log,Buffer.from([0])],proof))
  prior = log
  lastTerm = t
}
assert.equal(lastTerm,4n)
assert.equal(hex(cursor(prior)),v.final_root)
const replay = new Region(region,bytes(v.owner),bytes(v.manifest))
const results = prior.map(entry=>replay.apply(decode(entry)))
assert.deepEqual(results.slice(2,5),['ok','DENIED','ok'])
assert.equal(results[5],results[6])
assert.deepEqual(cbor(replay.apply(['audit'])),cbor(v.view))
assert.equal(replay.balance,7n)
assert.equal(replay.apply(['audit']).used,24n)
console.log('PASS: Node.js W1 '+v.packets.length+' exchanges, '+v.certificates.length+' certificates and E1 recovery')
