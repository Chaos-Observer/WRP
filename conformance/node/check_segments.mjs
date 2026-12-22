// Independent W2 verifier: recover from signed compact headers, then compare full replay.
import { readFileSync } from 'node:fs'
import assert from 'node:assert/strict'
import { bytes,hex,hash,valid,key,pub,Region } from './escrow_oracle.mjs'
import { cbor,decode } from './check_wire.mjs'

const vector = JSON.parse(readFileSync(new URL('../../specs/v0.6/segments-1.json',import.meta.url)))
const [plan,name,members,writers] = decode(bytes(vector.group))
const tag = s => Buffer.from('WRP-'+s+'\0')
const big = n => { const b = Buffer.alloc(8); b.writeBigUInt64BE(n); return b }
const link = (p,e) => hash(tag('W1-LINK'),p,hash(e))
const canonical = rows => rows.sort((a,b)=>Buffer.compare(cbor(a),cbor(b)))
const equal = (a,b) => assert.deepEqual(cbor(a),cbor(b))
const make = () => new Region(name,bytes(vector.owner),bytes(vector.manifest))
assert.equal(name,'A')
assert.deepEqual(plan,hash(bytes(vector.manifest)))
assert.deepEqual(members,[10,11,12].map(i=>pub(key(i))))
assert.deepEqual(writers,[7,8].map(i=>pub(key(i))))
const genesis = hash(tag('W2-GENESIS'),hash(tag('W1-GROUP'),bytes(vector.group)))

function votes(config,term,n,root,rows) {
  assert.ok(typeof term==='bigint' && term>0n && term<2n**63n)
  assert.ok(rows.length===2 || rows.length===3)
  const seen = new Set()
  for (const [signer,body,sig] of rows) {
    assert.ok(members.some(k=>k.equals(signer)) && !seen.has(hex(signer)))
    seen.add(hex(signer))
    assert.deepEqual(body,[config,term,n,root])
    assert.ok(valid(signer,'W1-VOTE',body,sig))
  }
}

function advance(config,position,header,snapshot) {
  const [term,seal,proof] = decode(header)
  const [verb,end,prior,state] = decode(seal)
  assert.ok(verb==='seal' && end>position && end-position<=127n && prior.length===32)
  equal(decode(seal),[verb,end,prior,state])
  const root = link(prior,seal)
  votes(config,term,end-position+1n,root,proof)
  if (snapshot) assert.deepEqual(state,hash(tag('W2-STATE'),snapshot))
  return [hash(tag('W2-NEXT'),config,big(end),root),end]
}

function exportState(r) {
  const allocations = [], decisions = []
  for (const [k,d] of r.decisions) {
    const actor='wrp:agent:'+k.slice(0,64), op=k.slice(65)
    if (d.status==='COMMITTED') allocations.push([actor,op,bytes(d.g),d.n])
    const digest = d.requestHash
    decisions.push([decisions.length+1,r.scope[1],r.scope[2],actor,op,digest,d.status])
  }
  return cbor([1,plan,name,[
    [[1,...r.scope,r.balance]], [...r.used].map(([k,n])=>[bytes(k),n]),
    [...r.revoked].map(k=>[bytes(k)]),allocations,decisions,
    [...r.out.values()],[...r.incoming.values()]
  ].map(canonical)])
}

function resume(raw) {
  const r = make()
  const [version,planId,region,tables] = decode(raw)
  assert.equal(version,1n)
  assert.deepEqual(planId,r.plan)
  assert.equal(region,r.name)
  const [pool,spent,revoked,allocations,decisions,outgoing,incoming] = tables
  assert.equal(pool.length,1)
  assert.deepEqual(pool[0].slice(0,-1),[1n,...r.scope])
  r.balance=pool[0].at(-1)
  r.used=new Map(spent.map(([grant,n])=>[hex(grant),n]))
  r.revoked=new Set(revoked.map(([grant])=>hex(grant)))
  const committed = new Map(allocations.map(([agent,op,grant,n])=>
    [agent+'/'+op,{g:hex(grant),n}]))
  decisions.sort(([a],[b])=>Number(a-b))
  for (const [pos,world,domain,actor,op,digest,status] of decisions) {
    assert.equal(pos,BigInt(r.decisions.size+1))
    assert.deepEqual([world,domain],r.scope.slice(1,3))
    assert.match(actor,/^wrp:agent:[a-f0-9]{64}$/)
    const alloc = committed.get(actor+'/'+op)
    assert.equal(Boolean(alloc),status==='COMMITTED')
    r.decisions.set(actor.slice(10)+'/'+op,{...alloc,requestHash:digest,status})
  }
  r.out = new Map(outgoing.map(row=>[row[0],row]))
  r.incoming = new Map(incoming.map(row=>[row[0]+'/'+row[1],row]))
  assert.deepEqual(exportState(r),raw)
  return r
}

function applyTail(r,config) {
  const [term,entries,proof] = decode(bytes(vector.tail))
  votes(config,term,BigInt(entries.length),entries.reduce(link,hash(tag('W1-ROOT'),config)),proof)
  const results = entries.map(e=>r.apply(decode(e)))
  assert.equal(results[0],'DENIED')
  assert.equal(results.at(-1),'DENIED')
  equal(r.apply(['audit']),vector.view)
  assert.equal(r.balance,1n)
  return entries.length
}

let config = genesis, position = 0n
const state = make()
for (const segment of vector.segments) {
  const header = bytes(segment.header), snapshot = bytes(segment.snapshot)
  const [term,log,proof] = decode(bytes(segment.certificate))
  const seal = log.pop()
  equal([term,seal,proof],decode(header))
  assert.deepEqual(log.reduce(link,hash(tag('W1-ROOT'),config)),decode(seal)[2])
  for (const raw of log) state.apply(decode(raw))
  assert.deepEqual(exportState(state),snapshot)
  const bad = Buffer.from(snapshot)
  bad[0]^=1
  assert.throws(()=>advance(config,position,header,bad))
  const [next,end] = advance(config,position,header,snapshot)
  assert.equal(end,position+BigInt(log.length))
  assert.throws(()=>advance(next,end,header,snapshot))
  config=next
  position=end
}
assert.equal(Number(position)+applyTail(state,config),vector.position)
assert.equal(vector.position,148)
assert.equal(position,144n)
// Second path reads no historical certificates or older snapshot bodies.
let compact = genesis, offset = 0n
const latest = bytes(vector.segments.at(-1).snapshot)
for (const [i,s] of vector.segments.entries()) {
  [compact,offset] = advance(compact,offset,bytes(s.header),i===vector.segments.length-1?latest:null)
}
assert.deepEqual(compact,config)
const cold = resume(latest)
applyTail(cold,compact)
assert.deepEqual(exportState(cold),exportState(state))
console.log('PASS: Node.js W2 full replay and header-only catch-up + latest snapshot, 148 entries, A balance 1')
