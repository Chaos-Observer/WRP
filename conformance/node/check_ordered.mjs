// O1 cross-check using an unpruned decision ledger and independent binary encoding.
import { readFileSync } from 'node:fs'
import assert from 'node:assert/strict'
import { bytes,hex,hash,valid,key,pub } from './escrow_oracle.mjs'
import { cbor,decode } from './check_wire.mjs'

const vector=JSON.parse(readFileSync(new URL('../../specs/v0.6/ordered-1.json',import.meta.url)))
const tag=s=>Buffer.from('WRP-'+s+'\0')
const u64=n=>{const b=Buffer.alloc(8);b.writeBigUInt64BE(BigInt(n));return b}
const group=bytes(vector.group),plan=bytes(vector.plan)
const [scope,name,members,writers]=decode(group)
const [,agent,receiver,owner,initial]=decode(plan)
assert.equal(vector.profile,'WRP-O1/1')
assert.deepEqual(decode(plan),[Buffer.alloc(32,30),pub(key(2)),pub(key(3)),pub(key(1)),2000n])
assert.deepEqual(scope,hash(tag('O1-PLAN'),plan))
assert.equal(name,'A')
assert.deepEqual(members,[10,11,12].map(i=>pub(key(i))))
assert.deepEqual(writers,[7,8].map(i=>pub(key(i))))
export const pins=new Map()
const ledger=[],roots=[hash(tag('O1-ROOT'),scope)],spent=[0n]
let balance=initial,floor=0,delivered=0
let config=hash(tag('O1-GENESIS'),hash(tag('W1-GROUP'),group)),pos=0n
const link=(prior,raw)=>hash(tag('W1-LINK'),prior,hash(raw))

function snapshot() {
  const values=[initial,balance,floor,ledger.length,delivered,spent[floor]]
  const rows=ledger.slice(floor)
  assert.equal(balance+spent[floor]+rows.reduce((n,r)=>n+BigInt(r.ok)*r.amount,0n),initial)
  return Buffer.concat([Buffer.from('WRO1'),scope,...values.map(u64),roots[floor],...rows.map(r=>r.raw)])
}

function manifestRoot(raw) {
  const header=Buffer.alloc(52)
  header.writeUInt32BE(1)
  header.writeBigUInt64BE(BigInt(raw.length),4)
  header.writeUInt32BE(8192,12)
  header.writeUInt32BE(Math.ceil(raw.length/8192),16)
  hash(tag('W3-STATE'),raw).copy(header,20)
  const blocks=[]
  for(let i=0;i<raw.length;i+=8192) blocks.push(hash(tag('W3-BLOCK'),raw.subarray(i,i+8192)))
  return hash(tag('W3-MANIFEST'),header,...blocks)
}

function apply(entry) {
  const [verb,envelope]=decode(entry)
  const [body,sig]=decode(envelope)
  const roles=new Map([['consume',agent],['delivered',receiver],['close',owner]])
  assert.ok(roles.has(verb) && valid(roles.get(verb),'O1-ACTION',body,sig))
  const [binding,action,number,value]=body
  assert.deepEqual(binding,scope)
  assert.equal(action,verb)
  assert.ok(typeof number==='bigint' && number>0n && number<=BigInt(Number.MAX_SAFE_INTEGER))
  const first=Number(number)
  if(verb!=='consume') {
    if(first<floor) return 'HISTORY_REQUIRED'
    assert.ok(first<=ledger.length)
    assert.deepEqual(value,roots[first])
    if(verb==='delivered') {
      delivered=Math.max(delivered,first)
      return 'ACKED'
    }
    if(first>delivered) return 'PENDING'
    floor=first
    return 'CLOSED'
  }
  assert.ok(value.length>=1 && value.length<=16)
  if(first<=floor) return 'HISTORY_REQUIRED'
  if(first<=ledger.length) {
    if(first+value.length-1>ledger.length) return 'OVERLAP'
    const prior=ledger.slice(first-1,first-1+value.length)
    if(!prior.every((r,i)=>r.intent.equals(value[i][0]) && r.amount===value[i][1])) return 'ID_CONFLICT'
    return ['REPLAY',prior.map(r=>r.ok)]
  }
  if(first>ledger.length+1) return 'GAP'
  if(ledger.length-floor+value.length>1024) return 'BUSY'
  const decisions=[]
  for(const [intent,amount] of value) {
    assert.ok(intent.length===32 && amount>0n && amount<2n**63n)
    const ok=Number(amount<=balance)
    if(ok) balance-=amount
    const raw=Buffer.concat([u64(ledger.length+1),intent,u64(amount),Buffer.from([ok])])
    ledger.push({amount,intent,ok,raw})
    decisions.push(ok)
    roots.push(hash(tag('O1-STEP'),roots.at(-1),raw))
    spent.push(initial-balance)
  }
  return ['DECIDED',decisions]
}

assert.equal(vector.segments.length,11)
assert.equal(vector.measurements.length,11)
for(const [i,segment] of vector.segments.entries()) {
  const [term,entries,proof]=decode(bytes(segment.certificate))
  const seal=entries.pop()
  assert.equal(term,i===9?2n:1n)
  assert.deepEqual(cbor([term,seal,proof]),bytes(segment.header))
  const results=entries.map(e=>[apply(e),Number(balance)])
  if(i===8) assert.deepEqual(results.map(r=>r[0]),['BUSY','PENDING','ACKED'])
  if(i===9) assert.deepEqual(results.map(r=>r[0]),['CLOSED','CLOSED','PENDING'])
  if(i===10) assert.deepEqual(results,vector.retries)
  const raw=snapshot()
  assert.deepEqual(raw,bytes(segment.snapshot))
  const prefix=entries.reduce(link,hash(tag('W1-ROOT'),config))
  pos+=BigInt(entries.length)
  assert.deepEqual(decode(seal),['seal',pos,prefix,manifestRoot(raw)])
  const root=link(prefix,seal),seen=new Set()
  assert.ok(proof.length>=2 && proof.length<=3)
  for(const [k,body,sig] of proof) {
    assert.ok(members.some(m=>m.equals(k)) && !seen.has(hex(k)))
    seen.add(hex(k))
    assert.deepEqual(body,[config,term,BigInt(entries.length+1),root])
    assert.ok(valid(k,'W1-VOTE',body,sig))
  }
  config=hash(tag('O1-NEXT'),config,u64(pos),root)
  pins.set(pos,{config,manifest:manifestRoot(raw),raw})
  const label=i<8?'fill':['acknowledged','closed','continued'][i-8]
  assert.deepEqual(vector.measurements[i],{label,bytes:raw.length,blocks:Math.ceil(raw.length/8192),
    last:ledger.length,floor,rows:ledger.length-floor,delivered,spent:Number(spent[floor]),
    balance:Number(balance),position:Number(pos)})
}
assert.equal(ledger.length,1025)
assert.equal(balance,991n)
assert.equal(floor,1008)
assert.equal(ledger.filter(r=>!r.ok).length,16)
assert.equal(pos,77n)
console.log('PASS: Node.js O1 independent unpruned ledger, 77 actions, 11 seals, 1025 decisions, 991 left')
