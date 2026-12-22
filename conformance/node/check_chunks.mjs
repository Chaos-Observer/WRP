// Independent W3 verifier. Rebuild framed business state and verify every block and signed seal.
import { readFileSync } from 'node:fs'
import assert from 'node:assert/strict'
import { bytes,hex,hash,valid,key,pub,Region } from './escrow_oracle.mjs'
import { cbor,decode } from './check_wire.mjs'

const vector = JSON.parse(readFileSync(new URL('../../specs/v0.6/chunks-1.json',import.meta.url)))
const [plan,name,members,writers] = decode(bytes(vector.group))
const tag = s => Buffer.from('WRP-'+s+'\0')
const big = n => { const b = Buffer.alloc(8); b.writeBigUInt64BE(n); return b }
const link = (p,e) => hash(tag('W1-LINK'),p,hash(e))
const canonical = rows => rows.sort((a,b)=>Buffer.compare(cbor(a),cbor(b)))
const equal = (a,b) => assert.deepEqual(cbor(a),cbor(b))
const make = () => new Region(name,bytes(vector.owner),bytes(vector.allocation))
assert.equal(name,'A')
assert.deepEqual(plan,hash(bytes(vector.allocation)))
assert.deepEqual(members,[10,11,12].map(i=>pub(key(i))))
assert.deepEqual(writers,[7,8].map(i=>pub(key(i))))
const genesis = hash(tag('W3-GENESIS'),hash(tag('W1-GROUP'),bytes(vector.group)))

function frame(value) {
  const raw=cbor(value), size=Buffer.alloc(4)
  assert.ok(raw.length>0 && raw.length<=4096)
  size.writeUInt32BE(raw.length)
  return Buffer.concat([size,raw])
}

function unframe(raw) {
  assert.ok(raw.length>0 && raw.length<=1048576)
  let offset=0
  function take() {
    assert.ok(offset+4<=raw.length)
    const n=raw.readUInt32BE(offset)
    offset+=4
    assert.ok(n>0 && n<=4096 && offset+n<=raw.length)
    const value=decode(raw.subarray(offset,offset+n))
    offset+=n
    return value
  }
  const [version,planId,region,counts]=take()
  assert.ok(Array.isArray(counts) && counts.length===7)
  const tables=counts.map(n=>{
    assert.ok(typeof n==='bigint' && n>=0n && n<=4096n)
    let previous=null
    return Array.from({length:Number(n)},()=>{
      const row=take(), encoded=cbor(row)
      assert.ok(Array.isArray(row) && (previous===null || Buffer.compare(previous,encoded)<0))
      previous=encoded
      return row
    })
  })
  assert.equal(offset,raw.length)
  return [version,planId,region,tables]
}

function readManifest(raw) {
  assert.ok(raw.length>=52 && raw.length<=4148)
  assert.equal(raw.readUInt32BE(0),1)
  const size=Number(raw.readBigUInt64BE(4)), width=raw.readUInt32BE(12), n=raw.readUInt32BE(16)
  assert.ok(size>0 && size<=1048576 && width===8192 && n===Math.ceil(size/width))
  assert.equal(raw.length,52+32*n)
  const blocks=Array.from({length:n},(_,i)=>raw.subarray(52+32*i,84+32*i))
  return {size,state:raw.subarray(20,52),blocks,root:hash(tag('W3-MANIFEST'),raw)}
}

function manifest(raw) {
  assert.ok(raw.length>0 && raw.length<=1048576)
  const chunks=[]
  for(let i=0;i<raw.length;i+=8192) chunks.push(raw.subarray(i,i+8192))
  const encoded=Buffer.alloc(52+32*chunks.length)
  encoded.writeUInt32BE(1,0)
  encoded.writeBigUInt64BE(BigInt(raw.length),4)
  encoded.writeUInt32BE(8192,12)
  encoded.writeUInt32BE(chunks.length,16)
  hash(tag('W3-STATE'),raw).copy(encoded,20)
  chunks.forEach((b,i)=>hash(tag('W3-BLOCK'),b).copy(encoded,52+32*i))
  return {...readManifest(encoded),encoded}
}

function assemble(m,source,omit=false) {
  const store=new Map()
  for(let i=0;i<m.blocks.length;i++) {
    if(omit && i===m.blocks.length-1) continue
    const block=source.subarray(i*8192,Math.min(source.length,(i+1)*8192))
    store.set(hex(hash(tag('W3-BLOCK'),block)),block)
  }
  const parts=m.blocks.map((digest,i)=>{
    const b=store.get(hex(digest))
    assert.ok(b && b.length===Math.min(8192,m.size-i*8192))
    assert.deepEqual(hash(tag('W3-BLOCK'),b),digest)
    return b
  })
  const result=Buffer.concat(parts)
  assert.equal(result.length,m.size)
  assert.deepEqual(hash(tag('W3-STATE'),result),m.state)
  return result
}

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
  if (snapshot) assert.deepEqual(state,manifest(snapshot).root)
  return [hash(tag('W3-NEXT'),config,big(end),root),end]
}

function exportState(r) {
  const allocations = [], decisions = []
  for (const [k,d] of r.decisions) {
    const actor='wrp:agent:'+k.slice(0,64), op=k.slice(65)
    if (d.status==='COMMITTED') allocations.push([actor,op,bytes(d.g),d.n])
    const digest = d.requestHash
    decisions.push([decisions.length+1,r.scope[1],r.scope[2],actor,op,digest,d.status])
  }
  const tables = [
    [[1,...r.scope,r.balance]], [...r.used].map(([k,n])=>[bytes(k),n]),
    [...r.revoked].map(k=>[bytes(k)]),allocations,decisions,
    [...r.out.values()],[...r.incoming.values()]
  ].map(canonical)
  return Buffer.concat([frame([3,plan,name,tables.map(t=>t.length)]),
                        ...tables.flatMap(t=>t.map(frame))])
}

function resume(raw) {
  const r = make()
  const [version,planId,region,tables] = unframe(raw)
  assert.equal(version,3n)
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
  assert.deepEqual(results,['DENIED','REJECTED','ID_CONFLICT'])
  equal(r.apply(['audit']),vector.view)
  assert.equal(r.balance,16n)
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
  const descriptor = manifest(snapshot)
  assert.deepEqual(descriptor.encoded,bytes(segment.manifest))
  const decoded = readManifest(descriptor.encoded)
  assert.deepEqual(assemble(decoded,snapshot),snapshot)
  assert.throws(()=>assemble(decoded,snapshot,true))
  const brokenManifest = Buffer.from(descriptor.encoded)
  brokenManifest[51]^=1
  assert.throws(()=>assemble(readManifest(brokenManifest),snapshot))
  assert.throws(()=>readManifest(Buffer.concat([descriptor.encoded,Buffer.from([0])])))
  const [next,end] = advance(config,position,header,snapshot)
  assert.equal(end,position+BigInt(log.length))
  assert.throws(()=>advance(next,end,header,snapshot))
  config=next
  position=end
}
assert.equal(Number(position)+applyTail(state,config),vector.position)
assert.equal(vector.position,245)
assert.equal(position,242n)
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
assert.ok(latest.length>65536)
assert.equal(latest.length,vector.snapshot_bytes)
assert.deepEqual(vector.summary,{available:76,reserved:24,in_transit:0})
console.log('PASS: Node.js W3 independent manifest, framed state, full replay and compact recovery, 245 entries')

// C1 shares the W3 test group and wire format. Independently reconstruct the cutoff.
function verifyControl() {
  const v=JSON.parse(readFileSync(new URL('../../specs/v0.6/control-capacity-1.json',import.meta.url)))
  for (const k of ['group','owner','allocation']) assert.equal(v[k],vector[k])
  const [term,entries,proof]=decode(bytes(v.certificate))
  const seal=entries.pop()
  const header=bytes(v.header)
  equal([term,seal,proof],decode(header))
  assert.equal(term,3n)
  assert.equal(v.ordinary,25)
  assert.equal(entries.length,v.ordinary+2)
  assert.deepEqual(entries.reduce(link,hash(tag('W1-ROOT'),genesis)),decode(seal)[2])
  const r=make()
  let used=0
  for (const [i,entry] of entries.entries()) {
    const message=decode(entry)
    if(i===v.ordinary) {
      const extra=bytes(v.refused)
      assert.equal(decode(extra)[0],'reserve')
      assert.ok(used+extra.length+1040+128>12288 && used+extra.length+128<=12288)
      // This operation would otherwise have passed the business checks.
      const copy=resume(exportState(r))
      assert.equal(copy.apply(decode(extra)),'COMMITTED')
    }
    used+=entry.length
    if(i<v.ordinary) {
      assert.equal(message[0],'reserve')
      assert.equal(r.apply(message),'COMMITTED')
      assert.ok(used+1040+128<=12288 && i+1<=126)
      assert.ok(exportState(r).length+40<=1048576 && r.revoked.size<4096)
    } else {
      assert.equal(message[0],'revoke')
      assert.equal(r.apply(message),'ok')
      assert.ok(entry.length<=1040 && used+128<=12288 && i+1<=127)
    }
  }
  assert.equal(r.revoked.size,2)
  assert.ok(seal.length<=128 && used+seal.length<=12288)
  const raw=bytes(v.snapshot)
  assert.deepEqual(exportState(r),raw)
  const [next,pos]=advance(genesis,0n,header,raw)
  assert.equal(pos,27n)
  const [last,tail,signatures]=decode(bytes(v.tail))
  assert.equal(tail.length,1)
  votes(next,last,1n,tail.reduce(link,hash(tag('W1-ROOT'),next)),signatures)
  const recovered=resume(raw)
  assert.equal(recovered.apply(decode(tail[0])),'DENIED')
  assert.equal(recovered.balance,15n)
  assert.deepEqual(exportState(recovered),raw)
  console.log('PASS: Node.js C1 cutoff, two revocations, signed seal, restored denial, log bytes',used)
}
verifyControl()
