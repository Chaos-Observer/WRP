// Verify the additional range attestations against the complete O1 replay.
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { pins } from './check_ordered.mjs'
import { bytes,hash,valid } from './escrow_oracle.mjs'
import { cbor,decode } from './check_wire.mjs'

const vector=name=>JSON.parse(readFileSync(new URL('../../specs/v0.6/'+name,import.meta.url)))
const rc=vector('receipts-1.json')
assert.equal(rc.profile,'WRP-O1-RC1/1')
assert.equal(rc.source,'ordered-1.json')
const o=vector(rc.source)
const [scope,,keys]=decode(bytes(o.group)), [,agent]=decode(bytes(o.plan))
const tag=s=>Buffer.from('WRP-'+s+'\0')
const genesis=hash(tag('O1-GENESIS'),hash(tag('W1-GROUP'),bytes(o.group)))
const source=pins.get(67n)
const original=i=>source.raw.subarray(116+(i-1)*49,116+i*49)
const leaf=row=>hash(Buffer.of(0),row)
const join=(a,b)=>hash(Buffer.of(1),a,b)
const ranges=new Map()

function verify(sample,raw) {
  const {seq}=sample
  const [verb,envelope]=decode(bytes(sample.request))
  const [request,signature]=decode(envelope)
  assert.ok(valid(agent,'O1-ACTION',request,signature))
  const [binding,action,start,items]=request
  assert.deepEqual([binding,verb,action],[scope,'consume','consume'])
  assert.ok(items.length===16 && BigInt(seq)>=start && BigInt(seq)<start+16n)
  assert.ok(raw.length<=1536)
  const [cert,row,path]=decode(raw)
  assert.deepEqual(raw,cbor([cert,row,path]))
  assert.ok(cert.length<=1024 && row.length===49)
  const [body,votes]=decode(cert)
  const [lo,hi]=seq<=257?[1,257]:[258,1008]
  const root=body[8]
  assert.deepEqual(body,[1n,genesis,scope,67n,source.config,source.manifest,BigInt(lo),BigInt(hi),root])
  assert.ok(votes.length>=2 && votes.length<=3)
  let previous=Buffer.alloc(0)
  for(const [key,sig] of votes) {
    assert.ok(keys.some(k=>k.equals(key)) && key.compare(previous)>0)
    assert.ok(valid(key,'O1-RC1-RANGE',body,sig))
    previous=key
  }
  assert.equal(row.readBigUInt64BE(),BigInt(seq))
  assert.deepEqual(items[seq-Number(start)],[row.subarray(8,40),row.readBigUInt64BE(40)])
  // Fold from leaves upwards, promoting an unpaired node to the next level.
  let index=seq-lo,width=hi-lo+1,acc=leaf(row),used=0
  while(width>1) {
    if((index^1)<width) {
      const sibling=path[used++]
      assert.equal(sibling.length,32)
      acc=index%2?join(sibling,acc):join(acc,sibling)
    }
    width=Math.ceil(width/2)
    index=Math.floor(index/2)
  }
  assert.equal(used,path.length)
  assert.deepEqual(acc,root)
  assert.deepEqual(row,original(seq))
  assert.equal(sample.status,row[48]?'COMMITTED':'REJECTED')
  if(ranges.has(lo)) assert.deepEqual(ranges.get(lo).cert,cert)
  ranges.set(lo,{hi,root,cert})
}

assert.deepEqual(rc.samples.map(x=>x.seq),[1,64,256,257,258,1008])
for(const sample of rc.samples) {
  const raw=bytes(sample.receipt)
  verify(sample,raw)
  for(const i of [0,1,2]) {
    const proof=decode(Buffer.from(raw))
    const target=i===2?proof[2][0]:proof[i]
    target[target.length-1]^=1
    assert.throws(()=>verify(sample,cbor(proof)))
  }
}
let archive=0,committed=0
const lengths=[]
for(const [lo,{hi,root,cert}] of ranges) {
  const rows=Array.from({length:hi-lo+1},(_,i)=>original(lo+i))
  archive+=cert.length+rows.length*49
  const levels=[rows.map(leaf)]
  while(levels.at(-1).length>1) {
    const nodes=levels.at(-1),next=[]
    for(let i=0;i<nodes.length;i+=2) next.push(i+1<nodes.length?join(nodes[i],nodes[i+1]):nodes[i])
    levels.push(next)
  }
  assert.deepEqual(levels.at(-1)[0],root)
  rows.forEach((row,i)=>{
    const path=[]
    committed+=row[48]
    for(const nodes of levels) {
      if((i^1)<nodes.length) path.push(nodes[i^1])
      i=Math.floor(i/2)
    }
    lengths.push(cbor([cert,row,path]).length)
  })
}
assert.deepEqual(rc.metrics,{queries:lengths.length,committed,rejected:lengths.length-committed,
  min_bytes:Math.min(...lengths),max_bytes:Math.max(...lengths),archive_bytes:archive,
  balance:o.measurements.at(-1).balance})
console.log('PASS: Node.js O1-RC1, two roots, 1008 rows, six signed examples, 18 corruptions rejected')
