// FS1-R1 wire oracle. Run audit_frame_stream.mjs separately on the same evidence for game rules.
import assert from 'node:assert/strict'
import {readFileSync} from 'node:fs'
import {bytes,hex,hash,valid} from './escrow_oracle.mjs'
import {cbor,decode} from './check_wire.mjs'

const tag = s=>Buffer.from('WRP-'+s+'\0')
const chain=(config,history)=>history.reduce((prev,entry)=>hash(tag('W1-LINK'),prev,hash(entry)),
                                           hash(tag('W1-ROOT'),config))
const fixture = JSON.parse(readFileSync(process.argv[2]))
const pin=process.argv[3]
function check(data){
  const [,fields]=decode(bytes(data.binding))
  const origin=hash(tag('W1-GROUP'),cbor(fields))
  assert.equal(hex(origin),pin)
  const members=fields[2].map(hex)
  const ends=[...data.seals.map(pair=>pair[0]),data.active]
  assert.equal(ends.length,4)
  assert.equal(data.publications.length,11)
  assert.equal(data.pages.length,11)
  let config=hash(tag('W2-GENESIS'),origin), start=0n, term=0n, prefix=[], index=0
  for(const [i,raw] of data.publications.entries()){
    const [query,high,suffix,proof]=decode(bytes(data.pages[i]))
    assert.deepEqual(decode(query),['wrp-fs1-resume/1',config,start,term,BigInt(prefix.length),chain(config,prefix)])
    assert.equal(hex(cbor([high,prefix.concat(suffix),proof])),ends[index])
    const [next,history,votes]=decode(bytes(raw))
    assert.ok(next>0n && next>=term && next<2n**63n)
    assert.ok(next!==term || history.length>prefix.length)
    assert.deepEqual(history.slice(0,prefix.length),prefix)
    assert.deepEqual(prefix.concat(suffix).slice(0,history.length),history)
    const root=chain(config,history)
    const signers=new Set()
    for(const [member,body,sig] of votes){
      assert.ok(members.includes(hex(member)) && !signers.has(hex(member)))
      assert.deepEqual(body,[config,next,BigInt(history.length),root])
      assert.ok(valid(member,'W1-VOTE',body,sig))
      signers.add(hex(member))
    }
    assert.ok(signers.size>=2)
    if(decode(history.at(-1))[0]==='seal'){
      assert.equal(raw,ends[index++])
      start+=BigInt(history.length-1)
      const n=Buffer.alloc(8)
      n.writeBigUInt64BE(start)
      config=hash(tag('W2-NEXT'),config,n,root)
      term=0n
      prefix=[]
    }else{
      term=next
      prefix=history
    }
  }
  assert.equal(index,3)
  assert.equal(data.publications.at(-1),data.active)
}
check(fixture)
for(const field of ['publications','pages']){
  const changed=structuredClone(fixture)
  changed[field].reverse()
  assert.throws(()=>check(changed))
}
console.log('PASS: independent FS1-R1 11 certified publications, 11 cursor-bound pages, 3 successors')
