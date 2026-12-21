// Independent F2-R1 wire check for the 55 forward pairs in the ten-step fixture.
import assert from 'node:assert/strict'
import {readFileSync} from 'node:fs'
import {cbor,decode} from './check_wire.mjs'
import {bytes,hex,hash,valid} from './escrow_oracle.mjs'

const tag = name => Buffer.from('WRP-'+name+'\0')
const {binding,commits,pages} = JSON.parse(readFileSync(process.argv[2]))
const [plan,fields] = decode(bytes(binding))
assert.deepEqual(fields[0],hash(tag('F2-PLAN'),cbor(plan)))
const config = hash(tag('W1-GROUP'),cbor(fields))
const members = fields[2].map(hex)
const chain = entries => entries.reduce((root,e)=>hash(tag('W1-LINK'),root,hash(e)),
                                        hash(tag('W1-ROOT'),config))
const bases = [[0n,[]], ...commits.map(s=>decode(bytes(s)))]
assert.equal(commits.length,10)
assert.equal(hex(chain(bases.at(-1)[1])),process.argv[3])
const seen = new Set()
function verify(start, page){
  const [baseTerm,prior] = bases[start]
  const [request,term,suffix,proof] = page
  assert.equal(page.length,4)
  assert.deepEqual(decode(request),['wrp-f2-subscription/1',config,baseTerm,BigInt(prior.length),chain(prior)])
  assert.ok(term>=baseTerm && term>0n && Array.isArray(suffix))
  const history=prior.concat(suffix)
  assert.ok(history.length<=128 && history.every(e=>Buffer.isBuffer(e) && e.length>0 && e.length<=2048))
  assert.ok(history.reduce((n,e)=>n+e.length,0)<=12288)
  const root=chain(history)
  const voters=new Set()
  for(const [member,body,signature] of proof){
    assert.ok(members.includes(hex(member)) && !voters.has(hex(member)))
    voters.add(hex(member))
    assert.deepEqual(body,[config,term,BigInt(history.length),root])
    assert.ok(valid(member,'W1-VOTE',body,signature))
  }
  assert.ok(voters.size>=2)
  return hex(cbor([term,history,proof]))
}
for(const [start,end,encoded] of pages){
  assert.ok(Number.isInteger(start) && Number.isInteger(end) && start>=0 && start<=end && end<10)
  const page=decode(bytes(encoded))
  assert.equal(verify(start,page),commits[end])
  seen.add(start+','+end)
  const [cursor,term,suffix,proof]=page
  assert.throws(()=>verify(start,[cursor,term,suffix,proof.slice(0,1)]))
  if(suffix.length) assert.throws(()=>verify(start,[cursor,term,suffix.slice(1),proof]))
}
assert.equal(seen.size,55)
console.log('PASS: Node F2-R1 reconstructed 55 signed certificates and rejected partial proofs')
