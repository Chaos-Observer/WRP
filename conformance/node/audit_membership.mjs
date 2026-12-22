// M1 offline audit, pinned by the last successor chain root.
import assert from 'node:assert/strict'
import {readFileSync} from 'node:fs'
import {cbor,decode} from './check_wire.mjs'
import {bytes,hex,hash,valid} from './escrow_oracle.mjs'

const tag=name=>Buffer.from('WRP-'+name+'\0')
const data=JSON.parse(readFileSync(process.argv[2]))
const pin=process.argv[3]
assert.match(pin,/^[a-f0-9]{64}$/)
const [plan,fields]=decode(bytes(data.binding))
const [scope,region,members,writers]=fields
assert.deepEqual(scope,hash(tag('O1-PLAN'),cbor(plan)))
assert.equal(region,'A')
assert.equal(plan[4],100n)
const old=hash(tag('M1-ORIGIN'),hash(tag('W1-GROUP'),cbor(fields)))
const u64=n=>{const b=Buffer.alloc(8);b.writeBigUInt64BE(BigInt(n));return b}
function cursor(group,history){
  return history.reduce((h,e)=>hash(tag('W1-LINK'),h,hash(e)),hash(tag('W1-ROOT'),group))
}
function votes(group,keys,cert,indices){
  const [term,entries,proof]=cert
  const root=cursor(group,entries)
  const seen=[]
  for(const [member,body,sig] of proof){
    seen.push(keys.findIndex(k=>k.equals(member)))
    assert.deepEqual(body,[group,term,BigInt(entries.length),root])
    assert.ok(valid(member,'W1-VOTE',body,sig))
  }
  assert.deepEqual(seen.sort(),indices)
  return root
}
function replay(entries,outcomes){
  const rows=[],results=[]
  let balance=100n
  for(const raw of entries){
    const [verb,env]=decode(raw)
    const [body,sig]=decode(env)
    assert.ok(valid(plan[1],'O1-ACTION',body,sig))
    const [binding,op,i,batch]=body
    assert.deepEqual([binding,verb,op,batch.length],[scope,'consume','consume',1])
    const [[id,n]]=batch
    assert.ok(n>0n && n<2n**63n)
    assert.deepEqual(id,Buffer.alloc(32,Number(i)))
    if(i<=BigInt(rows.length)){
      results.push(rows[Number(i)-1].readBigUInt64BE(40)===n?'replay':'conflict')
    }else{
      assert.equal(i,BigInt(rows.length+1))
      const ok=n<=balance
      if(ok) balance-=n
      rows.push(Buffer.concat([u64(i),id,u64(n),Buffer.of(Number(ok))]))
      results.push(ok?'spent':'rejected')
    }
  }
  assert.deepEqual(results,outcomes)
  return Buffer.concat([Buffer.from('WRO1'),scope,...[100,balance,0,rows.length,0,0].map(u64),
    hash(tag('O1-ROOT'),scope),...rows])
}
function audit(bridge,commits,snapshots){
  const [packet,receipts]=decode(bridge)
  const [raw,body,signature]=decode(packet)
  const cert=decode(raw)
  assert.equal(cert[0],1n)
  const root=votes(old,members,cert,[0,1,2])
  const snapshot=replay(cert[1],['spent','spent'])
  assert.equal(snapshot.readBigUInt64BE(44),68n)
  assert.deepEqual(body,[1n,old,1n,2n,root,hash(snapshot),body[6]])
  assert.ok(valid(plan[3],'M1-OWNER',body,signature))
  const next=body[6][2]
  assert.deepEqual(body[6],[scope,region,[members[0],members[1],next[2]],writers])
  assert.equal(new Set([...members,next[2],...writers].map(hex)).size,6)
  assert.equal(receipts.length,2)
  for(const [i,[k,sig]] of receipts.entries()){
    assert.deepEqual(k,members[i])
    assert.ok(valid(k,'M1-RETIRED',body,sig))
  }
  const successor=hash(tag('M1-NEXT'),cbor(body))
  const [late,minority]=decode(bytes(data.minority))
  const [request,sig]=decode(late)
  assert.ok(valid(writers[0],'W1-WRITER',request,sig))
  assert.deepEqual(request,[old,1n,'append',[...cert[1],request[3][2]],cert[2]])
  votes(old,members,[1n,request[3],[minority]],[2])
  assert.equal(commits.length,7)
  let prior=[],end
  for(const [i,c] of commits.entries()){
    const [term,h]=c
    assert.equal(term,i<5?1n:2n)
    assert.equal(h.length,[0,1,2,3,4,4,5][i])
    assert.deepEqual(h.slice(0,prior.length),prior)
    end=votes(successor,next,c,i<5?[1,2]:[0,1,2])
    prior=h
  }
  assert.equal(hex(end),pin)
  const final=replay([...cert[1],...prior],['spent','spent','replay','conflict','rejected','spent','replay'])
  assert.equal(final.readBigUInt64BE(44),62n)
  assert.deepEqual(snapshots,Array(3).fill(hex(final)))
}
const bridge=bytes(data.bridge)
const commits=data.commits.map(x=>decode(bytes(x)))
audit(bridge,commits,data.snapshots)
const [packet,proof]=decode(bridge)
for(const p of [proof.slice(1),[proof[0],proof[0]]])assert.throws(()=>audit(cbor([packet,p]),commits,data.snapshots))
assert.throws(()=>audit(bridge,commits.slice(1),data.snapshots))
assert.throws(()=>audit(bridge,commits,Array(3).fill('00')))
console.log('PASS: M1 owner, retirement quorum, isolated old vote, 7 successor certificates, 3 snapshots, balance 62')
