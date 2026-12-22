// Independent FS1 audit for the four-frame signed fixture.
import {readFileSync} from 'node:fs'
import assert from 'node:assert/strict'
import {bytes,hex,hash,valid} from './escrow_oracle.mjs'
import {cbor,decode} from './check_wire.mjs'

const tag = name => Buffer.from('WRP-'+name+'\0')
const link = (h,e) => hash(tag('W1-LINK'),h,hash(e))
const fixture = JSON.parse(readFileSync(process.argv[2]))
const pin = process.argv[3]
const expected = [
  [[0,1,1,'take',0],[1,1,1,'take',0],[2,1,1,'take',0]],
  [[1,2,2,'take',1],[2,2,2,'take',1],[3,1,2,'revoke',1]],
  [[1,3,3,'take',2],[0,4,3,'shoot',2],[2,3,3,'shoot',0],[0,3,3,'take',2]],
  [[1,4,4,'take',2],[2,4,4,'take',2]]
]

function audit(data) {
  const [plan,fields] = decode(bytes(data.binding))
  const [scope,region,members,writers] = fields
  assert.deepEqual(scope,hash(tag('FS1-PLAN'),hash(tag('F2-PLAN'),cbor(plan))))
  assert.equal(region,'A')
  assert.deepEqual([plan.length,members.length,writers.length],[5,3,2])
  assert.equal(new Set([...plan,...members,...writers].map(hex)).size,10)
  const origin=hash(tag('W1-GROUP'),cbor(fields))
  assert.equal(hex(origin),pin)
  let config=hash(tag('W2-GENESIS'),origin), position=0n
  const items=[-1,-1,-1], alive=[true,true,true], counters=[0n,0n,0n,0n]
  let revoked=false, budget=2
  assert.equal(data.seals.length,3)
  for(const [i,[raw,body]] of [...data.seals,[data.active,null]].entries()){
    const [term,entries,votes]=decode(bytes(raw))
    assert.equal(term,[2n,2n,1n,1n][i])
    assert.equal(entries.length,[3,4,4,2][i])
    const start=hash(tag('W1-ROOT'),config)
    const root=entries.reduce(link,start)
    const seen=new Set()
    for(const [signer,msg,sig] of votes){
      assert.ok(members.some(m=>m.equals(signer)) && !seen.has(hex(signer)))
      seen.add(hex(signer))
      assert.deepEqual(msg,[config,term,BigInt(entries.length),root])
      assert.ok(valid(signer,'W1-VOTE',msg,sig))
    }
    assert.ok(seen.size>=2)
    const business=i===3?entries:entries.slice(0,-1)
    const packets=[], commands=[]
    for(const record of business.slice(0,-1)){
      const [verb,batch]=decode(record)
      assert.equal(verb,'admit')
      assert.deepEqual(batch,batch.slice().sort(Buffer.compare))
      for(const packet of batch){
        const [message,sig]=decode(packet)
        const [bound,command]=message
        assert.deepEqual(bound,origin)
        assert.ok(valid(plan[1+Number(command[0])],'F2-INPUT',message,sig))
        assert.ok(command[1]>counters[command[0]])
        packets.push(packet)
        commands.push(command)
      }
    }
    const canonical=c=>hex(cbor(c))
    assert.deepEqual(commands.map(canonical).sort(),expected[i].map(canonical).sort())
    assert.deepEqual(decode(business.at(-1)),['close',BigInt(i+1),
      hash(tag('F2-SET'),cbor(packets.sort(Buffer.compare)))])
    const priority=a=>a===3n?-1:(Number(a)+3-i)%3
    const before=alive.slice()
    commands.sort((a,b)=>priority(a[0])-priority(b[0])||Number(a[1]-b[1]))
    for(const [a,op,,verb,x] of commands){
      counters[a]=op
      if(verb==='revoke'){revoked=true; continue}
      if((a===1n && revoked)||!before[a]) continue
      if(verb==='take' && items[x]===-1 && budget){items[x]=Number(a); budget--}
      if(verb==='shoot' && before[x]) alive[x]=false
    }
    const state=[i+1,budget,items,alive,revoked,counters]
    if(i===3){
      assert.deepEqual(cbor(data.final),cbor(state))
      continue
    }
    position+=BigInt(business.length)
    const snapshot=cbor(['FS1',origin,position,state])
    assert.equal(hex(snapshot),body)
    assert.deepEqual(decode(entries.at(-1)),['seal',position,business.reduce(link,start),
      hash(tag('W2-STATE'),snapshot)])
    const n=Buffer.alloc(8)
    n.writeBigUInt64BE(position)
    config=hash(tag('W2-NEXT'),config,n,root)
  }
}

audit(fixture)
for(const kind of ['body','order','tail','counter']){
  const bad=structuredClone(fixture)
  if(kind==='body') bad.seals[0][1]=bad.seals[1][1]
  if(kind==='order') bad.seals.reverse()
  if(kind==='tail') bad.active=bad.seals[2][0]
  if(kind==='counter') bad.final[5][0]=0
  assert.throws(()=>audit(bad))
}
console.log('PASS: independent FS1 votes, 12 actor signatures, 3 snapshots, 4 frames, 4 negative cases')
