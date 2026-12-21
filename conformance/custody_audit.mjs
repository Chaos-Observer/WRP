// Independent FW1-C1 verifier. Pinned public keys are a separate host input.
import {createHash,createPublicKey,verify} from 'node:crypto'
import {readFileSync} from 'node:fs'
import assert from 'node:assert/strict'
import {fileURLToPath} from 'node:url'
import {resolve} from 'node:path'

const check=(v)=>{if(!v)throw Error('invalid custody evidence')}
const bytes=v=>Buffer.from(JSON.stringify(v),'utf8')
const hash=v=>createHash('sha256').update(bytes(v)).digest('hex')
const sized=(a,n)=>Array.isArray(a)&&a.length===n
const token=s=>typeof s==='string'&&/^[A-Za-z0-9_-]{1,64}$/.test(s)
const hex=(s,n)=>typeof s==='string'&&s.length===n&&/^[a-f0-9]+$/.test(s)
function signed(key,row){
  check(hex(key,64)&&sized(row,2)&&hex(row[1],128))
  const k=createPublicKey({key:Buffer.from('302a300506032b6570032100'+key,'hex'),format:'der',type:'spki'})
  check(verify(null,Buffer.concat([Buffer.from('WRP-FW1-C1\x00'),bytes(row[0])]),k,Buffer.from(row[1],'hex')))
  return row[0]
}
export function audit(pins,raw){
  check(raw.length>0&&raw.length<=65536)
  const chain=JSON.parse(raw.toString('utf8'))
  check(sized(chain,2)&&bytes(chain).equals(raw))
  const domains=Object.keys(pins).sort()
  check(domains.length>=2&&domains.length<=32&&domains.every(k=>token(k)&&hex(pins[k],64))
    &&new Set(Object.values(pins)).size===domains.length)
  const scope=hash(domains.map(k=>[k,pins[k]]))
  const [origin,steps]=chain
  check(sized(origin,2)&&sized(origin[0],6)&&Array.isArray(steps)&&steps.length<=32)
  const [verb,profile,issuer,asset,owner,policy]=origin[0]
  check(verb==='issue'&&profile==='FW1-C1'&&token(issuer)&&domains.includes(issuer)&&token(asset)&&token(owner)&&hex(policy,64))
  signed(pins[issuer],origin)
  const root=hash(origin),seen=new Set()
  let head=root,holder=issuer
  for(const [g,pair] of steps.entries()){
    check(sized(pair,2))
    const [lock,final]=pair
    const body=signed(pins[holder],lock)
    check(sized(body,8))
    const [kind,id,prev,a,b,generation,tx,cfg]=body
    check(kind==='lock'&&id===root&&prev===head&&a===holder&&token(b)&&domains.includes(b)&&a!==b
      &&generation===g&&hex(tx,32)&&!seen.has(tx)&&scope===cfg)
    seen.add(tx)
    const result=signed(pins[b],final)
    check(sized(result,3)&&result[0]==='final'&&['accept','reject'].includes(result[1])&&result[2]===hash(lock))
    if(result[1]==='accept')holder=b
    head=hash(pair)
  }
  return {holder,head,steps:steps.length}
}

if(resolve(process.argv[1])===fileURLToPath(import.meta.url)){
  const fixture=JSON.parse(readFileSync(process.argv[2],'utf8'))
  const {pins,chain}=fixture
  const result=audit(pins,bytes(chain))
  assert.equal(result.holder,'A')
  assert.equal(result.steps,4)
  const bad=structuredClone(chain)
  bad[1][0][1][0][1]='reject'
  for(const raw of [bytes(bad),bytes([chain[0],chain[1].slice(1)]),Buffer.concat([bytes(chain),Buffer.from(' ')])]){
    assert.throws(()=>audit(pins,raw))
  }
  assert.throws(()=>audit({...pins,B:pins.C},bytes(chain)))
  for(const [name,example] of Object.entries(fixture.invalid||{})){
    assert.throws(()=>audit(pins,bytes(example)),Error,name)
  }
  console.log('PASS independent Node verification',JSON.stringify(result))
}
