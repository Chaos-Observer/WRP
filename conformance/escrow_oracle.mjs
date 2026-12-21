// Independent E1 state machine for published test keys only.
import assert from 'node:assert/strict'
import { createHash, createPrivateKey, createPublicKey, sign, verify } from 'node:crypto'
import { cbor, decode } from './check_wire.mjs'

export const bytes = x => Buffer.from(x,'hex')
export const hex = x => x.toString('hex')
export const hash = (...parts) => createHash('sha256').update(Buffer.concat(parts)).digest()
const prefix = name => Buffer.from('WRP-'+name+'\0','ascii')
export const key = n => createPrivateKey({format:'der',type:'pkcs8',
  key:Buffer.concat([bytes('302e020100300506032b657004220420'),Buffer.alloc(32,n)])})
export const pub = privateKey => createPublicKey(privateKey).export({format:'der',type:'spki'}).subarray(-32)
export function valid(signer,name,body,sig) {
  const pinned = createPublicKey({format:'der',type:'spki',key:Buffer.concat([bytes('302a300506032b6570032100'),signer])})
  return Buffer.isBuffer(sig) && sig.length===64 &&
    verify(null,Buffer.concat([prefix(name),cbor(body)]),pinned,sig)
}
function signed(privateKey,name,body) {
  return cbor([body,sign(null,Buffer.concat([prefix(name),cbor(body)]),privateKey)])
}
function read(raw,name,signer,length) {
  assert.ok(raw.length<=1024)
  const env = decode(raw)
  assert.ok(Array.isArray(env) && env.length===2)
  const [body,sig] = env
  assert.ok(Array.isArray(body) && body.length===length)
  return valid(signer,name,body,sig) ? body : null
}
const base = ['wrp:principal:alice','wrp:world:sample','wrp:domain:inventory','workshop-1','alloy-unit@1','reserve']
const isId = value => typeof value==='string' && /^[!-~]{1,128}$/.test(value)
const units = n => typeof n==='bigint' && n>0n && n<2n**63n
const regions = ['A','B','C']
const compare = (a,b) => a<b ? -1 : a>b ? 1 : 0

export class Region {
  constructor(name,owner,manifest) {
    this.name = name
    this.owner = owner
    assert.deepEqual(owner,pub(key(1)))
    const [scope,nonce,total,rows] = read(manifest,'E1-PLAN',owner,4)
    assert.deepEqual(scope,base)
    assert.equal(nonce.length,32)
    assert.equal(total,100n)
    assert.deepEqual(rows,regions.map((r,i)=>[r,pub(key(i+3)),[40n,35n,25n][i]]))
    this.secret = key(regions.indexOf(name)+3)
    this.keys = new Map(rows.map(([r,k])=>[r,k]))
    this.plan = hash(manifest)
    this.scope = [...base]
    this.scope[3] = 'e1-'+hex(this.plan)+'-'+name
    this.balance = rows.find(([r])=>r===name)[2]
    this.out = new Map()
    this.incoming = new Map()
    this.decisions = new Map()
    this.used = new Map()
    this.revoked = new Set()
  }

  apply([task,a,b,c]) {
    if (task==='spend' || task==='reserve') {
      const grant = read(a,'A1-ISSUE',this.owner,6)
      if (!grant) return 'signature'
      const [scope,agent,nonce,limit,start,end] = grant
      if (!cbor(scope).equals(cbor(this.scope))) return 'scope'
      assert.ok(nonce.length===32 && agent.length===32 && !agent.equals(this.owner) && units(limit))
      const request = read(b,'A1-USE',agent,3)
      if (!request) return 'signature'
      const [id,op,n] = request
      assert.deepEqual(id,hash(a))
      assert.ok(isId(op) && units(n))
      const g = hex(id), k = hex(hash(agent))+'/'+op
      if (this.revoked.has(g) || !(start<=1800000000000n && end>1800000000000n)) return 'DENIED'
      const prior = this.decisions.get(k)
      const amount = Buffer.alloc(8)
      amount.writeBigUInt64BE(n)
      const requestHash = hex(hash(prefix('A1-SPEND'),id,amount))
      if (prior) return prior.requestHash===requestHash ? prior.status : 'ID_CONFLICT'
      const spent = this.used.get(g) ?? 0n
      const ok = spent+n<=limit && this.balance>=n
      if (ok) {
        this.used.set(g,spent+n)
        this.balance -= n
      }
      const status = ok ? 'COMMITTED' : 'REJECTED'
      this.decisions.set(k,{g,n,status,requestHash})
      return status
    }
    if (task==='revoke') {
      const [scope,g] = read(a,'A1-REVOKE',this.owner,2)
      assert.deepEqual(scope,this.scope)
      this.revoked.add(hex(g))
      return 'ok'
    }
    if (task==='send') {
      if (!units(c) || c>100n || !isId(b) || a===this.name || !this.keys.has(a)) return 'transfer'
      const row = this.out.get(b)
      if (row && (row[1]!==a || row[2]!==c)) return 'ID_CONFLICT'
      if (!row) {
        const ok = this.balance>=c
        if (ok) this.balance -= c
        this.out.set(b,[b,a,c,ok?'PENDING':'REJECTED'])
      }
      if (this.out.get(b)[3]==='REJECTED') return 'REJECTED'
      return hex(signed(this.secret,'E1-MOVE',[this.plan,this.name,a,b,c]))
    }
    if (task==='accept' || task==='receive' || task==='ack') {
      const ack = task==='ack'
      const body = read(b,ack?'E1-ACK':'E1-MOVE',this.keys.get(a),5)
      if (!body) return 'signature'
      const [plan,src,dest,op,n] = body
      if (!plan.equals(this.plan) || src!==(ack?this.name:a) || dest!==(ack?a:this.name)) return 'route'
      assert.ok(src!==dest && isId(op) && units(n) && n<=100n)
      if (ack) {
        const row = this.out.get(op)
        if (!row || row[1]!==dest || row[2]!==n || row[3]==='REJECTED') return 'receipt'
        row[3]='ACKED'
        return 'ok'
      }
      const k = src+'/'+op
      if (this.incoming.has(k)) {
        if (this.incoming.get(k)[2]!==n) return 'ID_CONFLICT'
      } else {
        this.incoming.set(k,[src,op,n])
        this.balance+=n
        assert.ok(this.balance<=100n)
      }
      return hex(signed(this.secret,'E1-ACK',body))
    }
    const outgoing = [...this.out.values()].filter(r=>r[3]!=='REJECTED').sort((x,y)=>compare(x[0],y[0]))
    if (task==='pending') return outgoing.filter(r=>r[3]==='PENDING').map(([op,d,n])=>
      hex(signed(this.secret,'E1-MOVE',[this.plan,this.name,d,op,n])))
    assert.equal(task,'audit')
    return {plan:hex(this.plan),region:this.name,balance:this.balance,
      used:[...this.used.values()].reduce((x,y)=>x+y,0n),outgoing,
      incoming:[...this.incoming.values()].sort((x,y)=>compare(x[0],y[0])||compare(x[1],y[1]))}
  }
}
