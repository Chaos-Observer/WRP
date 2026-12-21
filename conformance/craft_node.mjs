// Independent v0.6 Craft implementation. Local conformance data and public keys only.
import { createPrivateKey, createPublicKey, createHash, sign, verify } from 'node:crypto'
import { DatabaseSync } from 'node:sqlite'
import { createInterface } from 'node:readline'
import { cbor, decode, input } from './check_wire.mjs'

const client = createPublicKey({type:'spki',format:'der',key:Buffer.from(
  '302a300506032b657003210003a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8','hex')})
const server = createPrivateKey({type:'pkcs8',format:'der',key:Buffer.concat([
  Buffer.from('302e020100300506032b657004220420','hex'),
  Buffer.from(Array.from({length:32},(_,i)=>32+i))])})
const profile='wrp-core-v0.6-test', actor='wrp:principal:alice', domain='wrp:domain:inventory'
const now = 1800000000000n
const hash = raw => createHash('sha256').update(raw).digest('hex')
const id = v => typeof v === 'string' && /^[!-~]{1,128}$/.test(v)
class Invalid extends Error {}
function validate(ok) { if (!ok) throw new Invalid() }

function parse(hex) {
  validate(typeof hex === 'string' && hex.length <= 131072 && /^(?:[a-f0-9]{2})+$/.test(hex))
  const raw = Buffer.from(hex,'hex')
  let frame
  try { frame = decode(raw) } catch { throw new Invalid() }
  validate(Array.isArray(frame) && frame.length===3)
  const [ctx,b,sig]=frame
  const fixed=[0n,profile,'Command',actor,'alice-key-1',domain]
  validate(Array.isArray(ctx) && ctx.length===9 && fixed.every((v,i)=>v===ctx[i]) &&
    id(ctx[6]) && typeof ctx[7]==='bigint' && typeof ctx[8]==='bigint' &&
    ctx[7]>=0n && ctx[7]<=now && now<ctx[8] && ctx[8]-ctx[7]<=60000n &&
    Buffer.isBuffer(sig) && sig.length===64 && verify(null,input(ctx,b),client,sig))
  validate(b && Object.getPrototypeOf(b)===null && Object.keys(b).length===7 &&
    ['action','actor','domain','epoch','operation','recipe','world'].every(k=>Object.hasOwn(b,k)) &&
    b.action==='Craft' && b.actor===actor && b.domain===domain && b.world==='wrp:world:sample' &&
    id(b.operation) && id(b.recipe) && typeof b.epoch==='bigint' && b.epoch>0n && b.epoch<2n**63n)
  return {msg:ctx[6],raw,b,digest:hash(cbor(b))}
}

const db = new DatabaseSync(process.argv[2])
db.exec('PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA busy_timeout=5000;')
db.exec('BEGIN IMMEDIATE;'+
  'CREATE TABLE IF NOT EXISTS wallet(id INTEGER PRIMARY KEY CHECK(id=1),stock INTEGER CHECK(stock>=0),generation INTEGER,readable INTEGER);'+
  'INSERT OR IGNORE INTO wallet VALUES(1,3,1,1);'+
  'CREATE TABLE IF NOT EXISTS orders(name TEXT PRIMARY KEY,bodyhash TEXT,auth INTEGER,first TEXT,current TEXT);'+
  'CREATE TABLE IF NOT EXISTS log(seq INTEGER PRIMARY KEY,name TEXT REFERENCES orders(name),outcome TEXT, UNIQUE(name,outcome));'+
  'CREATE TABLE IF NOT EXISTS delivery(seq INTEGER PRIMARY KEY REFERENCES log(seq));'+
  'CREATE TABLE IF NOT EXISTS products(source TEXT PRIMARY KEY REFERENCES orders(name)); COMMIT;')
const run = (sql,...args) => db.prepare(sql).run(...args)
const get = (sql,...args) => db.prepare(sql).get(...args)
const rows = sql => db.prepare(sql).all().map(r=>Object.values(r))
const wallet = () => get('SELECT * FROM wallet')
function record(op,state) {
  const seq=run('INSERT INTO log(name,outcome) VALUES (?,?)',op,state).lastInsertRowid
  run('INSERT INTO delivery VALUES (?)',seq)
  return seq
}
function decide({msg,raw,b,digest}) {
  const {stock,generation,readable}=wallet()
  validate(readable)
  const op=b.operation
  const prior=get('SELECT bodyhash,first,seq FROM orders JOIN log USING(name) WHERE name=? AND first=outcome',op)
  let state, position
  if (prior) {
    if (prior.bodyhash===digest) {
      state=prior.first
      position=prior.seq
    } else {
      state='ID_CONFLICT'
      position=0
    }
  } else {
    if (b.epoch!==BigInt(generation)) state='DENIED'
    else if (b.recipe!=='orbital-panel@1') state='RULE_MISMATCH'
    else if (stock<3) state='INSUFFICIENT_QUANTITY'
    else {
      run('UPDATE wallet SET stock=stock-3')
      state='RESERVED'
    }
    run('INSERT INTO orders VALUES(?,?,?,?,?)',op,digest,b.epoch,state,state)
    position=record(op,state)
  }
  const body={operation:op,correlation_id:msg,request_digest:digest,position,state,
              status:state==='RESERVED'?'COMMITTED':'REJECTED'}
  const ctx=[0n,profile,'Receipt',domain,'domain-key-1',actor,
    'reply-'+(msg.length<=122?msg:hash(raw)),now,now+60000n]
  return cbor([ctx,body,sign(null,input(ctx,body),server)]).toString('hex')
}
function apply(req,parsed) {
  const op=req.op
  switch(req.kind) {
    case 'send': return decide(parsed)
    case 'revoke': run('UPDATE wallet SET generation=generation+1'); return null
    case 'access': run('UPDATE wallet SET readable=?',Number(req.allow)); return null
    case 'query': {
      validate(wallet().readable)
      const current=get('SELECT current,seq FROM orders JOIN log USING(name) WHERE name=? AND current=outcome',op)
      return current?[current.current,current.seq]:['UNKNOWN',0]
    }
    case 'finish':
    case 'cancel': {
      const order=get('SELECT current,auth FROM orders WHERE name=?',op)
      if (!order) return 'UNKNOWN'
      if (order.current!=='RESERVED') return order.current
      const end=req.kind==='cancel'?'CANCELLED':order.auth===wallet().generation?'COMPLETED':'REVOKED'
      if (end==='COMPLETED') run('INSERT INTO products VALUES(?)',op)
      else run('UPDATE wallet SET stock=stock+3')
      run('UPDATE orders SET current=? WHERE name=?',end,op)
      record(op,end)
      return end
    }
    default: throw Error('unknown harness action')
  }
}
function snapshot() {
  return [
    rows('SELECT stock,generation,readable FROM wallet'),
    rows('SELECT name,bodyhash,CAST(auth AS TEXT),first,current FROM orders ORDER BY name'),
    rows('SELECT source FROM products ORDER BY source'),
    rows('SELECT seq,name,outcome FROM log ORDER BY seq'),
    rows('SELECT seq FROM delivery ORDER BY seq')
  ]
}
function execute(req) {
  try {
    const parsed=req.kind==='send'?parse(req.hex):null
    db.exec('BEGIN IMMEDIATE')
    const result=apply(req,parsed)
    if (req.cut==='before') process.exit(79)
    db.exec('COMMIT')
    if (req.cut==='after') process.exit(79)
    return result
  } catch(e) {
    if (db.isTransaction) db.exec('ROLLBACK')
    if (!(e instanceof Invalid)) throw e
    return 'INVALID'
  }
}
for await (const line of createInterface({input:process.stdin,crlfDelay:Infinity})) {
  const req=JSON.parse(line)
  const result=execute(req)
  console.log(JSON.stringify([result,snapshot()]))
}
db.close()
