// W3-G1 offline diagnostic. Use quiescent database copies and trusted external bindings.
import { createHash } from 'node:crypto'
import { DatabaseSync } from 'node:sqlite'
import { resolve } from 'node:path'

function requireThat(condition,reason) {
  if (!condition) throw new Error(reason)
}

function digest(value) {
  requireThat(value instanceof Uint8Array && value.length===32,'invalid digest')
  return Buffer.from(value).toString('hex')
}

function hash(...parts) {
  const h=createHash('sha256')
  for (const p of parts) h.update(p)
  return h.digest()
}

function rows(db,sql) {
  const statement=db.prepare(sql)
  statement.setReadBigInts(true)
  return statement.all()
}

function one(db,sql) {
  const data=rows(db,sql)
  requireThat(data.length===1,'record count')
  return data[0]
}

function inspect(file,check) {
  const db=new DatabaseSync(resolve(file),{readOnly:true,allowExtension:false})
  try {
    db.exec('PRAGMA trusted_schema=OFF')
    db.exec('BEGIN')
    requireThat(one(db,'PRAGMA journal_mode').journal_mode==='delete','journal')
    return check(db)
  } finally {
    db.close()
  }
}

function audit([log,guard,genesis,member,config,start,...extra]) {
  requireThat(extra.length===0 && [genesis,member,config].every(v=>/^[0-9a-f]{64}$/.test(v))
    && /^(0|[1-9][0-9]{0,18})$/.test(start),'usage: LOG GUARD GENESIS_HEX MEMBER_HEX CONFIG_HEX POSITION')
  const pos=BigInt(start)
  requireThat(pos<2n**63n && (pos===0n)===(genesis===config),'position')
  const pin=inspect(guard,db=>one(db,'SELECT * FROM active_guard LIMIT 2'))
  requireThat(pin.id===1n && pin.version===1n && digest(pin.genesis)===genesis &&
    digest(pin.member)===member && digest(pin.config)===config && pin.pos===pos,'guard binding')
  return inspect(log,db=>{
    requireThat(one(db,'PRAGMA user_version').user_version===1n,'mode')
    const state=one(db,'SELECT * FROM state LIMIT 2')
    requireThat(state.id===1n && digest(state.config)===config && digest(state.member)===member,'log binding')
    const {promised,accepted}=state
    requireThat(typeof promised==='bigint' && typeof accepted==='bigint' &&
      accepted>=0n && accepted<=promised && promised<2n**63n,'terms')
    let root=hash(Buffer.from('WRP-W1-ROOT\0'),Buffer.from(config,'hex'))
    let size=0,count=0n
    for (const r of rows(db,'SELECT pos,substr(entry,1,2049) AS entry FROM history ORDER BY pos LIMIT 129')) {
      requireThat(++count===r.pos && count<=128n && r.entry instanceof Uint8Array &&
        r.entry.length>0 && r.entry.length<=2048,'history')
      size+=r.entry.length
      requireThat(size<=12288,'log size')
      root=hash(Buffer.from('WRP-W1-LINK\0'),root,hash(r.entry))
    }
    requireThat((accepted!==0n || count===0n) && digest(root)===digest(state.root),'log integrity')
    requireThat(pin.promised===promised && pin.accepted===accepted && pin.n===count &&
      digest(pin.root)===digest(root),'guard mismatch')
    return {match:true,position:start,promised:String(promised),accepted:String(accepted),
            count:Number(count),bytes:size,root:digest(root)}
  })
}

try {
  console.log(JSON.stringify(audit(process.argv.slice(2))))
} catch (error) {
  console.error(JSON.stringify({match:false,error:error.message}))
  process.exitCode=1
}
