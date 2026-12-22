// Independent H1 initiator. The keys here are public lab fixtures only.
import assert from 'node:assert/strict'
import { createHash, createPrivateKey, createPublicKey, randomBytes, sign, verify } from 'node:crypto'
import { once } from 'node:events'
import { join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { readFileSync } from 'node:fs'
import { connect } from 'node:tls'
import { setTimeout as delay } from 'node:timers/promises'
import { privateKey } from './check_core_vector.mjs'
import { cbor, decode, input } from './check_wire.mjs'

const vector = JSON.parse(readFileSync(new URL('../../specs/v0.6/handshake-1.json', import.meta.url)))
const bytes = s => Buffer.from(s, 'hex')
const hex = b => b.toString('hex')
const hash = data => createHash('sha256').update(data).digest()
const serverKey = createPrivateKey({
  key: Buffer.concat([bytes('302e020100300506032b657004220420'), Buffer.from(Array.from({length:32},(_,i)=>32+i))]),
  type: 'pkcs8', format: 'der'
})
const client = 'wrp:principal:alice', domain = 'wrp:domain:inventory'
const toWire = obj => ({...obj, config:bytes(obj.config), max_frame:BigInt(obj.max_frame)})
const local = toWire(vector.initiator)
const fields = (obj, keys) => assert.deepEqual(Object.keys(obj).sort(), keys.sort())

function validate(o) {
  const id = v => typeof v === 'string' && /^[!-~]{1,128}$/.test(v)
  fields(o, ['world','config','profiles','features','required','max_frame'])
  assert.ok(id(o.world) && Buffer.isBuffer(o.config) && o.config.length === 32)
  for (const k of ['profiles','features','required']) {
    const a = o[k]
    assert.ok(Array.isArray(a) && a.every(id) && new Set(a).size === a.length)
    if (k === 'profiles') assert.ok(a.length >= 1 && a.length <= 16)
    else {
      assert.ok(a.length <= 64)
      assert.deepEqual(a,[...a].sort())
    }
  }
  assert.ok(o.required.every(x=>o.features.includes(x)))
  assert.ok(typeof o.max_frame === 'bigint' && o.max_frame >= 1024n && o.max_frame <= 65536n)
}

function choose(remote, localOffer = local) {
  const local = localOffer
  validate(local)
  validate(remote)
  assert.equal(remote.world,local.world)
  assert.deepEqual(remote.config,local.config)
  const profile = local.profiles.find(p=>remote.profiles.includes(p))
  const features = local.features.filter(x=>remote.features.includes(x))
  assert.ok(profile && [...local.required,...remote.required].every(x=>features.includes(x)))
  return {profile,features,max_frame:local.max_frame < remote.max_frame ? local.max_frame : remote.max_frame}
}

function prefix(kind) {
  return [0n,'wrp-hello-v0.6-test-1',kind,...(kind === 'Select'
    ? [domain,'domain-key-1',client] : [client,'alice-key-1',domain])]
}
function signed(kind,id,body,now) {
  const ctx = [...prefix(kind),id,now,now+60000]
  return cbor([ctx,body,sign(null,input(ctx,body),kind === 'Select' ? serverKey : privateKey)])
}
const start = (nonce,now,offer=local) => signed('Hello',hex(nonce),{nonce,offer},now)

function finish(hello,response,now) {
  const first = decode(hello)[1]
  const env = decode(response)
  assert.ok(Array.isArray(env) && env.length === 3)
  const [ctx,b,sig] = env
  assert.ok(Array.isArray(ctx) && ctx.length === 9 && Buffer.isBuffer(sig) && sig.length === 64)
  assert.deepEqual(ctx.slice(0,6),prefix('Select'))
  assert.ok(typeof ctx[7] === 'bigint' && typeof ctx[8] === 'bigint' && 0n <= ctx[7] &&
    ctx[7] <= now && now < ctx[8] && ctx[8] <= ctx[7]+60000n)
  assert.ok(verify(null,input(ctx,b),createPublicKey(serverKey),sig))
  fields(b,['nonce','offer','choice','correlation_id','hello_hash'])
  assert.ok(Buffer.isBuffer(b.nonce) && b.nonce.length === 32 && !b.nonce.equals(first.nonce))
  assert.equal(ctx[6],hex(b.nonce))
  assert.equal(b.correlation_id,hex(first.nonce))
  assert.deepEqual(b.hello_hash,hash(hello))
  assert.deepEqual(cbor(b.choice),cbor(choose(b.offer,first.offer)))
  return signed('Finish',hex(hash(response)),{correlation_id:ctx[6],select_hash:hash(response)},now)
}

function checkVectors() {
  const h = start(bytes(vector.nonce_a),vector.now)
  const offer = toWire(vector.responder)
  const selection = {nonce:bytes(vector.nonce_b),offer,choice:choose(offer),
    correlation_id:vector.nonce_a,hello_hash:hash(h)}
  const s = signed('Select',vector.nonce_b,selection,vector.now)
  const f = finish(h,s,vector.now)
  assert.deepEqual(cbor(selection.choice),cbor(vector.choice))
  for (const [i,raw] of [h,s,f].entries()) {
    const v = vector.frames[i]
    const [ctx,b,sig] = decode(raw)
    const key = createPublicKey(i === 1 ? serverKey : privateKey)
    assert.equal(hex(key.export({format:'der',type:'spki'}).subarray(-32)),v.public_key_hex)
    assert.equal(hex(raw),v.frame_hex)
    assert.equal(hex(cbor(b)),v.body_cbor_hex)
    assert.equal(hex(hash(cbor(b))),v.body_sha256_hex)
    assert.equal(hex(input(ctx,b)),v.signing_input_hex)
    assert.equal(hex(sig),v.signature_hex)
    assert.ok(verify(null,input(ctx,b),key,sig))
  }
  assert.throws(()=>finish(start(randomBytes(32),vector.now),s,vector.now))
  assert.throws(()=>finish(h,s,vector.now+60000))
  for (const change of [{choice:{...selection.choice,profile:'test-alt'}},
      {offer:{...offer,config:Buffer.alloc(32)}},{offer:{...offer,required:['unknown']}},
      {offer:{...offer,profiles:['other']}},{nonce:bytes(vector.nonce_a)},{extra:true}]) {
    const wrong = signed('Select',vector.nonce_b,{...selection,...change},vector.now)
    assert.throws(()=>finish(h,wrong,vector.now))
  }
}

// Same-host Windows Date.now() can trail Python time_ns() by a few milliseconds.
// Wait before validating a received live frame. Never change the signed interval.
async function receiveTime() {
  if (process.platform === 'win32') await delay(16)
  return Date.now()
}

function send(socket,raw) {
  const size = Buffer.alloc(4)
  size.writeUInt32BE(raw.length)
  socket.write(Buffer.concat([size,raw]))
}
async function withPeer(folder,port,pin,exchange) {
  const pem = name => readFileSync(join(folder,name))
  const socket = connect({host:'::1', port:Number(port), servername:'writer.test',
    ALPNProtocols:['wrp-h1-test/1'],minVersion:'TLSv1.3',maxVersion:'TLSv1.3',
    ca:pem('ca.pem'),cert:pem('reader.test.pem'),key:pem('reader.test.key')})
  socket.setTimeout(5000,()=>socket.destroy(Error('timeout')))
  try {
    await once(socket,'secureConnect')
    assert.ok(socket.authorized && socket.alpnProtocol === 'wrp-h1-test/1')
    assert.equal(hex(hash(socket.getPeerCertificate().raw)),pin)
    await exchange(socket)
  } finally {
    socket.destroy()
  }
}

async function run(folder,port,pin) {
  await withPeer(folder,port,pin,async socket => {
    const hello = start(randomBytes(32),Date.now())
    send(socket,hello)
    let data = Buffer.alloc(0), sent = false
    for await (const chunk of socket) {
      assert.ok(!sent && data.length + chunk.length <= 65540)
      data = Buffer.concat([data,chunk])
      if (data.length < 4) continue
      const size = data.readUInt32BE()
      assert.ok(size >= 1 && size <= 65536 && data.length <= size+4)
      if (data.length === size+4) {
        send(socket,finish(hello,data.subarray(4),await receiveTime()))
        sent = true
      }
    }
    assert.ok(sent)
  })
}

export { start, finish, receiveTime, send, withPeer, local, hash, hex, serverKey }
if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  checkVectors()
  if (process.argv[2]) await run(...process.argv.slice(2))
}
