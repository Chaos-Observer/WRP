// Second implementation of the lab reader. All CBOR integers decode to BigInt.
import assert from 'node:assert/strict'
import { createHash, createPublicKey, sign, verify } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { resolve } from 'node:path'
import { cbor, privateKey } from './check_core_vector.mjs'

function decode(raw) {
  let pos = 0
  function take(n) {
    if (n > raw.length - pos) throw Error('truncated')
    pos += n
    return raw.subarray(pos-n, pos)
  }
  function item(depth) {
    if (depth > 16) throw Error('depth')
    const tag = take(1)[0]
    if (tag >= 244 && tag <= 246) return [false, true, null][tag-244]
    const major = tag >> 5, arg = tag & 31
    if (major > 5 || arg > 27) throw Error('unsupported')
    let magnitude = BigInt(arg)
    if (arg >= 24) {
      magnitude = 0n
      for (const b of take(2 ** (arg-24))) magnitude = (magnitude << 8n) + BigInt(b)
    }
    if (major === 0) return magnitude
    if (major === 1) return -1n-magnitude
    const limit = major === 2 ? 65536 : major === 3 ? 16384 : 4096
    if (magnitude > limit) throw Error('size')
    const n = Number(magnitude)
    if (major === 2) return take(n)
    if (major === 3) return new TextDecoder('utf8', { fatal: true, ignoreBOM: true }).decode(take(n))
    if (major === 4) return Array.from({ length: n }, () => item(depth+1))
    const map = Object.create(null)
    for (let i=0; i<n; i++) {
      const k = item(depth+1)
      if (typeof k !== 'string' || /[^\x00-\x7f]/.test(k) || Object.hasOwn(map,k)) throw Error('key')
      map[k] = item(depth+1)
    }
    return map
  }
  if (raw.length > 65536) throw Error('frame')
  const result = item(1)
  if (pos !== raw.length || !cbor(result).equals(raw)) throw Error('canonical')
  return result
}

const fixture = name => JSON.parse(readFileSync(new URL('../../specs/v0.6/'+name+'.json',import.meta.url),'utf8'))
const vectors = fixture('craft-exchange-1')
const bytes = hex => Buffer.from(hex, 'hex')
const hash = data => createHash('sha256').update(data).digest()
function input(ctx, body) {
  return Buffer.concat([Buffer.from('WRP-SIG-V0\0'), cbor([...ctx,hash(cbor(body))])])
}

const [request, response] = vectors.frames
const server = createPublicKey({
  key: bytes('302a300506032b6570032100'+response.public_key_hex), type:'spki', format:'der'
})
function command(ctx, body) {
  return cbor([ctx,body,sign(null,input(ctx,body),privateKey)])
}
function receipt(raw, msg, body) {
  const [ctx, result, signature] = decode(raw)
  assert.deepEqual(ctx,[0n,'wrp-core-v0.6-test','Receipt','wrp:domain:inventory','domain-key-1',
    'wrp:principal:alice','reply-'+msg,1800000000000n,1800000060000n])
  assert.ok(verify(null,input(ctx,result),server,signature))
  assert.equal(result.correlation_id,msg)
  assert.equal(result.operation,body.operation)
  assert.equal(result.request_digest,hash(cbor(body)).toString('hex'))
  return result
}

export { cbor, decode, input, command }

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  run()
}

function run() {
if (process.argv[2] === 'send') {
  const ctx = [...request.context]
  ctx[6] = 'msg-reconnect'
  process.stdout.write(command(ctx,request.body).toString('hex'))
} else if (process.argv[2] === 'receive') {
  const result = receipt(bytes(readFileSync(0,'utf8').trim()),'msg-reconnect',request.body)
  assert.equal(result.state,'RESERVED')
  assert.equal(result.position,1n)
  assert.equal(result.status,'COMMITTED')
} else {
  for (const f of vectors.frames) {
    const [ctx,body,sig] = decode(bytes(f.frame_hex))
    assert.deepEqual(cbor(ctx),cbor(f.context))
    assert.deepEqual(cbor(body),cbor(f.body))
    assert.equal(cbor(body).toString('hex'),f.body_cbor_hex)
    assert.equal(hash(cbor(body)).toString('hex'),f.body_sha256_hex)
    assert.equal(input(ctx,body).toString('hex'),f.signing_input_hex)
    assert.equal(sig.toString('hex'),f.signature_hex)
  }
  assert.equal(command(request.context,request.body).toString('hex'),request.frame_hex)
  receipt(bytes(response.frame_hex),request.context[6],request.body)
  const corrupted = bytes(response.frame_hex)
  corrupted[corrupted.length-1] ^= 1
  assert.throws(()=>receipt(corrupted,request.context[6],request.body))
  const cases = fixture('core-decoding')
  for (const [name,hex] of Object.entries(cases.reject)) assert.throws(()=>decode(bytes(hex)),Error,name)
  for (const hex of cases.accept) decode(bytes(hex))
  for (const v of ['x'.repeat(16384),Array(4096).fill(0),Buffer.alloc(65533)]) decode(cbor(v))
  for (const v of ['x'.repeat(16385),Array(4097).fill(0),Buffer.alloc(65534)]) assert.throws(()=>decode(cbor(v)))
  console.log('PASS: Node strict CBOR, signed Craft and Receipt')
}
}
