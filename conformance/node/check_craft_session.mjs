// One connection per attempt. A fresh Finish binds the signed request to its handshake.
import assert from 'node:assert/strict'
import { createPublicKey, randomBytes, verify } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { start, finish, receiveTime, send, withPeer, local, hash, hex, serverKey } from './check_handshake.mjs'
import { cbor, command, decode, input } from './check_wire.mjs'

const [req,reply] = JSON.parse(readFileSync(new URL('../../specs/v0.6/craft-exchange-1.json',import.meta.url))).frames
const features = ['h1-craft-1','inventory']
const offer = {...local,profiles:[req.context[1]],features,required:features,max_frame:2048n}
const args = process.argv.slice(2)
const key = createPublicKey(serverKey)

function checkReceipt(raw,id,body,conflict,at=Date.now()) {
  const frame = decode(raw)
  assert.ok(Array.isArray(frame) && frame.length === 3)
  const [ctx,b,sig] = frame
  assert.ok(Array.isArray(ctx) && ctx.length === 9 && Buffer.isBuffer(sig) && sig.length === 64)
  assert.deepEqual(cbor(ctx.slice(0,7)),cbor([...reply.context.slice(0,6),'reply-'+id]))
  const now = BigInt(at)
  assert.ok(typeof ctx[7] === 'bigint' && typeof ctx[8] === 'bigint' &&
    0n <= ctx[7] && ctx[7] <= now && now < ctx[8] && ctx[8] <= ctx[7]+60000n)
  assert.ok(verify(null,input(ctx,b),key,sig))
  const outcome = conflict ? {position:0,state:'ID_CONFLICT',status:'REJECTED'} :
    {position:1,state:'RESERVED',status:'COMMITTED'}
  assert.deepEqual(cbor(b),cbor({...outcome,operation:body.operation,correlation_id:id,
    request_digest:hex(hash(cbor(body)))}))
}

// Check all five stored frames against the independent JS codec and pinned keys.
const fixture = JSON.parse(readFileSync(new URL('../../specs/v0.6/craft-session-1.json',import.meta.url)))
const [h,s,f,c,r] = fixture.frames_hex.map(x=>Buffer.from(x,'hex'))
const t = Number(decode(h)[0][7])
assert.deepEqual(start(decode(h)[1].nonce,t,offer),h)
assert.deepEqual(finish(h,s,t),f)
const fixtureId = 'h1-'+hex(hash(f))
assert.equal(fixtureId,fixture.message_id)
assert.deepEqual(command([...req.context.slice(0,6),fixtureId,t,t+60000],req.body),c)
checkReceipt(r,fixtureId,req.body,false,t)
assert.throws(()=>checkReceipt(r,fixtureId,req.body,false,t+60000))

let previous, previousReply
for (const mode of ['drop','old','retry','conflict','denied']) {
  await withPeer(...args,async socket => {
    const hello = start(randomBytes(32),Date.now(),offer)
    send(socket,hello)
    const body = mode === 'conflict' ? {...req.body,recipe:'different'} : req.body
    let data = Buffer.alloc(0), limit = 65536, id, received = false
    for await (const chunk of socket) {
      assert.ok(!received && data.length+chunk.length <= limit+4)
      data = Buffer.concat([data,chunk])
      if (data.length < 4) continue
      const size = data.readUInt32BE()
      assert.ok(size > 0 && size <= limit && data.length <= size+4)
      if (data.length < size+4) continue
      const raw = data.subarray(4)
      const observed = await receiveTime()
      data = Buffer.alloc(0)
      if (!id) {
        const last = finish(hello,raw,observed)
        limit = Number(decode(raw)[1].choice.max_frame)
        assert.equal(limit,1024)
        send(socket,last)
        id = 'h1-'+hex(hash(last))
        const now = Date.now()
        const signed = command([...req.context.slice(0,6),id,now,now+60000],body)
        assert.ok(signed.length <= limit)
        if (mode === 'drop') previous = signed
        if (mode === 'conflict') assert.throws(()=>checkReceipt(previousReply,id,req.body,false))
        send(socket,mode === 'old' ? previous : signed)
      } else {
        checkReceipt(raw,id,body,mode === 'conflict')
        received = true
        previousReply = raw
      }
    }
    assert.ok(id && data.length === 0)
    assert.equal(received,mode === 'retry' || mode === 'conflict')
  })
}
