// A1 independent in-memory oracle for the fixed serial trace.
import { createHash, createPublicKey, verify } from 'node:crypto'
import { readFileSync } from 'node:fs'
import assert from 'node:assert/strict'
import { decode, cbor } from './check_wire.mjs'

const {steps} = JSON.parse(readFileSync(new URL('../../specs/v0.6/agent-budget-1.json', import.meta.url)))
const scope = ['wrp:principal:alice','wrp:world:sample','wrp:domain:inventory','workshop-1','alloy-unit@1','reserve']
const now = 1800000000000n
const bytes = s => Buffer.from(s,'hex')
const hash = b => createHash('sha256').update(b).digest()
const valid = v => typeof v === 'bigint' && v > 0n && v < 2n**63n
const is32 = v => Buffer.isBuffer(v) && v.length === 32
const reply = (status,position=null,replayed=false) => ({status,position,replayed})
const used = new Map(), decisions = new Map(), revoked = new Set()
let balance = 100n, allocations = 0, owner

function signed(raw,role,key,n) {
  assert.ok(raw.length > 0 && raw.length <= 1024)
  const env = decode(raw)
  assert.ok(Array.isArray(env) && env.length === 2)
  const [body,signature] = env
  assert.ok(Array.isArray(body) && body.length === n)
  const pub = createPublicKey({format:'der',type:'spki',
    key:Buffer.concat([bytes('302a300506032b6570032100'),key])})
  const input = Buffer.concat([Buffer.from('WRP-A1-'+role+'\0'),cbor(body)])
  return verify(null,input,pub,signature) ? body : null
}

function step([task,pin,a,b]) {
  if (task === 'init') {
    assert.equal(owner,undefined)
    owner = bytes(pin)
    assert.ok(is32(owner))
    return 'ok'
  }
  assert.deepEqual(bytes(pin),owner)
  if (task === 'audit') {
    assert.equal([...used.values()].reduce((x,y)=>x+y,0n),100n-balance)
    return {balance:Number(balance),used:Number(100n-balance),allocations,decisions:decisions.size}
  }
  if (task === 'revoke') {
    const rev = signed(bytes(a),'REVOKE',owner,2)
    if (!rev) return 'signature'
    assert.deepEqual(rev[0],scope)
    assert.ok(is32(rev[1]))
    revoked.add(rev[1].toString('hex'))
    return 'ok'
  }
  assert.equal(task,'submit')
  const grant = signed(bytes(a),'ISSUE',owner,6)
  if (!grant) return 'signature'
  const [fields,key,nonce,limit,start,end] = grant
  if (!cbor(fields).equals(cbor(scope))) return 'scope'
  assert.ok(is32(key) && !key.equals(owner) && is32(nonce))
  assert.ok(valid(limit) && typeof start === 'bigint' && start >= 0n && valid(end) && start < end)
  const request = signed(bytes(b),'USE',key,3)
  if (!request) return 'signature'
  const [digest,op,units] = request
  if (!hash(bytes(a)).equals(digest)) return 'binding'
  if (!valid(units) || typeof op !== 'string' || !/^[!-~]{1,128}$/.test(op)) return 'command'
  const id = digest.toString('hex')
  if (revoked.has(id) || now < start || now >= end) return reply('DENIED')
  const operation = hash(key).toString('hex') + '/' + op
  const prior = decisions.get(operation)
  if (prior) {
    if (prior.id !== id || prior.units !== units) return reply('ID_CONFLICT')
    return reply(prior.status,prior.position,true)
  }
  const spent = used.get(id) ?? 0n
  const accepted = units <= balance && spent+units <= limit
  if (accepted) {
    balance -= units
    used.set(id,spent+units)
    allocations++
  }
  const result = reply(accepted ? 'COMMITTED' : 'REJECTED', decisions.size+1)
  decisions.set(operation,{id,units,...result})
  return result
}

for (const [i,[req,expected]] of steps.entries()) assert.deepEqual(step(req),expected,'step '+(i+1))
assert.equal(balance,0n)
assert.equal(allocations,2)
assert.equal(decisions.size,6)
console.log('PASS: Node.js A1 signed grants, replay and shared limits, '+steps.length+' steps')
