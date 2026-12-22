// Independent Node.js implementation of the v0.6 candidate core vector.
// This cross-check deliberately shares no CBOR code with the Python checker.
import { createHash, createPrivateKey, createPublicKey, sign, verify } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { dirname, resolve } from 'node:path'

const root = resolve(dirname(fileURLToPath(import.meta.url)), '../..')
const vector = JSON.parse(readFileSync(resolve(root, 'specs/v0.6/core-command-1.json'), 'utf8'))
const seed = Buffer.from(Array.from({ length: 32 }, (_, index) => index))
const privateDer = Buffer.concat([
  Buffer.from('302e020100300506032b657004220420', 'hex'),
  seed,
])
const privateKey = createPrivateKey({ key: privateDer, format: 'der', type: 'pkcs8' })
const publicDer = createPublicKey(privateKey).export({ format: 'der', type: 'spki' })
const publicRaw = publicDer.subarray(publicDer.length - 32)

function head(major, value) {
  if (typeof value === 'bigint' && value <= 0xffffffffn) value = Number(value)
  if (value < 24) return Buffer.from([(major << 5) | value])
  if (value <= 0xff) return Buffer.from([(major << 5) | 24, value])
  if (value <= 0xffff) {
    const out = Buffer.alloc(3)
    out[0] = (major << 5) | 25
    out.writeUInt16BE(value, 1)
    return out
  }
  if (value <= 0xffffffff) {
    const out = Buffer.alloc(5)
    out[0] = (major << 5) | 26
    out.writeUInt32BE(value, 1)
    return out
  }
  if (value <= 0xffffffffffffffffn) {
    const out = Buffer.alloc(9)
    out[0] = (major << 5) | 27
    out.writeBigUInt64BE(BigInt(value), 1)
    return out
  }
  throw new RangeError('CBOR integer out of range')
}

function cbor(value) {
  if (value === null) return Buffer.from([0xf6])
  if (value === false) return Buffer.from([0xf4])
  if (value === true) return Buffer.from([0xf5])
  if (typeof value === 'number') {
    if (!Number.isSafeInteger(value)) throw new TypeError('only safe integers are supported')
    return value >= 0 ? head(0, value) : head(1, -1 - value)
  }
  if (typeof value === 'bigint') return value >= 0n ? head(0, value) : head(1, -1n - value)
  if (typeof value === 'string') {
    const bytes = Buffer.from(value, 'utf8')
    if (bytes.toString('utf8') !== value) throw new TypeError('invalid unicode')
    return Buffer.concat([head(3, bytes.length), bytes])
  }
  if (Buffer.isBuffer(value)) return Buffer.concat([head(2, value.length), value])
  if (Array.isArray(value)) return Buffer.concat([head(4, value.length), ...value.map(cbor)])
  if (typeof value === 'object' && value !== null) {
    const pairs = Object.entries(value).map(([key, item]) => [cbor(key), cbor(item)])
    pairs.sort((a, b) => a[0].length - b[0].length || Buffer.compare(a[0], b[0]))
    return Buffer.concat([head(5, pairs.length), ...pairs.flat()])
  }
  throw new TypeError(`unsupported CBOR type ${typeof value}`)
}

function equal(label, actual, expected) {
  if (actual !== expected) throw new Error(`${label} mismatch\nexpected ${expected}\nactual   ${actual}`)
}

const bodyBytes = cbor(vector.body)
const bodyHash = createHash('sha256').update(bodyBytes).digest()
const context = vector.context
const signingContext = [
  context.protocol_major,
  context.profile_id,
  context.message_type,
  context.sender_principal,
  context.signing_key_id,
  context.audience,
  context.message_id,
  context.issued_at,
  context.expires_at,
  bodyHash,
]
const signingInput = Buffer.concat([
  Buffer.from('WRP-SIG-V0\0', 'ascii'),
  cbor(signingContext),
])
const signature = sign(null, signingInput, privateKey)
equal('body CBOR', bodyBytes.toString('hex'), vector.body_cbor_hex)
equal('body digest', bodyHash.toString('hex'), vector.body_sha256_hex)
equal('signing input', signingInput.toString('hex'), vector.signing_input_hex)
equal('public key', publicRaw.toString('hex'), vector.public_key_hex)
equal('signature', signature.toString('hex'), vector.signature_hex)
if (!verify(null, signingInput, createPublicKey(privateKey), signature)) {
  throw new Error('signature did not verify')
}
const changed = Buffer.from(signingInput)
changed[changed.length - 1] ^= 1
if (verify(null, changed, createPublicKey(privateKey), signature)) {
  throw new Error('modified signing input was accepted')
}
if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  console.log('PASS: independent Node.js CBOR, SHA-256, Ed25519 vector and tamper check')
}

export { cbor, privateKey }
