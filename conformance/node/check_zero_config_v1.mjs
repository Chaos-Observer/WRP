// Independent Node.js verification for wrp-zero-config/1 route-record vectors.
// Covers canonical bytes, digest, candidate order and Ed25519 signatures.
// Route withdrawals have separate vectors. Enrollment and reachability need live checks.
import { readFileSync } from 'node:fs'
import { createHash, createPublicKey, verify as cryptoVerify } from 'node:crypto'
import { isIPv4 } from 'node:net'
import assert from 'node:assert/strict'

const fixture = JSON.parse(readFileSync(new URL('../../specs/connectivity/zero-config-v1-vectors.json', import.meta.url), 'utf8'))
const profile = 'wrp-zero-config/1'
assert.equal(fixture.profile, profile)

const MAX_SERVICE_PROFILES = 8
const MAX_CANDIDATES = 16
const MAX_TTL_SECONDS = 7n * 86400n
const MAX_PRIORITY = 255n
const scopes = new Map([['global-v6', 0], ['ipv4', 1], ['near-local', 2], ['relay', 3]])

const uint = value => {
  const n = BigInt(value)
  assert(n >= 0n && n <= 0xffffffffffffffffn)
  const major = 0
  if (n < 24n) return Buffer.from([major << 5 | Number(n)])
  const length = n <= 255n ? 1 : n <= 65535n ? 2 : n <= 0xffffffffn ? 4 : 8
  const out = Buffer.alloc(1 + length)
  out[0] = major << 5 | ({ 1: 24, 2: 25, 4: 26, 8: 27 })[length]
  if (length === 8) out.writeBigUInt64BE(n, 1)
  else if (length === 4) out.writeUInt32BE(Number(n), 1)
  else if (length === 2) out.writeUInt16BE(Number(n), 1)
  else out.writeUInt8(Number(n), 1)
  return out
}
const bytes = (major, value) => {
  const b = Buffer.isBuffer(value) ? value : Buffer.from(value)
  const n = BigInt(b.length)
  const head = uint(n)
  head[0] = (major << 5) | (head[0] & 0x1f)
  return Buffer.concat([head, b])
}
const text = value => bytes(3, Buffer.from(value, 'utf8'))
const byteString = value => bytes(2, Buffer.from(value, 'hex'))
const arrayOf = values => {
  const head = uint(values.length)
  head[0] = 0x80 | (head[0] & 0x1f)
  return Buffer.concat([head, ...values])
}
const hex = data => Buffer.from(data).toString('hex')
const sha256 = data => createHash('sha256').update(data).digest()

const decimal = (value, max) => {
  assert.equal(typeof value, 'string', 'uint must be a canonical decimal string')
  assert(/^(0|[1-9][0-9]{0,19})$/.test(value), `bad decimal ${value}`)
  const n = BigInt(value)
  assert(n <= 0xffffffffffffffffn, 'u64 overflow')
  if (max !== undefined) assert(n <= max, `above max ${value}`)
  return n
}
const fixedHex = (value, len) => {
  assert.equal(typeof value, 'string')
  assert(new RegExp(`^[0-9a-f]{${len}}$`).test(value), `expected ${len} lowercase hex chars`)
}

const canonicalV6 = address => {
  assert(typeof address === 'string' && address.length >= 2 && address.length <= 45)
  let normalized
  try {
    normalized = new URL(`http://[${address}]/`).hostname.slice(1, -1)
  } catch {
    assert.fail(`bad IPv6 text ${address}`)
  }
  assert.equal(normalized, address, `non-canonical IPv6 ${address}`)
  const groups = expandV6(address)
  return groups
}
const expandV6 = address => {
  const [head, tail, extra] = address.split('::')
  assert.equal(extra, undefined)
  const parse = part => (part ? part.split(':') : [])
  const h = parse(head)
  const t = tail === undefined ? [] : parse(tail)
  const fill = 8 - h.length - t.length
  if (tail !== undefined) assert(fill >= 1)
  else assert.equal(h.length, 8)
  const groups = [...h, ...Array(Math.max(fill, 0)).fill('0'), ...t]
  return groups.flatMap(g => {
    assert(/^[0-9a-f]{1,4}$/.test(g), `bad group ${g}`)
    return [parseInt(g, 16) >> 8, parseInt(g, 16) & 0xff]
  })
}
const isGlobalV6 = octets =>
  (octets[0] & 0xe0) === 0x20 &&
  !(octets[0] === 0x20 && octets[1] === 0x01 && octets[2] === 0x0d && octets[3] === 0xb8) &&
  !(octets[0] === 0x3f && octets[1] === 0xff && (octets[2] & 0xf0) === 0)
const isNearLocalV6 = octets =>
  (octets[0] & 0xfe) === 0xfc || (octets[0] === 0xfe && (octets[1] & 0xc0) === 0x80)

const v4Octets = address => {
  assert(isIPv4(address), `bad IPv4 ${address}`)
  const parts = address.split('.')
  assert(parts.every(p => /^(0|[1-9][0-9]{0,2})$/.test(p) && Number(p) <= 255), `non-canonical IPv4 ${address}`)
  return parts.map(Number)
}
const isPublicV4 = o =>
  !(o[0] === 0 || o[0] >= 240 || o[0] === 10 || o[0] === 127 ||
    (o[0] === 100 && (o[1] & 0xc0) === 64) ||
    (o[0] === 169 && o[1] === 254) ||
    (o[0] === 172 && (o[1] & 0xf0) === 16) ||
    (o[0] === 192 && o[1] === 168) ||
    (o[0] === 192 && o[1] === 0 && o[2] === 0) ||
    (o[0] === 192 && o[1] === 0 && o[2] === 2) ||
    (o[0] === 198 && (o[1] === 18 || o[1] === 19)) ||
    (o[0] === 198 && o[1] === 51 && o[2] === 100) ||
    (o[0] === 203 && o[1] === 0 && o[2] === 113) ||
    o[0] >= 224)
const isPrivateV4 = o =>
  o[0] === 10 || (o[0] === 172 && (o[1] & 0xf0) === 16) ||
  (o[0] === 192 && o[1] === 168) || (o[0] === 169 && o[1] === 254)

const checkCandidate = candidate => {
  assert.deepEqual(Object.keys(candidate).sort(), ['address', 'generation', 'port', 'priority', 'scope'])
  assert(scopes.has(candidate.scope), `bad scope ${candidate.scope}`)
  assert.equal(typeof candidate.address, 'string')
  const port = decimal(candidate.port, 65535n)
  assert(port > 0n)
  decimal(candidate.priority, MAX_PRIORITY)
  assert(decimal(candidate.generation) > 0n)
  const v4 = /^[0-9.]+$/.test(candidate.address)
  let ok = false
  if (v4) {
    const o = v4Octets(candidate.address)
    ok = candidate.scope === 'near-local' ? isPrivateV4(o)
      : (candidate.scope === 'ipv4' || candidate.scope === 'relay') ? isPublicV4(o)
        : false
  } else {
    const o = canonicalV6(candidate.address)
    ok = candidate.scope === 'global-v6' || candidate.scope === 'relay' ? isGlobalV6(o)
      : candidate.scope === 'near-local' ? isNearLocalV6(o)
        : false
  }
  assert(ok, `address ${candidate.address} not allowed for ${candidate.scope}`)
  return { rank: scopes.get(candidate.scope), address: candidate.address, port: Number(port), priority: BigInt(candidate.priority), generation: BigInt(candidate.generation) }
}

const validate = ad => {
  assert(ad && typeof ad === 'object' && !Array.isArray(ad))
  assert.deepEqual(Object.keys(ad).sort(), ['advertisement_id', 'candidates', 'expires_at', 'issued_at', 'node_id', 'profile', 'seq', 'service_profiles', 'signature', 'signing_key'])
  assert.equal(ad.profile, profile)
  fixedHex(ad.node_id, 64)
  fixedHex(ad.advertisement_id, 64)
  fixedHex(ad.signing_key, 64)
  fixedHex(ad.signature, 128)
  assert(Array.isArray(ad.service_profiles) && ad.service_profiles.length > 0 && ad.service_profiles.length <= MAX_SERVICE_PROFILES)
  for (const p of ad.service_profiles) {
    assert(typeof p === 'string' && /^[a-z0-9/_.-]{1,96}$/.test(p) && !p.includes('..') && !p.includes('//'))
  }
  for (let i = 1; i < ad.service_profiles.length; i++) assert(ad.service_profiles[i - 1] < ad.service_profiles[i])
  assert(decimal(ad.seq) > 0n)
  const issued = decimal(ad.issued_at)
  const expires = decimal(ad.expires_at)
  assert(issued > 0n && expires > issued && expires - issued <= MAX_TTL_SECONDS)
  assert(Array.isArray(ad.candidates) && ad.candidates.length > 0 && ad.candidates.length <= MAX_CANDIDATES)
  const parsed = ad.candidates.map(checkCandidate)
  for (let i = 1; i < parsed.length; i++) {
    const a = parsed[i - 1]
    const b = parsed[i]
    const less = a.rank < b.rank ||
      (a.rank === b.rank && (a.address < b.address ||
        (a.address === b.address && (a.port < b.port ||
          (a.port === b.port && (a.priority < b.priority ||
            (a.priority === b.priority && a.generation < b.generation)))))))
    assert(less, `candidates out of strict order at ${i}`)
  }
  return parsed
}

const canonical = ad => {
  const parsed = validate(ad)
  const fields = [
    text(ad.profile),
    byteString(ad.node_id),
    arrayOf(ad.service_profiles.map(text)),
    byteString(ad.advertisement_id),
    uint(decimal(ad.seq)),
    uint(decimal(ad.issued_at)),
    uint(decimal(ad.expires_at)),
    byteString(ad.signing_key),
    byteString(ad.signature),
    arrayOf(parsed.map((c, i) => arrayOf([
      text(ad.candidates[i].scope),
      text(c.address),
      uint(BigInt(c.port)),
      uint(c.priority),
      uint(c.generation),
    ]))),
  ]
  return arrayOf(fields)
}

const SIGNING_DOMAIN = Buffer.from('wrp-zero-config/1 advertisement signature', 'utf8')
const signingInput = ad => {
  const zeroed = structuredClone(ad)
  zeroed.signature = '00'.repeat(64)
  return Buffer.concat([SIGNING_DOMAIN, canonical(zeroed)])
}
const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex')
const verifySignature = ad => {
  try {
    const key = createPublicKey({
      key: Buffer.concat([ED25519_SPKI_PREFIX, Buffer.from(ad.signing_key, 'hex')]),
      format: 'der',
      type: 'spki',
    })
    return cryptoVerify(null, signingInput(ad), key, Buffer.from(ad.signature, 'hex'))
  } catch {
    return false
  }
}

const selectionOrder = ad => {
  const parsed = validate(ad)
  return ad.candidates
    .map((c, i) => ({ scope: c.scope, address: c.address, port: c.port, ...parsed[i] }))
    .sort((a, b) => a.rank - b.rank ||
      (b.priority > a.priority ? 1 : b.priority < a.priority ? -1 : 0) ||
      (b.generation > a.generation ? 1 : b.generation < a.generation ? -1 : 0) ||
      (a.address < b.address ? -1 : a.address > b.address ? 1 : 0) ||
      a.port - b.port)
    .map(c => [c.scope, c.address, String(c.port)])
}

let rejected = 0
let signatureRejected = 0
let vectors = 0
for (const row of fixture.vectors) {
  const encoded = canonical(row.advertisement)
  assert.equal(hex(encoded), row.canonical_bytes_hex)
  assert.equal(hex(sha256(encoded)), row.digest_hex)
  assert.deepEqual(selectionOrder(row.advertisement), row.selection_order)
  assert.equal(verifySignature(row.advertisement), true, 'vector signature')
  for (const mutate of [
    m => { m.signature = '00'.repeat(64) },
    m => { m.candidates[0].priority = String(Number(m.candidates[0].priority) + 1) },
  ]) {
    const changed = structuredClone(row.advertisement)
    mutate(changed)
    assert.equal(verifySignature(changed), false, 'tampered signature')
    signatureRejected++
  }
  vectors++
}
const base = fixture.vectors[0].advertisement
const mutations = [
  m => { m.profile = 'wrp-zero-config/2' },
  m => { m.node_id = 'A' + m.node_id.slice(1) },
  m => { m.node_id = m.node_id.slice(2) },
  m => { m.signature = m.signature.slice(2) },
  m => { m.service_profiles.reverse() },
  m => { m.service_profiles = [] },
  m => { m.service_profiles = [m.service_profiles[0], m.service_profiles[0]] },
  m => { m.service_profiles[0] = 'Helios/1' },
  m => { m.seq = '07' },
  m => { m.seq = '0' },
  m => { m.expires_at = m.issued_at },
  m => { m.expires_at = (BigInt(m.issued_at) + MAX_TTL_SECONDS + 1n).toString() },
  m => { m.candidates.reverse() },
  m => { m.candidates = [] },
  m => { m.candidates[0].scope = 'ipv4' },
  m => { m.candidates[1].address = '10.0.0.5' },
  m => { m.candidates[1].address = '100.64.1.1' },
  m => { m.candidates[0].address = '2001:db8::1' },
  m => { m.candidates[3].address = '8.8.8.8' },
  m => { m.candidates[4].address = 'fe80::1' },
  m => { m.candidates[0].address = '2001:4860:4860::ABCD' },
  m => { m.candidates[0].priority = '256' },
  m => { m.candidates[0].port = '0' },
  m => { m.extra = true },
  m => { m.candidates[0].extra = true },
  m => { m.candidates[0] = ['global-v6', '2001:4860:4860::8888', '7810', '200', '3'] },
  m => { m.candidates.push({ ...m.candidates[4] }) },
]
for (const [index, mutate] of mutations.entries()) {
  const changed = structuredClone(base)
  mutate(changed)
  assert.throws(() => canonical(changed), `mutation ${index}`)
  rejected++
}
process.stdout.write(JSON.stringify({
  profile,
  passed: true,
  vectors,
  negative_checks: rejected + signatureRejected,
  structural_negative_checks: rejected,
  signature_negative_checks: signatureRejected,
  signature_verified: true,
  scope: 'independent route-record CBOR/digest/selection-order/Ed25519-signature vectors; no enrollment, revocation, reachability or relay-session evidence',
}) + '\n')
