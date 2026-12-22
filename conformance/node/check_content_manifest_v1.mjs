// Independent TypeScript/JavaScript-side verification for wrp-content-manifest/1.
// This intentionally has no dependency on Rust or the Rust implementation.
import { readFileSync } from 'node:fs'
import { createHash } from 'node:crypto'
import assert from 'node:assert/strict'

const fixture = JSON.parse(readFileSync(new URL('../../specs/content/manifest-v1-vectors.json', import.meta.url), 'utf8'))
const profile = 'wrp-content-manifest/1'
assert.equal(fixture.profile, profile)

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

const sha256 = data => createHash('sha256').update(data).digest()
const hex = data => Buffer.from(data).toString('hex')
const decoded = hexValue => Buffer.from(hexValue, 'hex')
const kinds = new Set(['scene-json', 'mesh-glb', 'texture-png', 'texture-webp'])
const extensions = { 'scene-json': '.json', 'mesh-glb': '.glb', 'texture-png': '.png', 'texture-webp': '.webp' }
const validPath = path => {
  if (typeof path !== 'string' || path.length === 0 || path.length > 192) return false
  return path.split('/').every(part => {
    if (!part || part.startsWith('.') || part.endsWith('.') || !/^[a-z0-9_.-]+$/.test(part)) return false
    const base = part.split('.')[0]
    return !new Set(['con', 'prn', 'aux', 'nul', 'clock$']).has(base) &&
      !(base.length === 4 && /^(com|lpt)[1-9]$/.test(base))
  })
}
const decimal = value => {
  assert.equal(typeof value, 'string')
  assert(/^(0|[1-9][0-9]{0,19})$/.test(value))
  const n = BigInt(value)
  assert(n <= 0xffffffffffffffffn)
  return n
}
const digestBytes = value => {
  assert.equal(typeof value, 'string')
  assert(/^[0-9a-f]{64}$/.test(value))
  return Buffer.from(value, 'hex')
}
const validate = manifest => {
  assert.deepEqual(Object.keys(manifest).sort(), ['entry','files','license','package','profile'])
  assert.equal(typeof manifest.package, 'string')
  assert.equal(manifest.profile, profile)
  assert(/^[a-z0-9_-]{1,96}$/.test(manifest.package))
  assert(typeof manifest.entry === 'string' && validPath(manifest.entry))
  assert(typeof manifest.license === 'string' && manifest.license.length > 0 && manifest.license.length <= 128 && /^[\x20-\x7e]+$/.test(manifest.license))
  assert(Array.isArray(manifest.files) && manifest.files.length > 0 && manifest.files.length <= 512)
  for (let i = 1; i < manifest.files.length; i++) assert(manifest.files[i - 1].path < manifest.files[i].path)
  let total = 0n
  const paths = new Set(manifest.files.map(f => f.path))
  for (const file of manifest.files) {
    assert.deepEqual(Object.keys(file).sort(), ['bytes','kind','path','sha256'])
    assert(validPath(file.path) && kinds.has(file.kind) && file.path.endsWith(extensions[file.kind]))
    for (const m of file.path.matchAll(/\//g)) assert(!paths.has(file.path.slice(0, m.index)))
    const n = decimal(file.bytes)
    assert(n <= 64n * 1024n * 1024n)
    total += n
    assert(total <= 256n * 1024n * 1024n)
    digestBytes(file.sha256)
  }
  assert(manifest.files.some(file => file.path === manifest.entry && file.kind === 'scene-json'))
}
const canonical = manifest => {
  validate(manifest)
  const fields = [text(manifest.profile), text(manifest.package), text(manifest.entry), text(manifest.license)]
  const files = manifest.files.map(file => arrayOf([
    text(file.path), text(file.kind), uint(decimal(file.bytes)), byteString(file.sha256),
  ]))
  return arrayOf([...fields, arrayOf(files)])
}
const verifyPackage = (manifest, resources) => {
  validate(manifest)
  assert.equal(Object.keys(resources).length, manifest.files.length)
  const seen = new Set()
  for (const file of manifest.files) {
    assert(!seen.has(file.path))
    seen.add(file.path)
    assert(Object.hasOwn(resources, file.path))
    const resource = decoded(resources[file.path])
    assert.equal(BigInt(resource.length), decimal(file.bytes))
    assert.equal(hex(sha256(resource)), file.sha256)
  }
}

let rejected = 0
assert(fixture.vectors.length > 0)
for (const row of fixture.vectors) {
  const encoded = canonical(row.manifest)
  assert.equal(hex(encoded), row.canonical_bytes_hex)
  assert.equal(hex(sha256(encoded)), row.digest_hex)
  verifyPackage(row.manifest, row.resources)
  for (const [mutationIndex, mutate] of [
    m => { m.files[0].sha256 = `z${m.files[0].sha256.slice(1)}` },
    m => { m.files.pop() },
    m => { m.files[0].path = '../mesh.glb' },
    m => { m.files[1].bytes = '015' },
    m => { m.entry = 'missing.json' },
    m => { m.files[0].kind = 'script-js' },
    m => { m.files.reverse() },
    m => { m.files.push({ ...m.files[1], path: 'z.txt' }) },
    m => { m.files.push({ ...m.files[1], path: 'scene.json/child.json' }) },
    m => { m.files[0].url = 'none' },
    m => { m.package = 42 },
    m => { m.files[0].bytes = '67108865' },
    m => { m.script = 'none' },
  ].entries()) {
    const changed = structuredClone(row.manifest)
    mutate(changed)
    assert.throws(() => canonical(changed), `mutation ${mutationIndex}`)
    rejected++
  }
  const extra = { ...row.resources, 'extra.json': row.resources['scene.json'] }
  const changed = structuredClone(row.manifest)
  changed.files[0].sha256 = '0'.repeat(64)
  assert.notEqual(hex(sha256(canonical(changed))), row.digest_hex)
  assert.throws(() => verifyPackage(changed, row.resources))
  rejected++
  assert.throws(() => verifyPackage(row.manifest, extra))
  rejected++
}
process.stdout.write(JSON.stringify({ profile, passed: true, vectors: fixture.vectors.length, negative_checks: rejected,
  scope: 'independent manifest CBOR/digest/package-integrity vectors; no publisher authentication, archive extraction or sandbox' }) + '\n')
