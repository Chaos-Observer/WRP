// Independent fixed-format backup check using Node.js cryptographic libraries.
// Every secret in the fixture is deliberately public synthetic test material.
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { argon2Sync, createCipheriv, createDecipheriv, createHash,
  createPrivateKey, createPublicKey } from 'node:crypto'

const fixture = JSON.parse(readFileSync(new URL('../../specs/im/device-key-backup-v1-vectors.json', import.meta.url), 'utf8'))
assert.equal(fixture.profile, 'wrp-im-device-key-backup/1')
assert.equal(fixture.status, 'experimental')
assert.deepEqual(fixture.parameters, {
  kdf: 'Argon2id', version: 19, memory_kib: 65536, passes: 3,
  parallelism: 4, output_bytes: 32, aead: 'ChaCha20-Poly1305'
})
const v = fixture.vector
const field = (text, length) => {
  assert.equal(typeof text, 'string')
  assert(/^[0-9a-f]+$/.test(text))
  assert.equal(text.length, length * 2)
  return Buffer.from(text, 'hex')
}
const phrase = field(v.passphrase_hex, v.passphrase_hex.length / 2)
const secret = field(v.signing_key, 64)
const publicKey = field(v.verification_key, 32)
const epoch = Buffer.alloc(8)
assert(/^[1-9][0-9]{0,19}$/.test(v.control_epoch))
epoch.writeBigUInt64BE(BigInt(v.control_epoch))
const header = Buffer.concat([
  Buffer.from('WRPIMKB1', 'ascii'), field(v.account, 32), field(v.device, 32),
  field(v.enrollment, 16), epoch, publicKey, field(v.salt, 16), field(v.nonce, 12)
])
assert.equal(header.length, 156)
const backup = field(v.backup_hex, 236)
assert.equal(createHash('sha256').update(backup).digest('hex'), v.sha256)
assert.deepEqual(backup.subarray(0, 156), header)

const derive = (passphrase, salt) => {
  assert(passphrase.length > 0 && passphrase.length <= 1024)
  assert.equal(salt.length, 16)
  return argon2Sync('argon2id', {
    message: passphrase, nonce: salt, parallelism: 4,
    tagLength: 32, memory: 65536, passes: 3
  })
}
const wrappingKey = derive(phrase, header.subarray(128, 144))
const encrypt = (data, aad) => {
  const cipher = createCipheriv('chacha20-poly1305', wrappingKey, aad.subarray(144, 156), { authTagLength: 16 })
  cipher.setAAD(aad, { plaintextLength: 64 })
  const sealed = Buffer.concat([cipher.update(data), cipher.final()])
  return Buffer.concat([aad, sealed, cipher.getAuthTag()])
}
assert.deepEqual(encrypt(secret, header), backup)

const parse = bytes => {
  assert.equal(bytes.length, 236)
  assert.deepEqual(bytes.subarray(0, 8), Buffer.from('WRPIMKB1', 'ascii'))
  for (const [start, end] of [[8, 40], [40, 72], [72, 88], [96, 128]]) {
    assert(bytes.subarray(start, end).some(byte => byte !== 0))
  }
  return bytes
}
const restore = (bytes, passphrase, approved = header.subarray(8, 128)) => {
  parse(bytes)
  assert.deepEqual(bytes.subarray(8, 128), approved)
  const key = derive(passphrase, bytes.subarray(128, 144))
  try {
    const decipher = createDecipheriv('chacha20-poly1305', key, bytes.subarray(144, 156), { authTagLength: 16 })
    decipher.setAuthTag(bytes.subarray(220, 236))
    decipher.setAAD(bytes.subarray(0, 156), { plaintextLength: 64 })
    const clear = Buffer.concat([decipher.update(bytes.subarray(156, 220)), decipher.final()])
    assert.equal(clear.length, 64)
    // RFC 8410 PKCS#8 wrapper around the deliberately public Ed25519 seed.
    const pkcs8 = Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), clear.subarray(0, 32)])
    const privateKey = createPrivateKey({ key: pkcs8, type: 'pkcs8', format: 'der' })
    const derivedPublic = createPublicKey(privateKey).export({ type: 'spki', format: 'der' }).subarray(-32)
    assert.deepEqual(derivedPublic, bytes.subarray(96, 128))
    assert.deepEqual(clear.subarray(32, 64), derivedPublic)
    return clear
  } finally {
    key.fill(0)
  }
}
assert.deepEqual(restore(backup, phrase), secret)
const initialHeader = Buffer.from(header)
initialHeader.fill(0, 88, 96)
const initialBackup = encrypt(secret, initialHeader)
assert.deepEqual(restore(initialBackup, phrase, initialHeader.subarray(8, 128)), secret)
assert.throws(() => restore(backup, Buffer.from('wrong public test passphrase')))
for (const length of [0, 7, 8, 155, 156, 220, 235]) assert.throws(() => parse(backup.subarray(0, length)))
assert.throws(() => parse(Buffer.concat([backup, Buffer.from([0])])))
for (const index of [0, 7, 8, 40, 72, 88, 96, 128, 144, 156, 235]) {
  const changed = Buffer.from(backup)
  changed[index] ^= 1
  assert.throws(() => restore(changed, phrase))
}
for (const [start, end] of [[8, 40], [40, 72], [72, 88], [96, 128]]) {
  const zero = Buffer.from(backup)
  zero.fill(0, start, end)
  assert.throws(() => parse(zero))
}
// A valid authenticated container still has to contain the approved key.
assert.throws(() => restore(encrypt(Buffer.alloc(64, 77), header), phrase))
wrappingKey.fill(0)
console.log('PASS experimental IM signing-key backup, independent encoding and rejection boundaries')
