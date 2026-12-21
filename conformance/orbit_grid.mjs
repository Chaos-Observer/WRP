// Independent orbit-grid/1 verifier. Read one trusted manifest and a candidate page.
import { createHash } from 'node:crypto'
import { readFileSync } from 'node:fs'
import assert from 'node:assert/strict'

const hash = obj => createHash('sha256').update(JSON.stringify(obj)).digest('hex')
const [input, page] = JSON.parse(readFileSync(0, 'utf8'))
const { profile, seed, size, world } = input
const manifest = { profile, seed, size, world }
assert.deepEqual(input, manifest)
assert.equal(profile, 'orbit-grid/1')
assert(Number.isInteger(size) && size >= 3 && size <= 32)
for (const field of [seed, world]) assert(typeof field === 'string' && /^[a-z0-9-]{1,48}$/.test(field))
const cells = size ** 2
const candidates = []
for (let b = 0; b < cells; ++b) {
  if (b >= size) candidates.push([b-size,b])
  if (b % size) candidates.push([b-1,b])
}
const compare = ([a,b], [c,d]) => a-c || b-d
const ranked = candidates.map(pair => [hash([profile,manifest,...pair]), pair])
ranked.sort(([x,p],[y,q]) => x < y ? -1 : x > y ? 1 : compare(p,q))
const labels = Array.from({length: cells}, (_,i) => i)
const corridors = []
let remaining = Math.floor(cells / 4)
for (const [, [a,b]] of ranked) {
  const source = labels[a], target = labels[b]
  if (source === target) {
    if (!remaining) continue
    --remaining
  } else {
    for (let i = 0; i < cells; ++i) if (labels[i] === source) labels[i] = target
  }
  corridors.push([a,b])
}
corridors.sort(compare)
const base = hash({corridors,manifest})
let head = base, seq = 0
if (page) {
  assert.equal(page.length,3)
  assert.deepEqual(page[0],[base,0,base])
  assert(page[1].length <= 128)
  for (const row of page[1]) {
    const [,a,b] = row
    const index = corridors.findIndex(([i,j]) => a === i && b === j)
    assert(index >= 0)
    corridors.splice(index,1)
    const reached = new Set([0])
    for (const cell of reached) {
      for (const [i,j] of corridors) {
        if (i === cell) reached.add(j)
        if (j === cell) reached.add(i)
      }
    }
    assert.equal(reached.size,cells)
    head = hash(['remove/1', head, ++seq, a,b])
    assert.deepEqual(row,[seq,a,b,head])
  }
  assert.deepEqual(page[2],[base,seq,head])
}
console.log(JSON.stringify([[base,seq,head],hash(corridors)]))
