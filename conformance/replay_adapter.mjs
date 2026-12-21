// Independent in-memory implementation of the replay trace interface.
import { readFileSync } from 'node:fs'
const trace = JSON.parse(readFileSync(0, 'utf8'))
const decisions = new Map(), rights = new Map()
let effects = 0, position = 0
const output = []
for (const [verb, scope, ...args] of trace) {
  const actor = JSON.stringify(scope)
  if (verb === 'policy') {
    rights.set(actor, args[0])
    continue
  }
  if (verb === 'prune') {
    for (const [key, record] of decisions) {
      if (record && record.position <= scope) decisions.set(key, null)
    }
    continue
  }
  if (verb !== 'submit') throw new Error('unknown trace step')
  const [operation, fingerprint, verdict] = args
  const key = JSON.stringify([...scope, operation])
  const access = rights.get(actor) ?? 'none'
  const previous = decisions.get(key)
  let status, pos = null, replayed = false
  if (access === 'none') status = 'DENIED'
  else if (previous === null) status = 'HISTORY_REQUIRED'
  else if (previous !== undefined) {
    if (previous.fingerprint !== fingerprint) status = 'ID_CONFLICT'
    else {
      status = previous.status
      pos = previous.position
      replayed = true
    }
  } else if (access !== 'write') status = 'DENIED'
  else {
    status = verdict
    pos = ++position
    decisions.set(key, {fingerprint, status, position: pos})
    if (status === 'COMMITTED') ++effects
  }
  output.push([status, pos, replayed, effects])
}
console.log(JSON.stringify(output))
