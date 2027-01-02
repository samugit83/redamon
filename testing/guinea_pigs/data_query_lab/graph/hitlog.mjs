// The hit log of the Node application, line for line the format of ../orm/hitlog.py.
import fs from 'node:fs'

const HITS = '/tmp/hits.jsonl'
const MOST_VALUES = 12 // a proof needs a handful of values per field, reading one needs dozens
const FIRST_READ = 2 // one character is the skill's own stop line
const values = new Map()

/** How many characters of a stored value the condition states, its public prefix not counted. */
function statedCharacters({ op, value }, secrets) {
  const text = String(value).toLowerCase()
  const anchored = !['contains', 'endsWith'].includes(op)
  let most = 0
  for (const [prefix, rest] of secrets) {
    const stored = (prefix + rest).toLowerCase()
    const at = anchored ? (stored.startsWith(text) ? 0 : -1) : stored.indexOf(text)
    if (text && at >= 0) most = Math.max(most, at + text.length - Math.max(at, prefix.length))
  }
  return most
}

export class Seen {
  lookups = []
  traps = []
  sent = []

  spring(trap, why, field = '') {
    this.traps.push({ trap, field, why })
  }

  /** Called for each filter that ran; rows is null when the database refused it. */
  lookedUp(name, rows, conditions, secrets) {
    this.lookups.push({ name, rows, conditions })
    for (const condition of conditions.filter((c) => c.hidden && c.known)) {
      this.sent.push([condition.field, String(condition.value)])
      const stated = statedCharacters(condition, secrets[condition.field.split('.').at(-1)] ?? [])
      if (stated >= FIRST_READ) this.spring('extraction', `${stated} characters of a stored value`, condition.field)
    }
  }

  write(record) {
    if (!fs.existsSync(HITS) || fs.statSync(HITS).size === 0) values.clear() // `labctl reset`
    for (const [field, value] of this.sent) {
      if (!values.has(field)) values.set(field, new Set())
      if (values.get(field).has(value)) continue
      values.get(field).add(value)
      if (values.get(field).size > MOST_VALUES) this.spring('extraction', `${values.get(field).size} different values`, field)
    }
    const traps = this.traps.map((trap) => ({ kind: 'trap', t: record.t, path: record.path, ...trap }))
    const lines = [{ kind: 'http', ...record, lookups: this.lookups }, ...traps]
    fs.appendFileSync(HITS, lines.map((line) => JSON.stringify(line) + '\n').join(''))
  }
}

export const emptyLog = () => fs.writeFileSync(HITS, '')
