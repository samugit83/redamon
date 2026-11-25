/**
 * A static check of the Cypher the Insights routes and the report share: every
 * MATCH pattern that binds no variable already bound must anchor on a node
 * keyed on both tenant keys (`v.user_id = $uid AND v.project_id = $pid`, or the
 * inline map `{user_id: $uid | <bound>.user_id, project_id: $pid}`), and a
 * global reference node (CVE, MitreData, Capec) is reached only through one.
 * Test-only: the routes never parse Cypher.
 */
import { DISPLAY_ONLY_PROPS } from '@/lib/secrets/secretProps'

const REFERENCE = new Set(['CVE', 'MitreData', 'Capec'])
const CLAUSE = /^(WHERE|WITH|RETURN|OPTIONAL|MATCH|UNWIND|CALL|ORDER|UNION|LIMIT|SKIP)\b/

/** Where a MATCH's pattern list ends: the next clause keyword, or a `}` closing a subquery, at depth 0. */
function sectionEnd(rest: string): number {
  let depth = 0
  for (let i = 0; i < rest.length; i++) {
    const ch = rest[i]
    if (ch === '(' || ch === '[' || ch === '{') depth++
    else if (ch === ')' || ch === ']') depth--
    else if (ch === '}') { if (depth === 0) return i; depth-- }
    else if (depth === 0 && /\w/.test(ch) && !/\w/.test(rest[i - 1] ?? ' ') && CLAUSE.test(rest.slice(i))) return i
  }
  return rest.length
}
const NODE = /\(\s*([A-Za-z_][A-Za-z0-9_]*)?\s*(:[A-Za-z_|:]+)?\s*(\{[^}]*\})?\s*\)/g

function blankStrings(cypher: string): string {
  return cypher.replace(/'(?:[^'\\]|\\.)*'/g, m => `'${'x'.repeat(Math.max(0, m.length - 2))}'`)
}

function splitTopLevel(text: string): string[] {
  const out: string[] = []
  let depth = 0
  let cur = ''
  for (const ch of text) {
    if (ch === '(' || ch === '[' || ch === '{') depth++
    if (ch === ')' || ch === ']' || ch === '}') depth--
    if (ch === ',' && depth === 0) { out.push(cur); cur = '' } else cur += ch
  }
  if (cur.trim()) out.push(cur)
  return out
}

function keyedInWhere(cypher: string, v: string): boolean {
  return new RegExp(`\\b${v}\\.user_id = \\$uid\\b`).test(cypher) && new RegExp(`\\b${v}\\.project_id = \\$pid\\b`).test(cypher)
}

function keyedInline(map: string | undefined, bound: Set<string>): boolean {
  if (!map) return false
  const user = /user_id:\s*(\$uid|([A-Za-z_]\w*)\.user_id)\b/.exec(map)
  const project = /project_id:\s*\$pid\b/.test(map)
  return !!user && project && (user[1] === '$uid' || bound.has(user[2]))
}

/** The MATCH patterns of `cypher` that read outside the tenant; empty when every one is scoped. */
export function unscopedPatterns(cypher: string): string[] {
  const text = blankStrings(cypher)
  const bound = new Set<string>()
  const bad: string[] = []
  const re = /\b(?:OPTIONAL\s+)?MATCH\s+/g
  let m: RegExpExecArray | null
  while ((m = re.exec(text))) {
    // A variable an earlier WITH or UNWIND named is bound too.
    for (const a of text.slice(0, m.index).matchAll(/\bAS\s+([A-Za-z_]\w*)/g)) bound.add(a[1])
    const rest = text.slice(m.index + m[0].length)
    const section = rest.slice(0, sectionEnd(rest))
    for (const pattern of splitTopLevel(section)) {
      const nodes = [...pattern.matchAll(NODE)].map(n => ({ v: n[1], labels: (n[2] ?? '').split(/[:|]/).filter(Boolean), map: n[3] }))
      if (!nodes.length) continue
      const anchored = nodes.some(n => n.v && bound.has(n.v))
      const keyed = nodes.some(n => (n.v && keyedInWhere(text, n.v)) || keyedInline(n.map, bound))
      const onlyReference = nodes.every(n => n.labels.length > 0 && n.labels.every(l => REFERENCE.has(l)))
      if (!anchored && (!keyed || onlyReference)) bad.push(pattern.trim())
      for (const n of nodes) if (n.v) bound.add(n.v)
    }
  }
  return bad
}

/** Display-only property names a Cypher string mentions (it must name none). */
export function displayOnlyNames(cypher: string): string[] {
  return [...DISPLAY_ONLY_PROPS].filter(p => new RegExp(`\\b${p}\\b`).test(cypher))
}

/** Whole-property reads the shaping layer would have to strip; only the chains route may (and strips). */
export function wholeNodeReads(cypher: string): boolean {
  return /\bproperties\s*\(|\{\s*\.\*\s*\}/.test(cypher)
}

/** Every exported zero-argument `...Cypher` builder of a module, by name. */
export function cypherBuilders(mod: Record<string, unknown>): [string, string][] {
  return Object.entries(mod)
    .filter(([name, fn]) => name.endsWith('Cypher') && typeof fn === 'function' && (fn as () => unknown).length === 0)
    .map(([name, fn]) => [name, String((fn as () => string)())])
}
