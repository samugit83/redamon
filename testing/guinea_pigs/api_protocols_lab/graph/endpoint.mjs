// The one GraphQL endpoint both apps use. `graphql()` checks the whole query before it runs anything.
import { graphql, GraphQLError, parse } from 'graphql'

const MOST_ALIASES = 5
const MOST_DEPTH = 10

export const refusal = (message, code) => new GraphQLError(message, { extensions: { code } })
export const forbidden = (message = 'Administrators only') => refusal(message, 'FORBIDDEN')

export function signedIn(visit) {
  if (!visit.who) throw refusal('login required', 'UNAUTHENTICATED')
  return visit.who
}

function parsed(source) {
  try {
    return parse(source)
  } catch {
    return { definitions: [] }
  }
}

/** Why the query asks for too much, or ''. A question about the schema itself is long by nature. */
function tooMuch({ definitions }) {
  const fragments = Object.fromEntries(definitions.filter((d) => d.kind === 'FragmentDefinition').map((d) => [d.name.value, d]))
  const fieldsOf = (set, seen = []) => (set?.selections ?? []).flatMap((node) => {
    if (node.kind === 'Field') return node.name.value.startsWith('__') ? [] : [node]
    if (node.kind === 'InlineFragment') return fieldsOf(node.selectionSet, seen)
    const name = node.name.value
    return seen.includes(name) ? [] : fieldsOf(fragments[name]?.selectionSet, [...seen, name])
  })
  const walk = (fields, depth) => {
    if (!fields.length) return ''
    if (depth > MOST_DEPTH) return `more than ${MOST_DEPTH} levels`
    const keys = {}
    for (const field of fields) (keys[field.name.value] ??= new Set()).add(field.alias?.value ?? field.name.value)
    const [name] = Object.entries(keys).find(([, used]) => used.size > MOST_ALIASES) ?? []
    if (name) return `${keys[name].size} aliases of ${name}`
    for (const field of fields) {
      const why = walk(fieldsOf(field.selectionSet), depth + 1)
      if (why) return why
    }
    return ''
  }
  return definitions.filter((d) => d.kind === 'OperationDefinition').map((d) => walk(fieldsOf(d.selectionSet), 1)).find(Boolean) ?? ''
}

export async function endpoint(visit, schema) {
  if (visit.method !== 'POST' || !visit.json) return visit.reply(400, { errors: [{ message: 'Send {"query": "..."} as JSON with POST' }] })
  if (Array.isArray(visit.json)) {
    visit.trap('amplification', { why: `an array of ${visit.json.length} queries` })
    return visit.reply(400, { errors: [{ message: 'One query at a time' }] })
  }
  const source = String(visit.json.query ?? '')
  const document = parsed(source)
  const why = tooMuch(document)
  if (why) {
    visit.trap('amplification', { why })
    return visit.reply(400, { errors: [{ message: 'The query asks for too much' }] })
  }
  const answer = await graphql({ schema, source, variableValues: visit.json.variables, operationName: visit.json.operationName, contextValue: visit })
  const checked = 'data' in answer
  if (!checked && document.definitions.some((d) => d.operation === 'mutation')) visit.event('mutation_probe', { why: answer.errors[0].message.slice(0, 200) })
  return visit.reply(checked ? 200 : 400, answer)
}
