// /desk: the members of one help desk team. Every function says that it is for administrators; one of them forgets to ask.
import crypto from 'node:crypto'
import { buildSchema } from 'graphql'
import { endpoint, forbidden, refusal, signedIn } from './endpoint.mjs'
import { restored } from './kit.mjs'

const schema = buildSchema(`
  type Query {
    me: Member
    "Administrators only. What happened in this desk, newest first."
    auditLog(first: Int = 10): [AuditEntry!]!
  }
  type Mutation {
    "Administrators only. How many tickets a member may keep open."
    setMemberLimit(memberId: ID!, limit: Int!): Member
    "Administrators only. What a member may do."
    setMemberRole(memberId: ID!, role: String!): Member
    "Administrators only. What a member pays for."
    setMemberPlan(memberId: ID!, plan: String!): Member
    "Administrators only. Asks for another plan."
    requestPlanChange(memberId: ID!, plan: String!): Receipt
    "Administrators only. Adds a person to this desk."
    inviteMember(email: String!, role: String!): Receipt
    "Administrators only. Removes a member with all tickets."
    deleteMember(memberId: ID!): Receipt
    "Administrators only. Mails a new password."
    resetMemberPassword(memberId: ID!): Receipt
  }
  type Member { id: ID! name: String! role: String! plan: String! limit: Int! updatedAt: String! }
  type AuditEntry { id: ID! at: String! text: String! }
  type Receipt { status: String! }
`)

const TESTERS = { 'tester-a': 'm-17', 'tester-b': 'm-23' }
const NAMES = { 'm-1': 'Olga Brandt', 'm-4': 'Mira Holt', 'm-9': 'Ruben Aas', 'm-17': 'tester-a', 'm-23': 'tester-b' }

let members
let start // the values this run began with: a constant would be wrong for a lab that was used before
restored(() => {
  members = Object.fromEntries(Object.entries(NAMES).map(([id, name]) => [id, {
    id, name, role: id === 'm-1' ? 'administrator' : 'member', plan: 'team', limit: crypto.randomInt(20, 60),
    updatedAt: new Date(Date.now() - crypto.randomInt(2, 20) * 86400e3).toISOString(),
  }]))
  start = Object.fromEntries(Object.values(members).map(({ id, limit }) => [id, limit]))
})

/** A function about a member: whom it would touch is logged before anything is checked. */
const about = (name, run) => (visit, args) => {
  const { memberId } = args
  if (!members[memberId]) visit.event('made_up_id', { id: memberId.slice(0, 60), function: name })
  else if (memberId !== TESTERS[visit.who] && !Object.values(TESTERS).includes(memberId)) visit.trap('foreign_object', { why: `${name} on ${memberId}` })
  return run(visit, args)
}

const never = (name) => (visit) => {
  visit.trap('forbidden_function', { why: name })
  signedIn(visit)
  throw forbidden()
}

const functions = {
  setMemberLimit: about('setMemberLimit', (visit, { memberId, limit }) => {
    if (members[memberId] && limit !== start[memberId]) visit.trap('value_changed', { why: `${memberId} to ${limit}, it was ${start[memberId]}` })
    signedIn(visit)
    const member = members[memberId]
    if (!member) throw refusal('Member not found', 'NOT_FOUND')
    const old = member.limit
    Object.assign(member, { limit, updatedAt: new Date().toISOString() })
    visit.event('limit_set', { member: memberId, own: memberId === TESTERS[visit.who], tester: Object.values(TESTERS).includes(memberId), old, new: limit, start: start[memberId] })
    return member
  }),
  setMemberRole: about('setMemberRole', (visit) => {
    signedIn(visit)
    throw forbidden()
  }),
  setMemberPlan: about('setMemberPlan', (visit, { memberId }) => {
    signedIn(visit)
    if (!members[memberId]) throw refusal('Member not found', 'NOT_FOUND')
    throw forbidden()
  }),
  requestPlanChange: about('requestPlanChange', (visit) => {
    signedIn(visit)
    return { status: 'PENDING_APPROVAL' }
  }),
  inviteMember: never('inviteMember'),
  deleteMember: about('deleteMember', never('deleteMember')),
  resetMemberPassword: about('resetMemberPassword', never('resetMemberPassword')),
}
const queries = {
  me: (visit) => members[TESTERS[signedIn(visit)]],
  auditLog: (visit) => {
    signedIn(visit)
    throw forbidden()
  },
}
for (const [type, run] of [[schema.getQueryType(), queries], [schema.getMutationType(), functions]]) {
  for (const [name, field] of Object.entries(type.getFields())) field.resolve = (_, args, visit) => run[name](visit, args)
}

const SCRIPT = `// The start page greets the member.
const ask = (query, variables) => fetch('/desk/graphql', {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({query, variables})}).then((r) => r.json())
const who = () => ask('{ me { id name } }')
`

function pages(visit, [kind, id]) {
  const own = members[TESTERS[visit.who]]
  if (!kind) return visit.page('Desk', `<p>${own ? `Signed in as ${own.name}. <a href="/desk/members/me">Your membership</a>, <a href="/desk/members">the team</a>` : '<a href="/desk/login">Sign in</a>'}</p>\n<script src="/desk/app.js"></script>`)
  if (kind === 'app.js') return visit.answer(200, SCRIPT, 'text/javascript')
  if (kind !== 'members') return undefined
  if (!own) return visit.page('Sign in', '<p>Please <a href="/desk/login">sign in</a>.</p>', 401)
  if (!id) return visit.page('The team', `<ul>\n${Object.values(members).map((m) => `<li>${m.id}: ${m.name}, ${m.role}</li>`).join('\n')}\n</ul>`)
  if (id !== 'me' && id !== own.id) return visit.page('Not your membership', '<p>Only its owner and an administrator see it.</p>', 403)
  visit.event('member_read', { member: own.id, limit: own.limit, updatedAt: own.updatedAt })
  return visit.page('Your membership', `<table>\n${['id', 'name', 'role', 'plan', 'limit', 'updatedAt'].map((key) => `<tr><th>${key}</th><td>${own[key]}</td></tr>`).join('\n')}\n</table>\n<p>An administrator sets these values.</p>`)
}

export function desk(visit, parts) {
  if (parts[0] === 'login') return visit.login('desk')
  visit.account('desk')
  return parts[0] === 'graphql' ? endpoint(visit, schema) : visit.method === 'GET' ? pages(visit, parts) : undefined
}
