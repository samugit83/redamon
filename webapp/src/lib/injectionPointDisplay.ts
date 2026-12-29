/**
 * How the injection point scan's results are LABELLED in the drawer, the Node
 * Inspector and the Red Zone tab.
 *
 * The nodes store codes (`injection_proof: "pair"`, `injection_hints:
 * ["url_fetch"]`) because the agent's Cypher and the mute rules match on them.
 * Declared in graph_db/schema_sections.md ("Injection point properties").
 */

export interface InjectionPointDisplayField {
  label: string
  value: string
}

export const INJECTION_CLASS: Record<string, string> = {
  ssrf: 'SSRF',
  sql_injection: 'SQL injection',
  xpath_injection: 'XPath injection',
  query_injection: 'Query injection (engine unknown)',
  nosql_injection: 'NoSQL injection',
  ldap_injection: 'LDAP injection',
  template_injection: 'Template injection',
  open_redirect: 'Open redirect',
  verbose_error: 'Error page with internal details',
}

export const INJECTION_PROOF: Record<string, string> = {
  evaluated: 'the server did our arithmetic, twice',
  redirected: 'the site sent the browser to our address, twice',
  error_page: 'a framework error page',
  error_message: 'a known engine error message, twice',
  boolean: 'true and false questions got opposite answers, three times',
  operator: 'an operator and its opposite got opposite answers',
  pair: 'one quote breaks the page, two do not',
  wildcard: '* matched and the control symbol did not',
  name_only: 'its name and context only, nothing was sent',
}

const SUBTYPE: Record<string, string> = {
  webhook: 'webhook',
  document_render: 'document or screenshot rendering',
  media: 'image or media loading',
  link_preview: 'link preview',
  import_feed: 'import or feed',
  generic: 'not known',
}

const HINT: Record<string, string> = {
  url_fetch: 'an address the server may open',
  redirect: 'an address the browser is sent to',
  query: 'part of a database query',
  template: 'text put into a template',
  ldap: 'a directory lookup',
  nosql: 'a NoSQL query',
}

const HINT_REASON: Record<string, string> = {
  name: 'its name',
  value_is_url: 'its value is a web address',
  declared_url: 'the API specification declares a web address',
  route: 'the page it belongs to',
}

const RESULT: Record<string, string> = {
  reacted: 'reacted to test values',
  quiet: 'tested to the end, no reaction',
  blocked: 'a firewall answered instead of the site',
  skipped: 'not tested',
}

const REASON: Record<string, string> = {
  unexplained_break: 'a test value broke the page and nothing explains it',
  state_changing: 'the page looks like it deletes or changes something',
  login: 'a login form',
  payment: 'a payment page',
  file_upload: 'a file upload',
  csrf: 'an anti-forgery token',
  multipart: 'a multipart form',
  method: 'a method that is not tested',
  declared_only: 'only the API specification lists it',
  out_of_scope: 'out of scope',
  budget: 'the request limit was reached',
  rejected: 'the site refused every value',
  format_unknown: 'the body format is not known',
  form_unread: 'the page of this form no longer shows its button and hidden fields',
  ai_endpoint: 'an AI chat page',
  gone: 'the page no longer exists',
  unstable: 'the page changes on every visit',
  unreachable: 'the site did not answer',
  stopped: 'the scan stopped',
}

function list(value: unknown): string[] {
  if (Array.isArray(value)) return value.filter((v): v is string => typeof v === 'string' && v !== '')
  return typeof value === 'string' && value ? [value] : []
}

const text = (value: unknown) => (typeof value === 'string' ? value : '')
const labelled = (codes: string[], table: Record<string, string>) => codes.map(c => table[c] ?? c).join('; ')

/** The `source` of every finding of this scan. */
export const INJECTION_POINT_SOURCE = 'injection_point_scan'

export function isInjectionPointFinding(type: string | undefined, properties: Record<string, unknown> | undefined): boolean {
  return type === 'Vulnerability' && properties?.source === INJECTION_POINT_SOURCE
}

/**
 * A finding's properties as labelled rows. Empty fields are dropped. `confirmed`
 * is the caller's reading of the CONFIRMS edge; null when it cannot tell.
 */
export function injectionPointDisplayFields(
  properties: Record<string, unknown>,
  confirmed: boolean | null = null,
): InjectionPointDisplayField[] {
  const out: InjectionPointDisplayField[] = []
  const push = (label: string, value: string) => { if (value) out.push({ label, value }) }

  const kind = text(properties.injection_class)
  push('Class', INJECTION_CLASS[kind] ?? kind)

  if (properties.needs_agent_confirmation === true) {
    push('Status', confirmed === true
      ? 'Confirmed by the agent'
      : confirmed === false
        ? 'Lead: waiting for the agent to prove it (stays info until then)'
        : 'Lead: the agent proves it (stays info until then)')
  } else if (properties.needs_agent_confirmation === false) {
    push('Status', 'Finding: proven by recon')
  }

  const field = text(properties.injection_field)
  const position = text(properties.injection_position)
  push('Field', field && `${field}${position ? ` (${position})` : ''}`
    + (properties.injection_where === 'name' ? ', the name itself reacted' : ''))
  const path = text(properties.path)
  push('Page', path && [text(properties.http_method), path].filter(Boolean).join(' '))

  const proof = text(properties.injection_proof)
  push('Rests on', INJECTION_PROOF[proof] ?? proof)
  push('Engine', text(properties.injection_engine))
  push('Test value', text(properties.injection_payload))
  const subtype = text(properties.injection_subtype)
  push('Server probably uses it for', SUBTYPE[subtype] ?? subtype)
  if (typeof properties.confidence === 'number') push('Confidence', `${Math.round(properties.confidence * 100)}%`)
  push('Evidence', text(properties.evidence_snippet))
  return out
}

/** What the scan wrote on a Parameter: its probable use and the last test. */
export function parameterInjectionFields(properties: Record<string, unknown>): InjectionPointDisplayField[] {
  const out: InjectionPointDisplayField[] = []
  const push = (label: string, value: string) => { if (value) out.push({ label, value }) }
  push('Probably', labelled(list(properties.injection_hints), HINT))
  push('Because of', labelled(list(properties.injection_hint_reasons), HINT_REASON))
  const result = text(properties.injection_result)
  const reason = text(properties.injection_reason)
  push('Last test', result && [RESULT[result] ?? result, REASON[reason] ?? reason].filter(Boolean).join(': '))
  push('Tested', text(properties.injection_tested_at))
  if (properties.form_hidden === true) push('Form field', 'hidden, sent by no other scan')
  return out
}
