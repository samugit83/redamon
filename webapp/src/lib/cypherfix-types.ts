// =============================================================================
// CypherFix - TypeScript Types for WebSocket Messages & Payloads
// =============================================================================

// The triage agent writes these names (agentic/cypherfix_triage/remediation.py);
// agentic/tests/test_cypherfix_vocab_parity.py fails when its lists drift from
// this file.
import vocab from './cypherfix-vocab.json'

// ── Triage Agent Messages ────────────────────────────────────────────────────

export enum CypherFixTriageMessageType {
  // Client → Server
  INIT = 'init',
  START_TRIAGE = 'start_triage',
  STOP = 'stop',
  PING = 'ping',

  // Server → Client
  CONNECTED = 'connected',
  TRIAGE_PHASE = 'triage_phase',
  TRIAGE_FINDING = 'triage_finding',
  THINKING = 'thinking',
  THINKING_CHUNK = 'thinking_chunk',
  TOOL_START = 'tool_start',
  TOOL_COMPLETE = 'tool_complete',
  TRIAGE_COMPLETE = 'triage_complete',
  ERROR = 'error',
  PONG = 'pong',
  STOPPED = 'stopped',
}

/** The phases a triage run reports, in the order it runs them
 *  (agentic/cypherfix_triage/orchestrator.py). */
export const TRIAGE_PHASES = [
  'authorizing',
  'scoring',
  'grouping',
  'reviewing',
  'writing_remediations',
  'publishing',
] as const

export type TriagePhase = (typeof TRIAGE_PHASES)[number]

export const TRIAGE_PHASE_LABELS: Record<TriagePhase, string> = {
  authorizing: 'Checking the project',
  scoring: 'Scoring findings',
  grouping: 'Grouping findings by fix',
  reviewing: 'Reviewing the evidence',
  writing_remediations: 'Writing fix items',
  publishing: 'Publishing the results',
}

/** A phase id from an agent newer than this build falls back to the raw id. */
export function triagePhaseLabel(phase: string | null | undefined): string {
  if (!phase) return ''
  return TRIAGE_PHASE_LABELS[phase as TriagePhase] ?? phase
}

/** The agent refuses a Stop while the run publishes: a cancel then would
 *  leave the board and the fix list disagreeing. */
export const PUBLISHING_STOP_REFUSAL = 'The run is publishing and will finish in moments.'

export interface TriagePhasePayload {
  phase: TriagePhase
  description: string
  progress: number
}

export interface TriageFindingPayload {
  title: string
  severity: string
  category: string
  cveIds: string[]
  affectedAssets: number
}

export interface TriageCompletePayload {
  total_remediations: number
  by_severity: Record<string, number>
  by_type: Record<string, number>
  summary: string
}

// ── CodeFix Agent Messages ───────────────────────────────────────────────────

export enum CypherFixCodeFixMessageType {
  // Client → Server
  INIT = 'init',
  START_FIX = 'start_fix',
  /** Follow the run already going on an item (it outlives the tab that started it). */
  ATTACH = 'attach',
  BLOCK_DECISION = 'block_decision',
  GUIDANCE = 'guidance',
  STOP = 'stop',
  PING = 'ping',

  // Server → Client
  CONNECTED = 'connected',
  /** Now following a run; everything it sent so far is replayed next. */
  ATTACHED = 'attached',
  /** No run of yours on that item: start one. */
  NOT_RUNNING = 'not_running',
  CODEFIX_PHASE = 'codefix_phase',
  THINKING = 'thinking',
  THINKING_CHUNK = 'thinking_chunk',
  TOOL_START = 'tool_start',
  TOOL_COMPLETE = 'tool_complete',
  FIX_PLAN = 'fix_plan',
  DIFF_BLOCK = 'diff_block',
  BLOCK_STATUS = 'block_status',
  PR_CREATED = 'pr_created',
  CODEFIX_COMPLETE = 'codefix_complete',
  ERROR = 'error',
  PONG = 'pong',
  STOPPED = 'stopped',
}

export type CodeFixPhase =
  | 'cloning_repo'
  | 'exploring_codebase'
  | 'planning_fix'
  | 'implementing_fix'
  | 'awaiting_approval'
  | 'verifying_fix'
  | 'creating_pr'

export interface DiffBlockPayload {
  block_id: string
  file_path: string
  language: string
  old_code: string
  new_code: string
  context_before: string
  context_after: string
  start_line: number
  end_line: number
  description: string
  status: 'pending' | 'accepted' | 'rejected'
}

export interface FixPlanPayload {
  files: Array<{
    path: string
    action: 'edit' | 'create' | 'delete'
    description: string
  }>
  approach: string
  risks: string[]
  estimated_blocks: number
}

export interface BlockDecisionPayload {
  block_id: string
  decision: 'accept' | 'reject'
  reason?: string
}

export interface PRCreatedPayload {
  pr_url: string
  pr_number: number
  branch: string
  title: string
  files_changed: number
  additions: number
  deletions: number
}

// ── Shared / Remediation Types ───────────────────────────────────────────────

export type RemediationSeverity = 'critical' | 'high' | 'medium' | 'low' | 'info'

export type RemediationStatus =
  | 'pending'
  | 'in_progress'
  | 'no_fix'
  | 'code_review'
  | 'pr_created'
  | 'resolved'
  | 'dismissed'

export type RemediationType = keyof typeof vocab.remediationTypes

export type FixComplexity = keyof typeof vocab.fixComplexities

export const REMEDIATION_TYPES = Object.keys(vocab.remediationTypes) as RemediationType[]

export const FIX_COMPLEXITIES = Object.keys(vocab.fixComplexities) as FixComplexity[]

export interface Remediation {
  id: string
  projectId: string
  title: string
  description: string
  severity: RemediationSeverity
  priority: number
  category: string
  /** As stored, which may be a legacy name: read it with remediationTypeOf. */
  remediationType: string
  /** At most five host names; affectedAssetCount is the total. Read with affectedAssetLabels. */
  affectedAssets: string[]
  /** 0 on a row no run has refreshed since the column was added. */
  affectedAssetCount: number
  cvssScore: number | null
  cveIds: string[]
  cweIds: string[]
  capecIds: string[]
  /** White-box only: `path:line[-end] (role symbol)` places in the attached source (lib/codeLocations.ts). */
  codeLocations?: string[]
  evidence: string
  attackChainPath: string
  exploitAvailable: boolean
  cisaKev: boolean
  solution: string
  /** As stored, which may be a legacy name: read it with fixComplexityOf. */
  fixComplexity: string
  estimatedFiles: number
  targetRepo: string
  targetBranch: string
  fixBranch: string
  prUrl: string
  prStatus: string
  status: RemediationStatus
  agentSessionId: string
  agentNotes: string
  /** The last CodeFix run's review history. A row from before it was grouped holds
   *  flat snake_case blocks: read it with fileChangesOf. */
  fileChanges: FileChange[]
  /** The triage group the item fixes (one problem, one fix); null on a row from before it. */
  groupKey?: string | null
  createdAt: string
  updatedAt: string
}

/** Triage groups the RedAmon agent's own findings under `agent:` keys (agentic/cypherfix_triage/grouping.py). */
export const AGENT_GROUP_PREFIX = 'agent:'

/** A fix item for findings the RedAmon agent recorded itself: the "Agent-verified" badge. */
export function isAgentVerified(remediation: { groupKey?: string | null }): boolean {
  return typeof remediation.groupKey === 'string' && remediation.groupKey.startsWith(AGENT_GROUP_PREFIX)
}

export type FileChangeBlockStatus = 'pending' | 'accepted' | 'rejected'

/** One proposed change, as agentic/cypherfix_codefix/file_changes.py serializes it.
 *  `pending`: nobody decided (the run ended first, or approval is off). */
export interface FileChangeBlock {
  id: string
  oldCode: string
  newCode: string
  status: FileChangeBlockStatus
  description?: string
  startLine?: number
  endLine?: number
}

export interface FileChange {
  filePath: string
  language: string
  blocks: FileChangeBlock[]
  /** Blocks of this file the run proposed but the history did not keep (its size cap). */
  omittedBlocks?: number
}

// ── Severity helpers ─────────────────────────────────────────────────────────

export const SEVERITY_ORDER: Record<RemediationSeverity, number> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
  info: 4,
}

export const SEVERITY_COLORS: Record<RemediationSeverity, string> = {
  critical: 'var(--severity-critical, #dc2626)',
  high: 'var(--severity-high, #ea580c)',
  medium: 'var(--severity-medium, #ca8a04)',
  low: 'var(--severity-low, #2563eb)',
  info: 'var(--severity-info, #6b7280)',
}

export const STATUS_LABELS: Record<RemediationStatus, string> = {
  pending: 'Pending',
  in_progress: 'In Progress',
  no_fix: 'No Fix',
  code_review: 'Code Review',
  pr_created: 'PR Created',
  resolved: 'Resolved',
  dismissed: 'Dismissed',
}

// ── Activity Log Entry (CodeFix chronological event) ────────────────────────

export type ActivityEntry =
  | { id: string; type: 'phase'; ts: number; phase: CodeFixPhase; description: string }
  | { id: string; type: 'thinking'; ts: number; text: string }
  | { id: string; type: 'tool'; ts: number; name: string; args: Record<string, unknown>; status: 'running' | 'done' | 'error'; success?: boolean; output?: string }
  | { id: string; type: 'diff_block'; ts: number; block: DiffBlockPayload }
  | { id: string; type: 'fix_plan'; ts: number; plan: FixPlanPayload }
  | { id: string; type: 'pr_created'; ts: number; pr: PRCreatedPayload }
  | { id: string; type: 'error'; ts: number; message: string }
  | { id: string; type: 'complete'; ts: number; completionStatus: string }

// ── Remediation type, fix complexity and affected assets readers ────────────

export const REMEDIATION_TYPE_LABELS = Object.fromEntries(
  REMEDIATION_TYPES.map((type) => [type, vocab.remediationTypes[type].label]),
) as Record<RemediationType, string>

export const FIX_COMPLEXITY_LABELS = Object.fromEntries(
  FIX_COMPLEXITIES.map((level) => [level, vocab.fixComplexities[level].label]),
) as Record<FixComplexity, string>

/** The types the CodeFix agent can work on; the rest need a person. */
export const CODEFIX_TYPES: readonly RemediationType[] =
  REMEDIATION_TYPES.filter((type) => vocab.remediationTypes[type].codefix)

export const OTHER_REMEDIATION_TYPE_LABEL = 'Other'

// Rows the pre-rewrite LLM triage wrote still carry its names.
const TYPE_ALIASES = new Map<string, string>(Object.entries(vocab.legacyAliases.remediationType))
const COMPLEXITY_ALIASES = new Map<string, string>(Object.entries(vocab.legacyAliases.fixComplexity))

/** The same normalisation remediation.py's `_enum` applies to a model's answer. */
function vocabKey(raw: unknown): string {
  return String(raw ?? '').trim().toLowerCase().replace(/[ -]/g, '_')
}

/** An unknown value is 'other', never code_fix: that would offer CodeFix for it. */
export function remediationTypeOf(raw: unknown): RemediationType | 'other' {
  const key = vocabKey(raw)
  const name = TYPE_ALIASES.get(key) ?? key
  return (REMEDIATION_TYPES as string[]).includes(name) ? (name as RemediationType) : 'other'
}

export function remediationTypeLabel(raw: unknown): string {
  const type = remediationTypeOf(raw)
  return type === 'other' ? OTHER_REMEDIATION_TYPE_LABEL : REMEDIATION_TYPE_LABELS[type]
}

export function codefixSupported(raw: unknown): boolean {
  const type = remediationTypeOf(raw)
  return type !== 'other' && CODEFIX_TYPES.includes(type)
}

export function fixComplexityOf(raw: unknown): FixComplexity | null {
  const key = vocabKey(raw)
  const name = COMPLEXITY_ALIASES.get(key) ?? key
  return (FIX_COMPLEXITIES as string[]).includes(name) ? (name as FixComplexity) : null
}

/** An unknown complexity is shown as written: unlike a type, nothing acts on it. */
export function fixComplexityLabel(raw: unknown): string {
  const level = fixComplexityOf(raw)
  return level ? FIX_COMPLEXITY_LABELS[level] : String(raw ?? '')
}

/**
 * The listed hosts of a remediation. Triage stores host strings; a row an older
 * run stored may hold `{type, name, url?, ip?}` objects, shown by their name.
 */
export function affectedAssetLabels(raw: unknown): string[] {
  if (!Array.isArray(raw)) return []
  const labels: string[] = []
  for (const asset of raw) {
    let candidates: unknown[] = []
    if (typeof asset === 'string') {
      candidates = [asset]
    } else if (asset && typeof asset === 'object') {
      const row = asset as Record<string, unknown>
      candidates = [row.name, row.url, row.ip]
    }
    const label = candidates.find((v): v is string => typeof v === 'string' && v.trim() !== '')
    if (label) labels.push(label.trim())
  }
  return labels
}

/**
 * Every text a host can be matched against. Unlike the display label, an older
 * object row offers all of its name, ip and url, so muting its ip still finds it.
 */
export function affectedAssetMatchTerms(raw: unknown): string[] {
  if (!Array.isArray(raw)) return []
  return raw.flatMap((asset) => {
    if (typeof asset === 'string') return [asset]
    if (!asset || typeof asset !== 'object') return []
    const row = asset as Record<string, unknown>
    return [row.name, row.ip, row.url]
  }).filter((v): v is string => typeof v === 'string' && v.trim() !== '')
}

/**
 * Never fewer than the hosts listed: a row from before affectedAssetCount
 * existed stores 0, and a protected row keeps its old list while a run
 * refreshes its count.
 */
export function affectedAssetTotal(remediation: Pick<Remediation, 'affectedAssets' | 'affectedAssetCount'>): number {
  const count = typeof remediation.affectedAssetCount === 'number' ? remediation.affectedAssetCount : 0
  return Math.max(count, affectedAssetLabels(remediation.affectedAssets).length)
}

// ── Review history reader ────────────────────────────────────────────────────

const BLOCK_STATUSES: readonly string[] = ['pending', 'accepted', 'rejected']

function textField(value: unknown): string {
  return typeof value === 'string' ? value : ''
}

function lineField(value: unknown): number | undefined {
  return typeof value === 'number' && Number.isInteger(value) && value > 0 ? value : undefined
}

/** A block in either spelling: the grouped shape's camelCase or an old row's DiffBlock dump. */
function blockOf(raw: Record<string, unknown>, snake: boolean): FileChangeBlock {
  const status = textField(raw.status)
  const description = textField(raw.description)
  const startLine = lineField(snake ? raw.start_line : raw.startLine)
  const endLine = lineField(snake ? raw.end_line : raw.endLine)
  return {
    id: textField(snake ? raw.block_id : raw.id),
    oldCode: textField(snake ? raw.old_code : raw.oldCode),
    newCode: textField(snake ? raw.new_code : raw.newCode),
    status: (BLOCK_STATUSES.includes(status) ? status : 'pending') as FileChangeBlockStatus,
    ...(description ? { description } : {}),
    ...(startLine !== undefined ? { startLine } : {}),
    ...(endLine !== undefined ? { endLine } : {}),
  }
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return !!value && typeof value === 'object' && !Array.isArray(value)
}

/**
 * The review history a remediation stores, as files that hold blocks.
 *
 * Runs before CypherFix bug 8 stored a flat list of DiffBlock dumps
 * (`{block_id, file_path, language, old_code, new_code, status, ...}`); those
 * rows are grouped by file here, in the order the run touched each file. An
 * entry of neither shape is skipped.
 */
export function fileChangesOf(raw: unknown): FileChange[] {
  if (!Array.isArray(raw)) return []
  const files: FileChange[] = []
  const byPath = new Map<string, FileChange>()
  const fileFor = (filePath: string, language: string): FileChange => {
    let file = byPath.get(filePath)
    if (!file) {
      file = { filePath, language, blocks: [] }
      byPath.set(filePath, file)
      files.push(file)
    } else if (!file.language) {
      file.language = language
    }
    return file
  }
  for (const entry of raw) {
    if (!isRecord(entry)) continue
    if (Array.isArray(entry.blocks)) {
      const file = fileFor(textField(entry.filePath), textField(entry.language))
      for (const block of entry.blocks) {
        if (isRecord(block)) file.blocks.push(blockOf(block, false))
      }
      const omitted = entry.omittedBlocks
      if (typeof omitted === 'number' && Number.isInteger(omitted) && omitted > 0) {
        file.omittedBlocks = (file.omittedBlocks ?? 0) + omitted
      }
    } else if ('block_id' in entry || 'file_path' in entry) {
      fileFor(textField(entry.file_path), textField(entry.language)).blocks.push(blockOf(entry, true))
    }
  }
  return files.filter((file) => file.blocks.length > 0 || (file.omittedBlocks ?? 0) > 0)
}
