'use client'

import { useContext, useState } from 'react'
import { ChevronDown, ScrollText } from 'lucide-react'
import type { Project } from '@prisma/client'
import { Toggle } from '@/components/ui'
import { field } from '@/lib/reconSettings/registrySlim'
import styles from '../ProjectForm.module.css'
import { RegistryFieldsReadOnly } from '../RegistryFields'
import { numericDefault } from '../formDefaults'

type FormData = Omit<Project, 'id' | 'userId' | 'createdAt' | 'updatedAt' | 'user'>

type EnabledKey = Extract<keyof FormData, `log${string}Enabled`>
type LevelKey = Extract<keyof FormData, `log${string}Level`>
type RetentionKey = Extract<keyof FormData, `log${string}RetentionDays`>

export type LogLevel = 'normal' | 'verbose' | 'debug'

/** What a level adds, per group (LOGS_MANAGEMENT Appendix A): `normal` is what the log holds at all. */
type LevelHints = Readonly<Record<LogLevel, string>>

/** Said wherever Debug is chosen: what it puts on disk, and how far redaction goes. */
export const DEBUG_NOTE = 'raw tool output and model prompts; redaction catches known secret shapes only'

export const LEVEL_LABELS: Readonly<Record<LogLevel, string>> = { normal: 'Normal', verbose: 'Verbose', debug: 'Debug' }

const DRAWER_TOOLS: LevelHints = {
  normal: 'What the live drawer shows: phase headers, actions, results and counts, errors, skips, scope drops, graph writes.',
  verbose: "Adds each tool run's command line (header values masked), exit code, duration, output size and error tail.",
  debug: "Adds each tool's raw output and copies of its output files, capped.",
}

/** The column default from the registry: the value a project saved before the column existed reads as. */
function booleanDefault(key: EnabledKey): boolean {
  const value = field(key)?.default
  if (typeof value !== 'boolean') throw new Error(`${key} has no boolean default in the registry`)
  return value
}

function levelValues(key: LevelKey): readonly string[] {
  return field(key)?.values ?? []
}

function levelDefault(key: LevelKey): LogLevel {
  const value = field(key)?.default
  if (typeof value !== 'string' || !levelValues(key).includes(value)) throw new Error(`${key} has no level default in the registry`)
  return value as LogLevel
}

function retentionBounds(key: RetentionKey): { min: number; max: number } {
  const bounds = field(key)?.bounds
  if (!bounds) throw new Error(`${key} has no bounds in the registry`)
  return bounds
}

/** A stored or typed value read as the level it is, or the column default when it is none of them. */
export function levelOf(key: LevelKey, value: unknown): LogLevel {
  return typeof value === 'string' && levelValues(key).includes(value) ? value as LogLevel : levelDefault(key)
}

/**
 * A typed retention as the number of days the readers take: a whole number within the registry
 * bounds, clamped into them (a clamp keeps more of what was asked than the default would). Null
 * while the box holds no number yet.
 */
export function retentionOf(key: RetentionKey, typed: string): number | null {
  const n = Number.parseInt(typed, 10)
  if (!Number.isFinite(n)) return null
  const { min, max } = retentionBounds(key)
  return Math.min(max, Math.max(min, n))
}

interface LoggingSectionProps {
  data: FormData
  updateField: <K extends keyof FormData>(field: K, value: FormData[K]) => void
  /** Every control read-only: a person whose access does not reach writing the project. */
  readOnly?: boolean
  /** Start folded (the project form) or open (the Logs tab's panel). */
  defaultOpen?: boolean
}

/**
 * What the project saves to its logs folder, per log group (LOGS_MANAGEMENT §8.3): a switch, a level
 * and a retention each. The project form renders it as a tab, and the Logs tab's settings panel
 * renders it against the same project row. The agent's per-chat log size and backups sit here too.
 */
export function LoggingSection({ data, updateField, readOnly: readOnlyProp = false, defaultOpen = true }: LoggingSectionProps) {
  const [isOpen, setIsOpen] = useState(defaultOpen)
  const readOnly = useContext(RegistryFieldsReadOnly) || readOnlyProp
  const row = { data, updateField, readOnly }

  return (
    <div className={`${styles.section} ${styles.formSkin}`}>
      <div className={styles.sectionHeader} onClick={() => setIsOpen(!isOpen)}>
        <h2 className={styles.sectionTitle}>
          <ScrollText size={16} />
          Logging
        </h2>
        <ChevronDown size={16} className={`${styles.sectionIcon} ${isOpen ? styles.sectionIconOpen : ''}`} />
      </div>

      {isOpen && (
        <div className={styles.sectionContent}>
          <p className={styles.sectionDescription}>
            What this project saves to its logs folder, which the Logs tab lists. Each group has its own switch,
            level and retention. A change applies to the runs that start after it. On a shared project, turning a
            group off, raising its level or shortening its retention needs Manage.
          </p>

          <div className={styles.subSection}>
            <h3 className={styles.subSectionTitle}>Scans</h3>
            <LogGroupRow {...row} label="Full recon" hints={DRAWER_TOOLS}
              keys={['logReconEnabled', 'logReconLevel', 'logReconRetentionDays']} />
            <LogGroupRow {...row} label="Partial recon" hints={{ ...DRAWER_TOOLS, normal: 'What the live drawer shows, for the one tool and run.' }}
              keys={['logPartialReconEnabled', 'logPartialReconLevel', 'logPartialReconRetentionDays']} />
            <LogGroupRow {...row} label="GVM" hints={{
              normal: 'The scanner container: the gvmd connection, target and task creation, progress, the report fetch.',
              verbose: "Adds the scanner's DEBUG lines.",
              debug: "Adds python-gvm's DEBUG lines: the GMP exchange, credentials redacted.",
            }} keys={['logGvmEnabled', 'logGvmLevel', 'logGvmRetentionDays']} />
            <LogGroupRow {...row} label="GitHub hunt" hints={{
              normal: 'The orgs and repositories enumerated, rate-limit waits, the secrets found per repository (type only).',
              verbose: "Adds the scanner's DEBUG lines.",
              debug: "Adds each request's URL, status and rate-limit headers, and each match's redacted sample.",
            }} keys={['logGithubHuntEnabled', 'logGithubHuntLevel', 'logGithubHuntRetentionDays']} />
            <LogGroupRow {...row} label="TruffleHog" hints={{
              normal: 'One log per source: progress and the verified and unverified counts.',
              verbose: "Adds TruffleHog's own log at its debug verbosity, redacted by the scanner.",
              debug: "Adds TruffleHog's trace verbosity (never its findings file).",
            }} keys={['logTrufflehogEnabled', 'logTrufflehogLevel', 'logTrufflehogRetentionDays']} />
            <LogGroupRow {...row} label="Supply chain" hints={{
              normal: 'The OSV, GuardDog and retire steps for each repository, and what was never analysed.',
              verbose: "Adds each analyzer job's mode, command line, exit code, duration and artifact size.",
              debug: "Adds each analyzer job's artifact.",
            }} keys={['logSupplyChainEnabled', 'logSupplyChainLevel', 'logSupplyChainRetentionDays']} />
            <LogGroupRow {...row} label="AI attack surface" hints={{
              normal: "The scanner's INFO log, with garak's report and hit log listed as artifacts.",
              verbose: "Adds the scanner's DEBUG lines.",
              debug: "Adds garak's verbose output.",
            }} keys={['logAiAttackEnabled', 'logAiAttackLevel', 'logAiAttackRetentionDays']} />
          </div>

          <div className={styles.subSection}>
            <h3 className={styles.subSectionTitle}>Agent, Triage and CodeFix</h3>
            <LogGroupRow {...row} label="Agent chat" hints={{
              normal: "Each chat's log: decisions, tool calls with the head of their output, approvals, errors; and its events.",
              verbose: "Adds the classification prompt and the agent's node internals.",
              debug: 'Adds the full prompt at every iteration, each raw model reply and full tool output.',
            }} keys={['logAgentEnabled', 'logAgentLevel', 'logAgentRetentionDays']} />
            <LogGroupRow {...row} label="Triage" hints={{
              normal: "The run's log: the groups scored, the reviews, cache hits, the publish.",
              verbose: "Adds the run's DEBUG lines.",
              debug: "Adds each review's prompt and reply.",
            }} keys={['logTriageEnabled', 'logTriageLevel', 'logTriageRetentionDays']} />
            <LogGroupRow {...row} label="CodeFix" hints={{
              normal: "The session's log: the clone, the plan, file edits, sandbox commands and results, the pull request.",
              verbose: "Adds every tool's full input and output, sandbox output included.",
              debug: "Adds each model call's prompt and reply.",
            }} keys={['logCodefixEnabled', 'logCodefixLevel', 'logCodefixRetentionDays']} />
            <div className={styles.fieldRow}>
              <div className={styles.fieldGroup}>
                <label className={styles.fieldLabel} htmlFor="logging-agentLogMaxMb">Agent log size (MB)</label>
                <input
                  id="logging-agentLogMaxMb"
                  type="number"
                  className="textInput"
                  value={data.agentLogMaxMb ?? numericDefault('agentLogMaxMb')}
                  disabled={readOnly}
                  onChange={(e) => {
                    const n = Number.parseInt(e.target.value, 10)
                    updateField('agentLogMaxMb', Number.isNaN(n) ? numericDefault('agentLogMaxMb') : Math.min(1024, Math.max(1, n)))
                  }}
                  min={1}
                  max={1024}
                />
                <span className={styles.fieldHint}>The size at which each chat&apos;s log rolls over to a numbered copy</span>
              </div>
              <div className={styles.fieldGroup}>
                <label className={styles.fieldLabel} htmlFor="logging-agentLogBackupCount">Agent log copies</label>
                <input
                  id="logging-agentLogBackupCount"
                  type="number"
                  className="textInput"
                  value={data.agentLogBackupCount ?? numericDefault('agentLogBackupCount')}
                  disabled={readOnly}
                  onChange={(e) => {
                    const n = Number.parseInt(e.target.value, 10)
                    updateField('agentLogBackupCount', Number.isNaN(n) ? numericDefault('agentLogBackupCount') : Math.min(100, Math.max(0, n)))
                  }}
                  min={0}
                  max={100}
                />
                <span className={styles.fieldHint}>How many rolled-over copies of each chat&apos;s log are kept</span>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  )
}

interface LogGroupRowProps {
  label: string
  /**
   * The group's switch, level and retention columns. A LITERAL list at each call, as for
   * RegistryFields: it is what parity.test.ts reads to know the form reaches these columns.
   */
  keys: readonly [EnabledKey, LevelKey, RetentionKey]
  hints: LevelHints
  data: FormData
  updateField: LoggingSectionProps['updateField']
  readOnly: boolean
}

function LogGroupRow({ label, keys: [enabledKey, levelKey, retentionKey], hints, data, updateField, readOnly }: LogGroupRowProps) {
  // What the person is typing in the retention box, written (and so judged by the parent's settings
  // classes) only when they leave the box or press Enter. Written per keystroke, 30 -> 90 passed
  // through 9, a shortening a collaborator below Manage is refused, and the box snapped back.
  const [draft, setDraft] = useState<string | null>(null)
  const stored = data[enabledKey]
  const enabled = typeof stored === 'boolean' ? stored : booleanDefault(enabledKey)
  const level = levelOf(levelKey, data[levelKey])
  const storedDays = data[retentionKey]
  const days = typeof storedDays === 'number' ? storedDays : numericDefault(retentionKey)
  const { min, max } = retentionBounds(retentionKey)
  const id = `logging-${levelKey}`

  const commitDays = () => {
    if (draft === null) return
    setDraft(null)
    // A box left empty or holding no number takes the column default.
    const next = retentionOf(retentionKey, draft) ?? numericDefault(retentionKey)
    if (next !== days) updateField(retentionKey, next)
  }

  return (
    <div className={styles.subSection} role="group" aria-label={`${label} logs`}>
      <div className={styles.toggleRow}>
        <div>
          <span className={styles.toggleLabel}>{label}</span>
          <p className={styles.toggleDescription}>{enabled ? hints.normal : 'Off: nothing of this group is saved.'}</p>
        </div>
        <Toggle
          checked={enabled}
          disabled={readOnly}
          aria-label={`Save the ${label} logs`}
          onChange={(checked) => updateField(enabledKey, typeof checked === 'boolean' ? checked : booleanDefault(enabledKey))}
        />
      </div>
      <div className={styles.fieldRow}>
        <div className={styles.fieldGroup}>
          <label className={styles.fieldLabel} htmlFor={id}>Level</label>
          <select
            id={id}
            className="select"
            value={level}
            disabled={readOnly}
            onChange={(e) => updateField(levelKey, levelOf(levelKey, e.target.value))}
          >
            {levelValues(levelKey).map(v => <option key={v} value={v}>{LEVEL_LABELS[v as LogLevel] ?? v}</option>)}
          </select>
          <span className={styles.fieldHint}>
            {level === 'normal' ? hints.normal : level === 'verbose' ? hints.verbose : `${hints.verbose} ${hints.debug}`}
          </span>
          {level === 'debug' && (
            <span className={styles.fieldHintWarning} role="note">Debug saves {DEBUG_NOTE}.</span>
          )}
        </div>
        <div className={styles.fieldGroup}>
          <label className={styles.fieldLabel} htmlFor={`logging-${retentionKey}`}>Keep for (days)</label>
          <input
            id={`logging-${retentionKey}`}
            type="number"
            className="textInput"
            min={min}
            max={max}
            step={1}
            value={draft ?? days}
            disabled={readOnly}
            onChange={(e) => setDraft(e.target.value)}
            onBlur={commitDays}
            onKeyDown={(e) => {
              if (e.key !== 'Enter') return
              // Enter writes the box instead of submitting the project form around it, whose save
              // would otherwise carry the value as it was before the edit.
              e.preventDefault()
              commitDays()
            }}
          />
          <span className={styles.fieldHint}>{days === 0 ? 'Kept forever.' : '0 keeps them forever.'}</span>
        </div>
      </div>
    </div>
  )
}

export default LoggingSection
