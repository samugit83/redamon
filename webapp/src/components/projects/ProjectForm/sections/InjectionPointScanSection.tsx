'use client'

import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { ChevronDown, Play, Syringe } from 'lucide-react'
import { Toggle, WikiInfoButton } from '@/components/ui'
import type { Project } from '@prisma/client'
import { fetchJson } from '@/lib/apiError'
import { projectKeys } from '@/lib/queryKeys'
import styles from '../ProjectForm.module.css'
import { NodeInfoTooltip } from '../NodeInfoTooltip'
import { RegistryFields } from '../RegistryFields'
import { AiToggleLabel } from '../AiToggleLabel'
import { JevEngineControl } from '../JevEngineControl'
import { useHasJevProvider } from '@/hooks/useHasJevProvider'

type FormData = Omit<Project, 'id' | 'userId' | 'createdAt' | 'updatedAt' | 'user'>
type UpdateField = <K extends keyof FormData>(field: K, value: FormData[K]) => void

interface InjectionPointScanSectionProps {
  data: FormData
  updateField: UpdateField
  projectId?: string
  mode?: 'create' | 'edit'
  onRun?: () => void
  /** Opens Target & Modules, where the authentication profile is set. */
  onOpenAuth?: () => void
  /** Opens AI Agent > Agent Skills, where the skills that prove the leads are turned on. */
  onOpenAgentSkills?: () => void
  /** Why the person's access to this shared project does not allow a change, or null. */
  changeRefusal?: (changes: Record<string, unknown>) => { text: string } | null
}

/** The steps that report input fields. Ffuf and Kiterunner find paths, not fields. */
const FIELD_SOURCES = [
  'katanaEnabled', 'hakrawlerEnabled', 'zapAjaxSpiderEnabled', 'jsluiceEnabled', 'gauEnabled',
  'paramspiderEnabled', 'arjunEnabled', 'openapiEnabled', 'jsReconEnabled',
] as const satisfies readonly (keyof FormData)[]

function hasFieldSource(data: FormData): boolean {
  return (data.scanModules ?? []).includes('resource_enum') && FIELD_SOURCES.some(key => !!data[key])
}

interface Switch {
  key: keyof FormData & `injectionPointScan${string}`
  label: string
  text: string
  /** `text` is a warning: what the switch does can leave traces on the target. */
  caution?: boolean
  /** Names its column literally: the registry's parity test reads the form that way. */
  write: (updateField: UpdateField, on: boolean) => void
}

/** What the tests look for, and the skills that can prove what each one finds. The skills
 *  are those of INJECTION_POINT_LEAD_OWNERS in agentic/orchestrator_helpers/chain_graph_writer.py. */
const CLASSES: readonly (Switch & { owners: readonly string[] })[] = [
  { key: 'injectionPointScanQuery', label: 'SQL and XPath injection', owners: ['sql_injection'],
    write: (updateField, on) => updateField('injectionPointScanQuery', on),
    text: 'The site builds a database or XML query from the field. Both react to the same values, so one switch covers both.' },
  { key: 'injectionPointScanLdap', label: 'LDAP injection', owners: ['sql_injection', 'rce'],
    write: (updateField, on) => updateField('injectionPointScanLdap', on),
    text: 'The site searches a directory, such as Active Directory, with the field.' },
  { key: 'injectionPointScanTemplate', label: 'Template injection', owners: ['template_injection', 'rce'],
    write: (updateField, on) => updateField('injectionPointScanTemplate', on),
    text: 'The site puts the field inside a page template and runs it. The tests only do arithmetic.' },
  { key: 'injectionPointScanNosql', label: 'NoSQL injection', owners: ['sql_injection', 'orm_nosql_injection'],
    write: (updateField, on) => updateField('injectionPointScanNosql', on),
    text: 'The field turns into a search operator, mainly in MongoDB.' },
]

/** Recon proves these by itself, so no skill owns them. */
const REDIRECT: Switch = {
  key: 'injectionPointScanRedirect', label: 'Open redirect',
  write: (updateField, on) => updateField('injectionPointScanRedirect', on),
  text: 'The page sends visitors to any address given in the field. The test uses a host name that does not exist and never follows the redirect.',
}
const SOAP: Switch = {
  key: 'injectionPointScanSoap', label: 'SOAP services',
  write: (updateField, on) => updateField('injectionPointScanSoap', on),
  text: 'Asks pages that look like a SOAP service for their description (?wsdl) and stores the operations on the Endpoint. Needs Test URL fields.',
}

/** Jev-only hooks: an order or a note, never a finding. The same switches are cards in the
 *  AI in Pipeline panel of the Target tab. */
const JEV_ROWS: readonly { key: keyof FormData & `injectionPointScanJev${string}`; label: string; tooltip: string
                           needsTest: boolean; write: Switch['write'] }[] = [
  { key: 'injectionPointScanJevRank', label: 'Rank fields with Jev', needsTest: true,
    write: (updateField, on) => updateField('injectionPointScanJevRank', on),
    tooltip: 'When a site has more fields than the limits allow, Jev picks which of the unlabelled ones are tested first. Fields our rules recognise always go first. Sends field names and page paths to your Jev provider.' },
  { key: 'injectionPointScanJevErrors', label: 'Read unclear errors with Jev', needsTest: true,
    write: (updateField, on) => updateField('injectionPointScanJevErrors', on),
    tooltip: 'When a test breaks a page and no known message explains it, Jev says what the error looks like. It is a note for the agent, not a finding. Sends up to 1,500 characters of the error page, with e-mails, long numbers and tokens masked.' },
  { key: 'injectionPointScanJevSsrf', label: 'Rank SSRF leads with Jev', needsTest: false,
    write: (updateField, on) => updateField('injectionPointScanJevSsrf', on),
    tooltip: 'Jev scores how likely the server itself opens the address in a field, and the agent checks the highest first. No lead is dropped. Sends field names and page paths.' },
]

const SKILL_NAMES: Record<string, string> = {
  ssrf: 'SSRF', sql_injection: 'SQL Injection', rce: 'RCE', template_injection: 'Template Injection',
}

const NUMBER_LABELS = {
  injectionPointScanMaxRps: 'Requests per second',
  injectionPointScanWorkers: 'Parallel workers',
  injectionPointScanTimeout: 'Timeout (seconds)',
  injectionPointScanMaxFieldsPerHost: 'Max fields per host',
  injectionPointScanMaxRequestsPerField: 'Max requests per field',
  injectionPointScanMaxRequestsTotal: 'Max requests in total',
} as const

/** Requests a field that does not react costs, measured: with its name tested too, and without. */
const PER_QUIET_FIELD = { withName: 14, valueOnly: 7.5 }

function minutes(requests: number, rate: number): string {
  const n = Math.max(1, Math.round(requests / rate / 60))
  return n < 120 ? `${n} minute${n === 1 ? '' : 's'}` : `${Math.round(n / 60)} hours`
}

/** How long the tests take, in words, at the slower of the scan's rate and the RoE ceiling. */
export function timeEstimate(data: FormData): string {
  const ceiling = (data.roeGlobalMaxRps ?? 0) > 0 ? data.roeGlobalMaxRps : Infinity
  const rate = Math.min(data.injectionPointScanMaxRps ?? 5, ceiling)
  const total = data.injectionPointScanMaxRequestsTotal ?? 10000
  const fields = data.injectionPointScanMaxFieldsPerHost ?? 200
  const each = (data.injectionPointScanProbeNames ?? true) ? PER_QUIET_FIELD.withName : PER_QUIET_FIELD.valueOnly
  const group = data.domainBatchMode ? ' for each domain group' : ''
  return `At ${rate} request${rate === 1 ? '' : 's'} per second, ${fields.toLocaleString('en-US')} fields that do not react take about `
    + `${minutes(Math.min(fields * each, total), rate)}. The whole limit of ${total.toLocaleString('en-US')} requests takes about `
    + `${minutes(total, rate)}${group}.`
    + (ceiling < Infinity ? ' Under a rate ceiling the scanners run one after the other, so this is added to the scan.' : '')
}

/** A tab name inside a hint: a link when the form can switch tabs, plain text otherwise. */
function TabLink({ onOpen, children }: { onOpen?: () => void; children: React.ReactNode }) {
  if (!onOpen) return <>{children}</>
  return (
    <button
      type="button"
      onClick={onOpen}
      style={{ background: 'none', border: 0, padding: 0, color: 'var(--accent-primary)',
               fontWeight: 500, cursor: 'pointer' }}
    >
      {children}
    </button>
  )
}

function SwitchRow({ row, data, updateField, fallback, disabled, refused }: {
  row: Switch; data: FormData; updateField: UpdateField; fallback: boolean; disabled?: boolean
  /** Shown under the text, and the switch is off limits. */
  refused?: string | null
}) {
  return (
    <div className={styles.toggleRow}>
      <div>
        <div className={styles.toggleLabel}>{row.label}</div>
        {row.caution
          ? <p className={`${styles.fieldHint} ${styles.fieldHintCaution}`}>{row.text}</p>
          : <div className={styles.toggleDescription}>{row.text}</div>}
        {refused && <p className={styles.fieldHint}>{refused}</p>}
      </div>
      <Toggle
        checked={!!(data[row.key] ?? fallback)}
        onChange={(checked) => row.write(updateField, checked ?? fallback)}
        disabled={disabled || !!refused}
        aria-label={row.label}
      />
    </div>
  )
}

interface ProfileState { hasValue?: boolean; reconEnabled?: boolean }

/**
 * Whether recon has a login to use: null until the answer is known, and for a person who
 * may not read the profile. A project that is not saved yet has none to ask for.
 */
function useReconLogin(projectId: string | undefined, ask: boolean): boolean | null {
  const read = useQuery({
    queryKey: projectKeys.authProfile(projectId ?? ''),
    queryFn: ({ signal }) => fetchJson<{ authProfile: ProfileState | null }>(
      `/api/projects/${projectId}/auth-profile`, { signal }, 'Could not read the login'),
    enabled: ask && !!projectId,
    // The login is saved in another tab of this form: each visit asks again.
    staleTime: 0,
    retry: false,
  })
  if (!read.data) return null
  const profile = read.data.authProfile
  return !!profile?.hasValue && profile.reconEnabled !== false
}

/**
 * Injection Point Scan: a GROUP 6 Phase A step over the input fields recon found. The main
 * switch labels them and writes SSRF leads for the agent, and sends nothing. Each of the two
 * test switches adds requests that look for injection.
 */
export function InjectionPointScanSection({
  data, updateField, projectId, mode = 'edit', onRun, onOpenAuth, onOpenAgentSkills, changeRefusal,
}: InjectionPointScanSectionProps) {
  const [isOpen, setIsOpen] = useState(true)
  const jevStatus = useHasJevProvider()
  const enabled = !!data.injectionPointScanEnabled
  const tests = enabled && (!!data.injectionPointScanProbeUrlFields || !!data.injectionPointScanProbeBodyFields)
  // Off stays possible for everyone who can write: only turning it on needs Manage.
  const bodyFieldsRefused = data.injectionPointScanProbeBodyFields
    ? null : changeRefusal?.({ injectionPointScanProbeBodyFields: true })?.text
  const withLogin = data.injectionPointScanUseLogin ?? true
  const isNew = mode === 'create' || !projectId
  const login = useReconLogin(projectId, tests && withLogin && !isNew)
  // Read as the agent reads it (get_enabled_builtin_skills): only a truthy value is on.
  const builtIn = (data.attackSkillConfig as { builtIn?: Record<string, unknown> } | null)?.builtIn ?? {}
  const wanted = [['ssrf'], ...(tests ? CLASSES.filter(c => data[c.key] ?? true).map(c => c.owners) : [])]
  const missing = [...new Set(wanted.filter(owners => !owners.some(id => builtIn[id])).map(owners => SKILL_NAMES[owners[0]]))]

  return (
    <div className={`${styles.section} ${styles.formSkin}`}>
      <div className={styles.sectionHeader} onClick={() => setIsOpen(!isOpen)}>
        <h2 className={styles.sectionTitle}>
          <Syringe size={16} />
          Injection Point Scan
          <NodeInfoTooltip section="InjectionPointScan" />
          <WikiInfoButton target="InjectionPointScan" />
          {tests ? <span className={styles.badgeActive}>Active</span> : <span className={styles.badgePassive}>Passive</span>}
        </h2>
        <div className={styles.sectionHeaderRight}>
          {onRun && enabled && (
            <button
              type="button"
              onClick={(e) => { e.stopPropagation(); onRun() }}
              className={styles.runPartialButton}
              title="Run Injection Point Scan"
            >
              <Play size={10} /> Run partial recon
            </button>
          )}
          <div onClick={(e) => e.stopPropagation()}>
            <Toggle
              checked={enabled}
              onChange={(checked) => updateField('injectionPointScanEnabled', checked ?? false)}
              aria-label="Enable Injection Point Scan"
            />
          </div>
          <ChevronDown size={16} className={`${styles.sectionIcon} ${isOpen ? styles.sectionIconOpen : ''}`} />
        </div>
      </div>

      {isOpen && (
        <div className={styles.sectionContent}>
          <p className={styles.sectionDescription}>
            Labels the input fields recon found and points out the ones the server may fetch.{' '}
            {tests ? 'The tests below send requests.' : 'Sends no request.'}
          </p>

          {enabled && !hasFieldSource(data) && (
            <p className={`${styles.fieldHint} ${styles.fieldHintCaution}`} role="alert">
              Nothing finds input fields for this scan. Turn on a crawler.
            </p>
          )}

          {enabled && missing.length > 0 && (
            <p className={`${styles.fieldHint} ${styles.fieldHintCaution}`} role="alert">
              <strong>Half a cycle.</strong> Recon writes leads, but nothing confirms {tests ? 'some of them' : 'them'}: turn
              on {missing.join(' and ')} in{' '}
              <TabLink onOpen={onOpenAgentSkills}>AI Agent &gt; Agent Skills</TabLink>.
            </p>
          )}

          {enabled && (
            <>
              <div className={styles.fieldGroup}>
                <label className={styles.fieldLabel}>Tests</label>
                <SwitchRow
                  row={{ key: 'injectionPointScanProbeUrlFields', label: 'Test URL fields',
                         write: (update, on) => update('injectionPointScanProbeUrlFields', on),
                         text: 'Sends test values with GET, in links and in forms that use GET. Safe for most sites, but visible in their logs. A page that changes data on a GET, under a name that does not say so, cannot be recognised.' }}
                  data={data} updateField={updateField} fallback={false}
                />
                <SwitchRow
                  row={{ key: 'injectionPointScanProbeBodyFields', label: 'Test form and JSON fields', caution: true,
                         write: (update, on) => update('injectionPointScanProbeBodyFields', on),
                         text: 'Sends POST requests. This can create records or trigger emails on the target. Known AI chat pages are skipped; one under a name nobody can recognise is tested. The endpoints are listed in Red Zone > Injection Points > Form tests.' }}
                  data={data} updateField={updateField} fallback={false} refused={bodyFieldsRefused}
                />
              </div>

              <div className={styles.fieldGroup}>
                <label className={styles.fieldLabel}>What to look for</label>
                {[...CLASSES, REDIRECT].map(row => (
                  <SwitchRow key={row.key} row={row} data={data} updateField={updateField} fallback disabled={!tests} />
                ))}
                <SwitchRow row={SOAP} data={data} updateField={updateField} fallback disabled={!data.injectionPointScanProbeUrlFields} />
                {!tests && <p className={styles.fieldHint}>Needs a test switch.</p>}
              </div>

              <div className={styles.fieldGroup}>
                <label className={styles.fieldLabel}>How to test</label>
                <SwitchRow
                  row={{ key: 'injectionPointScanProbeNames', label: 'Test field names too',
                         write: (update, on) => update('injectionPointScanProbeNames', on),
                         text: 'Some sites build the query from the name of a field, not only from its value. Off sends fewer requests and misses those.' }}
                  data={data} updateField={updateField} fallback disabled={!tests}
                />
                <SwitchRow
                  row={{ key: 'injectionPointScanUseLogin', label: 'Test while logged in',
                         write: (update, on) => update('injectionPointScanUseLogin', on),
                         text: 'Sends the tests with your authentication profile, where it covers the host.' }}
                  data={data} updateField={updateField} fallback disabled={!tests}
                />
                {tests && withLogin && isNew && (
                  <p className={styles.fieldHint}>
                    Pages behind a login are tested only with a login set in Target &amp; Modules &gt; Authenticated Session.
                  </p>
                )}
                {tests && withLogin && !isNew && login === false && (
                  <p className={`${styles.fieldHint} ${styles.fieldHintCaution}`} role="alert">
                    No login is set up, so pages behind a login are not tested. Set one in{' '}
                    <TabLink onOpen={onOpenAuth}>Target &amp; Modules &gt; Authenticated Session</TabLink>.
                  </p>
                )}
              </div>

              <div className={styles.fieldGroup}>
                <label className={styles.fieldLabel}>Jev decisions</label>
                {JEV_ROWS.map(row => (
                  <div key={row.key}>
                    <div className={styles.toggleRow} style={{ alignItems: 'center', gap: 'var(--space-2)' }}>
                      <AiToggleLabel
                        label={row.label}
                        tooltip={`${row.tooltip} Same switch as in the Target tab AI panel.`
                          + (data.aiInPipeline ? '' : ' Enable "AI in Pipeline" in the Target tab to use this.')}
                      />
                      <JevEngineControl
                        variant="jevOnly"
                        value={!!data[row.key]}
                        enabled={data.aiInPipeline}
                        jevStatus={jevStatus}
                        disabledHint='Enable "AI in Pipeline" in the Target tab to turn this on.'
                        onSelect={(on) => row.write(updateField, on)}
                      />
                    </div>
                    {row.needsTest && !tests && <p className={styles.fieldHint}>Needs a test switch.</p>}
                  </div>
                ))}
              </div>

              <RegistryFields
                keys={['injectionPointScanMaxRps', 'injectionPointScanWorkers', 'injectionPointScanTimeout', 'injectionPointScanMaxFieldsPerHost', 'injectionPointScanMaxRequestsPerField', 'injectionPointScanMaxRequestsTotal']}
                labels={NUMBER_LABELS}
                data={data}
                updateField={updateField}
                title="Advanced"
                description={timeEstimate(data)}
              />
            </>
          )}
        </div>
      )}
    </div>
  )
}
