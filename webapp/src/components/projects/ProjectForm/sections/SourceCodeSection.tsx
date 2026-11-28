'use client'

/**
 * Project Settings > AI Agent > Source Code: the code white-box conversations read.
 *
 * Its own save path, not the form's Save button: attaching starts a job on the agent (copy or
 * download, index, brief) whose progress this panel polls. The code never reaches the browser; the
 * brief, written from the code, is shown on demand (it needs Raw data & files).
 */
import { useCallback, useEffect, useMemo, useRef, useState, type ReactNode } from 'react'
import {
  AlertTriangle, Check, ChevronDown, Code2, FileText, FolderOpen, Github, Info, Loader2, Paperclip, RefreshCw, Sparkles, Trash2,
} from 'lucide-react'
import type { Project } from '@prisma/client'
import { useAlertModal, WikiInfoButton } from '@/components/ui'
import { CredentialShortcut } from '@/components/settings/CredentialShortcut'
import { useCredentialKeys } from '@/hooks/useCredentialKeys'
import { fetchJson, readApiError } from '@/lib/apiError'
import styles from '../ProjectForm.module.css'

type FormData = Omit<Project, 'id' | 'userId' | 'createdAt' | 'updatedAt' | 'user'>

export interface SnapshotView {
  id: string
  status: string
  briefStatus: string
  commitSha: string
  manifestSha256: string
  label: string
  kind: string
  stats: { files?: number; routes?: number; leads?: number; deps?: number; frameworks?: string[]; truncated?: boolean } | null
  error: string
  briefModel: string
  createdAt: string
  pinnedBy: number
}

export interface SourceCodeStatus {
  enabled: boolean
  source: { kind: 'workspace' | 'github'; sourceRef: Record<string, string>; excludes: string[]; label: string } | null
  current: SnapshotView | null
  latest: SnapshotView | null
  older: SnapshotView[]
}

const IN_PROGRESS = new Set(['pending', 'materializing', 'indexing'])
const STATUS_TEXT: Record<string, string> = {
  pending: 'queued', materializing: 'copying the code', indexing: 'indexing', ready: 'ready', failed: 'failed',
}
const BRIEF_TEXT: Record<string, string> = {
  none: 'no brief yet', building: 'building the brief', ready: 'brief ready', failed: 'brief failed',
  loop_deferred: 'brief deferred',
}

/** The GitHub failures the person's own token can fix, by the code the agent's error carries
 *  (`GitHub: auth_failed`, `GitHub download: rate_limited`; agentic/code_intel/materialize.py). */
const GITHUB_TOKEN_FIXES: Record<string, string> = {
  auth_failed: 'GitHub refused your GitHub Access Token: it is expired, revoked, or cannot read this repository.',
  not_found: 'GitHub found no such repository. If the name is right, it is private and needs a GitHub Access Token that can read it.',
  rate_limited: "GitHub's hourly limit for requests without a token is used up. A GitHub Access Token lifts it.",
}

export function githubTokenFix(error: string): string | null {
  const code = /^GitHub(?: download| archive)?: ([a-z_]+)/.exec((error ?? '').trim())?.[1]
  return (code && GITHUB_TOKEN_FIXES[code]) || null
}

type Tone = 'success' | 'danger' | 'info' | 'muted'
const STATUS_TONE: Record<string, Tone> = {
  pending: 'info', materializing: 'info', indexing: 'info', ready: 'success', failed: 'danger',
}
const BRIEF_TONE: Record<string, Tone> = {
  none: 'muted', building: 'info', ready: 'success', failed: 'danger', loop_deferred: 'muted',
}

function snapshotStats(s: SnapshotView): string {
  const st = s.stats ?? {}
  const parts: string[] = []
  if (typeof st.files === 'number') parts.push(`${st.files} files`)
  if (st.frameworks?.length) parts.push(st.frameworks.slice(0, 4).join(', '))
  if (typeof st.routes === 'number') parts.push(`${st.routes} routes`)
  return parts.join(' · ')
}

export const sha7 = (s: SnapshotView) => (s.commitSha || s.manifestSha256 || '').slice(0, 7)

const isWorking = (s: SnapshotView) => IN_PROGRESS.has(s.status) || s.briefStatus === 'building'

export function busy(status: SourceCodeStatus | null): boolean {
  return activeSnapshot(status) !== null
}

/** The snapshot a job is still working on, newest first. */
export function activeSnapshot(status: SourceCodeStatus | null): SnapshotView | null {
  if (!status) return null
  return [status.latest, status.current, ...status.older].find((s): s is SnapshotView => Boolean(s) && isWorking(s!)) ?? null
}

const STEPS = ['Queued', 'Copying', 'Indexing', 'Brief']
const STEP_TITLE = ['Queued', 'Copying the code', 'Indexing the code', 'Writing the brief']
const STEP_DETAIL = [
  'Waiting for the agent to pick up the job.',
  'Copying the code into a snapshot outside the project folder.',
  'Mapping files, routes, frameworks and dependencies.',
  "The project's model reads the code and writes the brief (up to ~41 model calls).",
]

function stepOf(s: SnapshotView): number {
  const i = ['pending', 'materializing', 'indexing'].indexOf(s.status)
  return i === -1 ? 3 : i
}

function elapsedSince(iso: string, now: number): string {
  const secs = Math.floor((now - Date.parse(iso)) / 1000)
  if (!Number.isFinite(secs) || secs < 0) return ''
  return secs < 60 ? `${secs}s` : `${Math.floor(secs / 60)}m ${String(secs % 60).padStart(2, '0')}s`
}

/**
 * Drawn from the server's snapshot state, not from this component's own, so leaving the tab and
 * coming back shows the same job at the step it reached.
 */
function BuildProgress({ snap }: { snap: SnapshotView }) {
  const step = stepOf(snap)
  // A rebuilt brief runs on an old snapshot, whose createdAt says nothing about the brief.
  const timed = step < 3
  const [now, setNow] = useState(() => Date.now())
  useEffect(() => {
    if (!timed) return
    const t = setInterval(() => setNow(Date.now()), 1000)
    return () => clearInterval(t)
  }, [timed])
  const since = timed ? elapsedSince(snap.createdAt, now) : ''

  return (
    <div className={styles.buildProgress} role="status" aria-live="polite" data-testid="sc-progress">
      <div className={styles.buildProgressHead}>
        <Loader2 size={14} className={styles.spinner} />
        <span className={styles.buildProgressTitle}>{STEP_TITLE[step]}</span>
        <span className={styles.snapshotName}>{snap.label}@{sha7(snap) || '…'}</span>
        {since && <span className={styles.buildProgressTime}>{since}</span>}
      </div>
      <div className={styles.buildProgressBar} aria-hidden="true"><span /></div>
      <ol className={styles.buildSteps}>
        {STEPS.map((label, i) => (
          <li key={label} className={styles.buildStep} data-state={i < step ? 'done' : i === step ? 'active' : 'todo'}>
            <span className={styles.buildStepDot}>{i < step && <Check size={9} strokeWidth={3.5} />}</span>
            <span className={styles.buildStepLabel}>{label}</span>
          </li>
        ))}
      </ol>
      <span className={styles.snapshotMeta}>{STEP_DETAIL[step]} It keeps running if you leave this page.</span>
    </div>
  )
}

function SnapshotCard({ heading, snap, showBrief = false, testId, children }: {
  heading: string
  snap: SnapshotView
  showBrief?: boolean
  testId: string
  children?: ReactNode
}) {
  const stats = snapshotStats(snap)
  return (
    <div className={styles.snapshotCard} data-testid={testId}>
      <div className={styles.snapshotHead}>
        <span className={styles.snapshotHeading}>{heading}</span>
        <span className={styles.snapshotName}>{snap.label}@{sha7(snap) || '…'}</span>
        <span className={styles.snapshotBadge} data-tone={STATUS_TONE[snap.status] ?? 'muted'}>
          {IN_PROGRESS.has(snap.status) && <Loader2 size={10} className={styles.spinner} />}
          {STATUS_TEXT[snap.status] ?? snap.status}
        </span>
        {showBrief && (
          <span className={styles.snapshotBadge} data-tone={BRIEF_TONE[snap.briefStatus] ?? 'muted'}>
            {snap.briefStatus === 'building' && <Loader2 size={10} className={styles.spinner} />}
            {BRIEF_TEXT[snap.briefStatus] ?? snap.briefStatus}
          </span>
        )}
      </div>
      {stats && <span className={styles.snapshotMeta}>{stats}</span>}
      {children}
    </div>
  )
}

interface Props {
  data: FormData
  projectId: string | null
  readOnly?: boolean
}

export function SourceCodeSection({ data, projectId, readOnly = false }: Props) {
  const { confirm, dangerConfirm, alertError } = useAlertModal()
  const keys = useCredentialKeys()
  const [isOpen, setIsOpen] = useState(true)
  const [status, setStatus] = useState<SourceCodeStatus | null>(null)
  const [loadError, setLoadError] = useState<string | null>(null)
  const [kind, setKind] = useState<'workspace' | 'github'>('workspace')
  const [path, setPath] = useState('')
  const [repo, setRepo] = useState('')
  const [ref, setRef] = useState('')
  const [subpath, setSubpath] = useState('')
  const [excludes, setExcludes] = useState('')
  const [folders, setFolders] = useState<string[]>([])
  const [working, setWorking] = useState(false)
  const [brief, setBrief] = useState<string | null>(null)
  const loadedSource = useRef(false)

  const base = projectId ? `/api/projects/${encodeURIComponent(projectId)}/source-code` : null

  const load = useCallback(async () => {
    if (!base) return
    try {
      const s = await fetchJson<SourceCodeStatus>(base, { cache: 'no-store' }, "Couldn't read the project's source code")
      setStatus(s)
      setLoadError(null)
      if (s.source && !loadedSource.current) {
        loadedSource.current = true
        setKind(s.source.kind)
        if (s.source.kind === 'workspace') setPath(s.source.sourceRef.path ?? '')
        else {
          setRepo(`${s.source.sourceRef.owner}/${s.source.sourceRef.repo}`)
          setRef(s.source.sourceRef.ref ?? '')
          setSubpath(s.source.sourceRef.subpath ?? '')
        }
        setExcludes((s.source.excludes ?? []).join('\n'))
      }
    } catch (e) {
      setLoadError(e instanceof Error ? e.message : String(e))
    }
  }, [base])

  useEffect(() => { void load() }, [load])

  // The job reports a snapshot ready before it marks its brief building, and a started rebuild
  // answers before the agent marks it: a poll landing in either gap sees nothing running. Polling
  // on for a few seconds past the last busy answer, or past an action, catches the next step.
  const settleUntil = useRef(0)
  useEffect(() => {
    const isBusy = busy(status)
    if (isBusy) settleUntil.current = Date.now() + 8000
    else if (Date.now() >= settleUntil.current) return
    const t = setInterval(() => { void load() }, isBusy ? 2500 : 1000)
    return () => clearInterval(t)
  }, [status, load])

  useEffect(() => {
    if (!projectId) return
    fetch(`/api/agent/workspace/list?projectId=${encodeURIComponent(projectId)}&path=.`, { cache: 'no-store' })
      .then((r) => (r.ok ? r.json() : null))
      .then((body) => {
        const entries = (body?.entries ?? body?.items ?? []) as Array<{ name: string; type?: string; isDir?: boolean; is_dir?: boolean }>
        setFolders(entries.filter((e) => e.type === 'dir' || e.type === 'directory' || e.isDir || e.is_dir).map((e) => e.name)
          .filter((n) => !['notes', 'tool-outputs', 'jobs', 'uploads', 'wordlists'].includes(n)))
      })
      .catch(() => setFolders([]))
  }, [projectId])

  const cypherfixRepo = (data.cypherfixDefaultRepo ?? '').trim()
  const model = data.agentOpenaiModel ?? ''
  const excludeList = useMemo(() => excludes.split(/[\n,]/).map((s) => s.trim()).filter(Boolean), [excludes])

  async function call(url: string, init: RequestInit, fallback: string): Promise<boolean> {
    setWorking(true)
    try {
      const res = await fetch(url, init)
      if (!res.ok) {
        const err = await readApiError(res, fallback)
        await alertError(err.message, fallback)
        return false
      }
      settleUntil.current = Date.now() + 8000
      return true
    } finally {
      setWorking(false)
      void load()
    }
  }

  async function attach() {
    if (!base) return
    const body = kind === 'workspace'
      ? { kind, path, excludes: excludeList }
      : { kind, owner: repo, ref, subpath, excludes: excludeList }
    const ok = await confirm(
      <span>
        The code is copied into a snapshot outside the project folder, indexed, and summarised once by the project&apos;s
        agent model <b>{model || '(none set)'}</b>. White-box conversations send it to that model while they read it.
      </span>,
      status?.source ? 'Replace the source code?' : 'Attach the source code?',
      { confirmLabel: status?.source ? 'Replace and snapshot' : 'Attach and snapshot' },
    )
    if (!ok) return
    await call(base, { method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) },
      "Couldn't attach the source code")
  }

  async function refresh() {
    if (!base) return
    await call(`${base}/refresh`, { method: 'POST' }, "Couldn't refresh the source code")
  }

  async function rebuild() {
    if (!base) return
    const ok = await confirm(`Rebuild the brief with ${model || "the project's model"}? It makes up to ~41 model calls.`, 'Rebuild the brief?')
    if (ok) await call(`${base}/brief`, { method: 'POST' }, "Couldn't rebuild the brief")
  }

  async function remove() {
    if (!base) return
    const pinned = (status?.current?.pinnedBy ?? 0) + (status?.older ?? []).reduce((n, s) => n + s.pinnedBy, 0)
    const ok = await dangerConfirm(
      `Remove the source code and every snapshot?${pinned ? ` ${pinned} white-box conversation(s) lose their code tools at their next message.` : ''}`,
      'Remove the source code?', { confirmLabel: 'Remove' })
    if (ok) {
      loadedSource.current = false
      await call(base, { method: 'DELETE' }, "Couldn't remove the source code")
    }
  }

  async function viewBrief() {
    if (!base) return
    if (brief !== null) { setBrief(null); return }
    try {
      const b = await fetchJson<{ markdown: string; index: { routes: Array<{ id: string; file: string; line: number; auth: string }> } }>(
        `${base}/brief`, { cache: 'no-store' }, "Couldn't read the brief")
      const routes = (b.index?.routes ?? []).slice(0, 60).map((r) => `- ${r.id} -> ${r.file}:${r.line} [${r.auth}]`).join('\n')
      setBrief(b.markdown || `(The model-written brief is not built yet.)\n\n## Routes from the index\n${routes}`)
    } catch (e) {
      await alertError(e instanceof Error ? e.message : String(e), "Couldn't read the brief")
    }
  }

  const current = status?.current ?? null
  const latest = status?.latest ?? null
  const older = status?.older ?? []
  const active = activeSnapshot(status)
  // A failed download the token can fix carries the token field itself; the Source panel then
  // leaves its own out, so the page never shows two boxes for one key.
  const tokenFix = latest && latest !== active ? githubTokenFix(latest.error) : null
  const canAttach = kind === 'workspace' ? Boolean(path.trim()) : Boolean(repo.trim())

  return (
    <div className={`${styles.section} ${styles.formSkin}`} data-testid="source-code-section">
      <div className={styles.sectionHeader} onClick={() => setIsOpen(!isOpen)}>
        <h2 className={styles.sectionTitle}>
          <Code2 size={16} />
          Source Code (white-box)
          <WikiInfoButton target="SourceCode" />
          {active && (
            <span className={styles.headerBusy} data-testid="sc-header-busy">
              <span className={styles.headerBusyDot} />
              {STEP_TITLE[stepOf(active)]}
            </span>
          )}
        </h2>
        <ChevronDown size={16} className={`${styles.sectionIcon} ${isOpen ? styles.sectionIconOpen : ''}`} />
      </div>
      {isOpen && (
        <div className={styles.sectionContent}>
          <p className={styles.sectionDescription}>
            Attach the target application&apos;s source code once for this project. In the agent chat, a conversation can then
            be switched to <strong>White-box</strong>: the agent reads this code with its code tools while it tests the live
            target. Black-box conversations never see it.
          </p>
          {!projectId && <p className={styles.sectionRequirement}>Save the project first, then attach its source code.</p>}
          {status && !status.enabled && (
            <div className={`${styles.callout} ${styles.calloutWarning}`} role="alert">
              <AlertTriangle size={14} />
              <span>White-box mode is turned off on this deployment (<code>WHITE_BOX_ENABLED</code>).</span>
            </div>
          )}
          {loadError && (
            <div className={`${styles.callout} ${styles.calloutDanger}`} role="alert">
              <AlertTriangle size={14} />
              <span>{loadError}</span>
            </div>
          )}

          {/* Switch off: the notice above only; every write route answers 404. */}
          {projectId && status?.enabled !== false && (
            <>
              <div className={styles.subSection}>
                <h3 className={styles.subSectionTitle}>Source</h3>
                <div className={styles.inputSourceToggle} role="radiogroup" aria-label="Where the code comes from">
                  <button type="button" role="radio" aria-checked={kind === 'workspace'} disabled={readOnly}
                          className={`${styles.inputSourceOption} ${kind === 'workspace' ? styles.inputSourceOptionActive : ''}`}
                          onClick={() => setKind('workspace')} data-testid="sc-kind-workspace">
                    <FolderOpen size={13} />
                    <span>Workspace folder</span>
                  </button>
                  <button type="button" role="radio" aria-checked={kind === 'github'} disabled={readOnly}
                          className={`${styles.inputSourceOption} ${kind === 'github' ? styles.inputSourceOptionActive : ''}`}
                          onClick={() => setKind('github')} data-testid="sc-kind-github">
                    <Github size={13} />
                    <span>GitHub repository</span>
                  </button>
                </div>

                {kind === 'workspace' ? (
                  <div className={`${styles.fieldRow} ${styles.fieldRowHalf}`}>
                    <div className={styles.fieldGroup}>
                      <label className={styles.fieldLabel} htmlFor="sc-path">Folder in the project&apos;s workspace</label>
                      <input id="sc-path" className="textInput" list="sc-folders" value={path} disabled={readOnly}
                             placeholder="app-src" onChange={(e) => setPath(e.target.value)} data-testid="sc-path" />
                      <span className={styles.fieldHint}>An imported or uploaded folder (Workspace drawer). Links inside it are never followed.</span>
                      {folders.length > 0 && !readOnly && (
                        <div className={styles.chipGroup} aria-label="Folders in the workspace">
                          {folders.map((f) => (
                            <button key={f} type="button" className={`${styles.chip} ${path === f ? styles.chipOn : ''}`}
                                    onClick={() => setPath(f)}>
                              {f}
                            </button>
                          ))}
                        </div>
                      )}
                    </div>
                    <datalist id="sc-folders">{folders.map((f) => <option key={f} value={f} />)}</datalist>
                  </div>
                ) : (
                  <>
                    <div className={styles.fieldRow}>
                      <div className={styles.fieldGroup}>
                        <label className={styles.fieldLabel} htmlFor="sc-repo">Repository</label>
                        <input id="sc-repo" className="textInput" value={repo} disabled={readOnly} placeholder="owner/repo"
                               onChange={(e) => setRepo(e.target.value)} data-testid="sc-repo" />
                        {cypherfixRepo && !readOnly && repo !== cypherfixRepo && (
                          <div className={styles.suggestionRow}>
                            <span>CypherFix repository:</span>
                            <button type="button" className={styles.suggestionButton}
                                    onClick={() => { setRepo(cypherfixRepo); setRef(data.cypherfixDefaultBranch ?? '') }}>
                              Use {cypherfixRepo}
                            </button>
                          </div>
                        )}
                      </div>
                      <div className={styles.fieldGroup}>
                        <label className={styles.fieldLabel} htmlFor="sc-ref">Branch, tag or commit</label>
                        <input id="sc-ref" className="textInput" value={ref} disabled={readOnly} placeholder="default branch"
                               onChange={(e) => setRef(e.target.value)} />
                      </div>
                      <div className={styles.fieldGroup}>
                        <label className={styles.fieldLabel} htmlFor="sc-subpath">Subfolder (optional)</label>
                        <input id="sc-subpath" className="textInput" value={subpath} disabled={readOnly} placeholder="whole repository"
                               onChange={(e) => setSubpath(e.target.value)} />
                      </div>
                    </div>
                    {!tokenFix && (
                      <div className={styles.fieldGroup} data-testid="sc-token">
                        <CredentialShortcut settingsKey="githubAccessToken" keys={keys} optional compact />
                        <span className={styles.fieldHint}>
                          A public repository downloads without it (60 requests an hour); a private one needs it. Sent once for
                          the download, never stored with the snapshot.
                        </span>
                      </div>
                    )}
                  </>
                )}

                <div className={styles.fieldGroup}>
                  <label className={styles.fieldLabel} htmlFor="sc-excludes">Exclude (globs, one per line)</label>
                  <textarea id="sc-excludes" className="textarea" rows={3} value={excludes} disabled={readOnly}
                            placeholder={'tests/**\ndocs/**'} onChange={(e) => setExcludes(e.target.value)} />
                  <span className={styles.fieldHint}>.git, dependency folders, build output and binaries are never copied.</span>
                </div>

                <div className={`${styles.callout} ${styles.calloutInfo}`} data-testid="sc-consent">
                  <Info size={14} />
                  <span>
                    In white-box conversations this code is sent to the project&apos;s agent model: <strong>{model || '(none set)'}</strong>.
                  </span>
                </div>
                {!readOnly && (
                  <button type="button" className={`${styles.actionButton} ${styles.actionButtonSuccess}`}
                          disabled={working || !canAttach || active !== null} onClick={() => void attach()} data-testid="sc-attach">
                    {working ? <Loader2 size={14} className={styles.spinner} /> : <Paperclip size={14} />}
                    {status?.source ? 'Replace and snapshot' : 'Attach'}
                  </button>
                )}
              </div>

              {(current || latest) && (
                <div className={styles.subSection}>
                  <h3 className={styles.subSectionTitle}>Snapshots</h3>
                  {active && <BuildProgress snap={active} />}
                  {current && (
                    <SnapshotCard heading="Current" snap={current} showBrief testId="sc-current">
                      {(current.briefModel || current.pinnedBy > 0) && (
                        <span className={styles.snapshotMeta}>
                          {[
                            current.briefModel && `brief built with ${current.briefModel}`,
                            current.pinnedBy > 0 && `in use by ${current.pinnedBy} conversation(s)`,
                          ].filter(Boolean).join(' · ')}
                        </span>
                      )}
                      {current.briefStatus === 'loop_deferred' && (
                        <span className={styles.snapshotMeta}>
                          The brief waits for a provider model: the project uses Agent in the Loop.
                        </span>
                      )}
                      {current.error && current.briefStatus === 'failed' && (
                        <span className={styles.inlineError}>{current.error}</span>
                      )}
                    </SnapshotCard>
                  )}
                  {latest && latest !== active && (
                    <SnapshotCard heading="Latest" snap={latest} testId="sc-latest">
                      {latest.error && <span className={styles.inlineError}>{latest.error}</span>}
                      {tokenFix && (
                        <div className={styles.tokenFix} data-testid="sc-token-fix">
                          <div className={`${styles.callout} ${styles.calloutDanger}`}>
                            <AlertTriangle size={14} />
                            <span>
                              {tokenFix}{' '}
                              {keys.readOnly
                                ? 'Only the project owner can replace it.'
                                : <>Save a token that can read it here, then press <strong>Refresh</strong>.</>}
                            </span>
                          </div>
                          <CredentialShortcut settingsKey="githubAccessToken" keys={keys} optional compact />
                          {!readOnly && status?.source && (
                            <button type="button" className={styles.actionButton} disabled={working || busy(status)}
                                    onClick={() => void refresh()} data-testid="sc-token-fix-refresh">
                              <RefreshCw size={14} /> Refresh with the saved token
                            </button>
                          )}
                        </div>
                      )}
                    </SnapshotCard>
                  )}
                  {older.length > 0 && (
                    <div className={styles.snapshotOlder}>
                      <span className={styles.snapshotHeading}>Older</span>
                      {older.map((s) => (
                        <span key={s.id} className={styles.metaBadge}>
                          {sha7(s) || s.id.slice(0, 7)}{s.pinnedBy ? ` · in use by ${s.pinnedBy}` : ''}
                        </span>
                      ))}
                    </div>
                  )}
                  <div className={styles.controlRow}>
                    {!readOnly && status?.source && (
                      <button type="button" className={styles.actionButton} disabled={working || busy(status)}
                              onClick={() => void refresh()} data-testid="sc-refresh">
                        <RefreshCw size={14} /> Refresh
                      </button>
                    )}
                    {current && (
                      <button type="button" className={styles.actionButton} onClick={() => void viewBrief()} data-testid="sc-view-brief">
                        <FileText size={14} /> {brief !== null ? 'Hide brief' : 'View brief'}
                      </button>
                    )}
                    {!readOnly && current && (
                      <button type="button" className={styles.actionButton} disabled={working || busy(status)}
                              onClick={() => void rebuild()} data-testid="sc-rebuild">
                        <Sparkles size={14} /> Rebuild brief
                      </button>
                    )}
                    {!readOnly && status?.source && (
                      <button type="button" className={`${styles.actionButton} ${styles.actionButtonDanger} ${styles.controlRowEnd}`}
                              disabled={working} onClick={() => void remove()} data-testid="sc-remove">
                        <Trash2 size={14} /> Remove
                      </button>
                    )}
                  </div>
                  {brief !== null && <pre className={styles.briefView} data-testid="sc-brief">{brief}</pre>}
                </div>
              )}
            </>
          )}
        </div>
      )}
    </div>
  )
}
