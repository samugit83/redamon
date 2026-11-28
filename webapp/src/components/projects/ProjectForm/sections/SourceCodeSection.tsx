'use client'

/**
 * Project Settings > AI Agent > Source Code: the code white-box conversations read.
 *
 * Its own save path, not the form's Save button: attaching starts a job on the agent (copy or
 * download, index, brief) whose progress this panel polls. The code never reaches the browser; the
 * brief, written from the code, is shown on demand (it needs Raw data & files).
 */
import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { ChevronDown, Code2, RefreshCw, Trash2, FileText, Github, FolderOpen } from 'lucide-react'
import type { Project } from '@prisma/client'
import { useAlertModal } from '@/components/ui'
import { useProject } from '@/providers/ProjectProvider'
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
  loop_deferred: 'brief waits for a provider model (the project uses Agent in the Loop)',
}

export const sha7 = (s: SnapshotView) => (s.commitSha || s.manifestSha256 || '').slice(0, 7)

export function snapshotLine(s: SnapshotView): string {
  const st = s.stats ?? {}
  const parts = [`${s.label}@${sha7(s) || '…'}`]
  if (typeof st.files === 'number') parts.push(`${st.files} files`)
  if (st.frameworks?.length) parts.push(st.frameworks.slice(0, 4).join(', '))
  if (typeof st.routes === 'number') parts.push(`${st.routes} routes`)
  return parts.join(' · ')
}

export function busy(status: SourceCodeStatus | null): boolean {
  if (!status) return false
  const all = [status.current, status.latest, ...status.older].filter(Boolean) as SnapshotView[]
  return all.some((s) => IN_PROGRESS.has(s.status) || s.briefStatus === 'building')
}

interface Props {
  data: FormData
  projectId: string | null
  readOnly?: boolean
}

export function SourceCodeSection({ data, projectId, readOnly = false }: Props) {
  const { userId } = useProject()
  const { confirm, dangerConfirm, alertError } = useAlertModal()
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
  const [hasToken, setHasToken] = useState<boolean | null>(null)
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

  useEffect(() => {
    if (!busy(status)) return
    const t = setInterval(() => { void load() }, 2500)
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

  useEffect(() => {
    if (!userId) return
    fetch(`/api/users/${encodeURIComponent(userId)}/settings`, { cache: 'no-store' })
      .then((r) => (r.ok ? r.json() : null))
      .then((s) => setHasToken(s ? Boolean(s.githubAccessToken) : null))
      .catch(() => setHasToken(null))
  }, [userId])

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

  return (
    <div className={`${styles.section} ${styles.formSkin}`} data-testid="source-code-section">
      <div className={styles.sectionHeader} onClick={() => setIsOpen(!isOpen)}>
        <h2 className={styles.sectionTitle}>
          <Code2 size={16} />
          Source Code (white-box)
        </h2>
        <ChevronDown size={16} className={`${styles.sectionIcon} ${isOpen ? styles.sectionIconOpen : ''}`} />
      </div>
      {isOpen && (
        <div className={styles.sectionContent}>
          <p className={styles.sectionDescription}>
            Attach the target application&apos;s source code once for this project. In the agent chat, a conversation can then
            be switched to <b>White-box</b>: the agent reads this code with its code tools while it tests the live target.
            Black-box conversations never see it.
          </p>
          {!projectId && <p className={styles.sectionDescription}>Save the project first, then attach its source code.</p>}
          {status && !status.enabled && (
            <p className={styles.fieldHintWarning} role="alert">White-box mode is turned off on this deployment (WHITE_BOX_ENABLED).</p>
          )}
          {loadError && <p className={styles.fieldHintWarning} role="alert">{loadError}</p>}

          {/* Switch off: the notice above only; every write route answers 404. */}
          {projectId && status?.enabled !== false && (
            <>
              <div className={styles.subSection}>
                <h3 className={styles.subSectionTitle}>Source</h3>
                <div className={styles.fieldRow}>
                  <div className={styles.fieldGroup}>
                    <label className={styles.fieldLabel}>Where the code comes from</label>
                    <div style={{ display: 'flex', gap: 12 }} role="radiogroup">
                      <label><input type="radio" name="sc-kind" checked={kind === 'workspace'} disabled={readOnly}
                                    onChange={() => setKind('workspace')} data-testid="sc-kind-workspace" /> <FolderOpen size={13} /> Workspace folder</label>
                      <label><input type="radio" name="sc-kind" checked={kind === 'github'} disabled={readOnly}
                                    onChange={() => setKind('github')} data-testid="sc-kind-github" /> <Github size={13} /> GitHub</label>
                    </div>
                  </div>
                </div>
                {kind === 'workspace' ? (
                  <div className={styles.fieldRow}>
                    <div className={styles.fieldGroup}>
                      <label className={styles.fieldLabel} htmlFor="sc-path">Folder in the project&apos;s workspace</label>
                      <input id="sc-path" className="textInput" list="sc-folders" value={path} disabled={readOnly}
                             placeholder="app-src" onChange={(e) => setPath(e.target.value)} data-testid="sc-path" />
                      <datalist id="sc-folders">{folders.map((f) => <option key={f} value={f} />)}</datalist>
                      <span className={styles.fieldHint}>An imported or uploaded folder (Workspace drawer). Links inside it are never followed.</span>
                    </div>
                  </div>
                ) : (
                  <>
                    <div className={styles.fieldRow}>
                      <div className={styles.fieldGroup}>
                        <label className={styles.fieldLabel} htmlFor="sc-repo">Repository (owner/repo)</label>
                        <input id="sc-repo" className="textInput" value={repo} disabled={readOnly} placeholder="owner/repo"
                               onChange={(e) => setRepo(e.target.value)} data-testid="sc-repo" />
                        {cypherfixRepo && !readOnly && (
                          <button type="button" className="secondaryButton" style={{ marginTop: 6 }}
                                  onClick={() => { setRepo(cypherfixRepo); setRef(data.cypherfixDefaultBranch ?? '') }}>
                            Use the CypherFix repository ({cypherfixRepo})
                          </button>
                        )}
                      </div>
                      <div className={styles.fieldGroup}>
                        <label className={styles.fieldLabel} htmlFor="sc-ref">Branch, tag or commit</label>
                        <input id="sc-ref" className="textInput" value={ref} disabled={readOnly} placeholder="default branch"
                               onChange={(e) => setRef(e.target.value)} />
                      </div>
                      <div className={styles.fieldGroup}>
                        <label className={styles.fieldLabel} htmlFor="sc-subpath">Subfolder (optional)</label>
                        <input id="sc-subpath" className="textInput" value={subpath} disabled={readOnly}
                               onChange={(e) => setSubpath(e.target.value)} />
                      </div>
                    </div>
                    <p className={hasToken === false ? styles.fieldHintWarning : styles.fieldHint} data-testid="sc-token">
                      {hasToken === false
                        ? 'Your GitHub Access Token is not set (Settings > API Keys): public repositories work (60 requests an hour), a private one needs it.'
                        : 'Uses your own GitHub Access Token (Settings > API Keys), sent once for the download and never stored.'}
                    </p>
                  </>
                )}
                <div className={styles.fieldRow}>
                  <div className={styles.fieldGroup}>
                    <label className={styles.fieldLabel} htmlFor="sc-excludes">Exclude (globs, one per line)</label>
                    <textarea id="sc-excludes" className="textInput" rows={2} value={excludes} disabled={readOnly}
                              placeholder={'tests/**\ndocs/**'} onChange={(e) => setExcludes(e.target.value)} />
                    <span className={styles.fieldHint}>.git, dependency folders, build output and binaries are never copied.</span>
                  </div>
                </div>
                <p className={styles.fieldHint} data-testid="sc-consent">
                  In white-box conversations this code is sent to the project&apos;s agent model: <b>{model || '(none set)'}</b>.
                </p>
                {!readOnly && (
                  <button type="button" className="primaryButton" disabled={working || (kind === 'workspace' ? !path.trim() : !repo.trim())}
                          onClick={() => void attach()} data-testid="sc-attach">
                    {status?.source ? 'Replace and snapshot' : 'Attach'}
                  </button>
                )}
              </div>

              {(current || latest) && (
                <div className={styles.subSection}>
                  <h3 className={styles.subSectionTitle}>Snapshots</h3>
                  {current && (
                    <div data-testid="sc-current">
                      <p><b>Current:</b> {snapshotLine(current)}</p>
                      <p className={styles.fieldHint}>
                        {STATUS_TEXT[current.status] ?? current.status} · {BRIEF_TEXT[current.briefStatus] ?? current.briefStatus}
                        {current.briefModel ? ` (built with ${current.briefModel})` : ''}
                        {current.pinnedBy ? ` · in use by ${current.pinnedBy} conversation(s)` : ''}
                      </p>
                    </div>
                  )}
                  {latest && (
                    <div data-testid="sc-latest">
                      <p><b>{IN_PROGRESS.has(latest.status) ? 'In progress' : 'Latest'}:</b> {snapshotLine(latest)} — {STATUS_TEXT[latest.status] ?? latest.status}</p>
                      {latest.error && <p className={styles.fieldHintWarning}>{latest.error}</p>}
                    </div>
                  )}
                  {current?.error && current.briefStatus === 'failed' && <p className={styles.fieldHintWarning}>{current.error}</p>}
                  {(status?.older ?? []).length > 0 && (
                    <p className={styles.fieldHint}>
                      Older: {status!.older.map((s) => `${sha7(s) || s.id.slice(0, 7)}${s.pinnedBy ? ` (in use by ${s.pinnedBy})` : ''}`).join(', ')}
                    </p>
                  )}
                  <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', marginTop: 8 }}>
                    {!readOnly && status?.source && (
                      <button type="button" className="secondaryButton" disabled={working || busy(status)} onClick={() => void refresh()}
                              data-testid="sc-refresh"><RefreshCw size={13} /> Refresh</button>
                    )}
                    {current && (
                      <button type="button" className="secondaryButton" onClick={() => void viewBrief()} data-testid="sc-view-brief">
                        <FileText size={13} /> {brief !== null ? 'Hide brief' : 'View brief'}
                      </button>
                    )}
                    {!readOnly && current && (
                      <button type="button" className="secondaryButton" disabled={working || busy(status)} onClick={() => void rebuild()}
                              data-testid="sc-rebuild">Rebuild brief</button>
                    )}
                    {!readOnly && status?.source && (
                      <button type="button" className="secondaryButton" disabled={working} onClick={() => void remove()}
                              data-testid="sc-remove"><Trash2 size={13} /> Remove</button>
                    )}
                  </div>
                  {brief !== null && (
                    <pre style={{ whiteSpace: 'pre-wrap', maxHeight: 420, overflow: 'auto', fontSize: 12, marginTop: 10 }}
                         data-testid="sc-brief">{brief}</pre>
                  )}
                </div>
              )}
            </>
          )}
        </div>
      )}
    </div>
  )
}
