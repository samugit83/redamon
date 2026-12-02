'use client'

import { createContext, useContext, useState, useEffect, useCallback, useMemo, useRef, ReactNode } from 'react'
import { flushSync } from 'react-dom'
import { useSearchParams, useRouter, usePathname } from 'next/navigation'
import { useQueryClient } from '@tanstack/react-query'
import { useAuth } from './AuthProvider'
import { useCan, useRbacFlags } from '@/hooks/useCan'
import { type ProjectRead, type ProjectSummary, toProjectSummary } from '@/lib/projectSummary'
import { ApiError, readApiError, toApiError } from '@/lib/apiError'
import { isNoAnswer } from '@/lib/noAnswerRetry'
import { ActAsDialog, type ActAsDialogTarget } from '@/components/auth/ActAsDialog'
import { ACT_AS_PICK_KEY, forgetActAsPick, recallActAsPick, rememberActAsPick } from '@/lib/actAsPick'
import type { MyAccess } from '@/lib/authz/projectAccess'
import { sameMyAccess } from '@/lib/readOnlyProject'
import { isNewerVersion, onProjectWrite, versionOf } from '@/lib/projectVersion'
import { onProjectsStale } from '@/lib/projectStale'
import { deepEqual } from '@/lib/deepEqual'
import { projectKeys, STALE_TIME } from '@/lib/queryKeys'
import { projectRowFamily, useProjectRow, type ProjectRow } from '@/hooks/useProjectRow'
import { ProjectAccessContext } from './projectAccessContext'

export type { ProjectSummary } from '@/lib/projectSummary'

interface ProjectContextValue {
  currentProject: ProjectSummary | null
  setCurrentProject: (project: ProjectSummary | null) => void
  projectId: string | null
  userId: string | null
  /**
   * Switch the effective user. Acting as another admin needs `stepUpPassword` (the
   * signed-in admin's own); a refused one resolves the error and changes nothing, so
   * the dialog that asked can ask again. Resolves null on success.
   *
   * With RBAC_PERMISSIONS_ENABLED on (step 3.14) every impersonation takes a reason, a duration
   * and the admin's password: without `stepUpPassword` this opens the act-as dialog (named by
   * `target` when the caller knows the account) and resolves when it closes, null when cancelled.
   */
  setUserId: (id: string | null, opts?: SetUserIdOptions) => Promise<ApiError | null>
  isLoading: boolean
  /**
   * The saved (or linked) project's read got no answer, even after its retries: the header then
   * offers a reload. Null after any answer, a refusal or an outage included.
   */
  projectLoadError: ApiError | null
  /**
   * Why the last user switch was refused (the effective user stayed the admin's
   * own). This provider sits above the toast layer, so a component under it
   * shows the message.
   */
  userSwitchError: ApiError | null
  /**
   * The open project's access ended or changed under the person (a share revoked, expired or left,
   * or narrowed), as the stale-access poll found it. This provider sits above the toast layer, so a
   * component under it shows the message and dismisses it.
   */
  accessNotice: AccessNotice | null
  dismissAccessNotice: () => void
  /** Ask /my-access now instead of at the next poll (after leaving a share, for one). */
  checkAccessNow: () => Promise<void>
}

export interface AccessNotice {
  kind: 'ended' | 'changed'
  projectName: string
  /** `changed`: the access now in force. */
  myAccess?: MyAccess
}

/**
 * How often an open project asks whether the person still has it (step 4.11): one request per open
 * page every 30 s, well inside nginx's /api/ zone. A failed answer doubles the wait up to the cap.
 */
export const ACCESS_POLL_MS = 30_000
export const ACCESS_POLL_MAX_MS = 5 * 60_000

/**
 * How long a read of the open project's row stands in for the row (the Project query class). Writes
 * from outside this tab (MCP, another tab, a collaborator) announce nothing here, so a navigation or
 * a return to the tab after this long reads the row again; within it, nothing is read.
 */
export const PROJECT_FRESH_MS = STALE_TIME.project

type AccessAnswer =
  | { kind: 'access'; myAccess: MyAccess }
  | { kind: 'gone' }
  | { kind: 'ownerView' }
  | { kind: 'retry' }

/**
 * The person's own access to `projectId` now. /my-access answers 404 both when the access ended and
 * when RBAC_SHARING_ENABLED is off (the route does not exist then), so a 404 is confirmed with the
 * project read: 404 there too is "gone"; a project answered without `myAccess` is the owner's own
 * view with the switch off, never a reason to send the owner away.
 */
async function readOwnAccess(projectId: string): Promise<AccessAnswer> {
  const id = encodeURIComponent(projectId)
  const res = await fetch(`/api/projects/${id}/my-access`, { cache: 'no-store' })
  if (res.ok) {
    const body = await res.json().catch(() => null)
    return body?.myAccess ? { kind: 'access', myAccess: body.myAccess } : { kind: 'retry' }
  }
  if (res.status !== 404) return { kind: 'retry' }
  const project = await fetch(`/api/projects/${id}`, { cache: 'no-store' })
  if (project.status === 404) return { kind: 'gone' }
  if (!project.ok) return { kind: 'retry' }
  const row = await project.json().catch(() => null)
  if (!row) return { kind: 'retry' }
  return row.myAccess ? { kind: 'access', myAccess: row.myAccess } : { kind: 'ownerView' }
}

export interface SetUserIdOptions {
  stepUpPassword?: string
  /** Permissions switch on: why and for how long (the act-as dialog sends them). */
  reason?: string
  durationMinutes?: number
  /** Permissions switch on: how the dialog names the account, when the caller knows it. */
  target?: ActAsDialogTarget
}

const ProjectContext = createContext<ProjectContextValue | null>(null)

const STORAGE_KEY_PROJECT = 'redamon-current-project'

/** What the provider's header and pages read failed on: the message the header's reload offer shows. */
const LOAD_FAILED = 'Could not load the saved project'

/** The pages whose URL names the open project (`?project=`), so a link to them opens it again. */
const PROJECT_URL_PAGES = ['/graph', '/projects', '/insights', '/js-recon', '/traffic']

/**
 * A summary built from a read of the whole row (its GET, a save's answer) rather than a list row:
 * a list row carries neither column, every read of the row carries both (non-null in the schema).
 */
function isWholeRow(project: ProjectSummary): boolean {
  return typeof project.stealthMode === 'boolean' && typeof project.agentRequireToolConfirmation === 'boolean'
}

/**
 * The row columns a whole summary changed, to patch into the cached row. The target label is the
 * summary's own derivation, and a column the summary leaves out (a save's answer carries no access)
 * keeps the row's value.
 */
function rowChanges(row: ProjectRow, summary: ProjectSummary): Record<string, unknown> | null {
  const before = toProjectSummary(row as unknown as ProjectRead) as unknown as Record<string, unknown>
  const changes: Record<string, unknown> = {}
  for (const [key, value] of Object.entries(summary)) {
    if (key === 'targetLabel' || value === undefined) continue
    if (!deepEqual(value, before[key])) changes[key] = value
  }
  return Object.keys(changes).length ? changes : null
}

/**
 * Write `?project=` without a navigation. `router.replace` is a server navigation (an RSC request and
 * a new tree); the history API only updates `useSearchParams`, which is all a URL-only sync needs.
 */
function syncProjectParam(projectId: string | null): void {
  const { pathname, search, hash } = window.location
  if (projectId && !PROJECT_URL_PAGES.some(p => pathname.startsWith(p))) return
  const params = new URLSearchParams(search)
  if (projectId) params.set('project', projectId)
  else params.delete('project')
  const query = params.toString()
  const next = `${pathname}${query ? `?${query}` : ''}${hash}`
  if (next !== `${pathname}${search}${hash}`) window.history.replaceState(null, '', next)
}

/**
 * Which project the provider shows. The summary itself is never held here: it is derived from the
 * project's row in the React Query cache (`projectKeys.row`), which every same-tab write reaches.
 */
interface Selection {
  /** The project the URL names (else the saved one), or the one picked: its row is read. */
  wantedId: string | null
  /**
   * The project shown while the wanted one has no row yet: the one on screen when another was wanted,
   * or the pick. A navigation to another project keeps the previous one there until the new one reads.
   */
  heldId: string | null
  /** The summary a pick handed for `heldId` (a list row), shown until its row is read. */
  picked: ProjectSummary | null
}

const NO_SELECTION: Selection = { wantedId: null, heldId: null, picked: null }

function sameSelection(a: Selection, b: Selection): boolean {
  return a.wantedId === b.wantedId && a.heldId === b.heldId && a.picked === b.picked
}

export function ProjectProvider({ children }: { children: ReactNode }) {
  const [selection, setSelectionState] = useState<Selection>(NO_SELECTION)
  const selectionRef = useRef(selection)
  // Every change goes through here, so two in the same tick (a pick, then a navigation) build on
  // each other instead of on the state a render behind.
  const commitSelection = useCallback((next: Selection) => {
    if (sameSelection(next, selectionRef.current)) return
    selectionRef.current = next
    setSelectionState(next)
  }, [])
  // False until the first project to show is known (the URL, the saved one, or none).
  const [resolved, setResolved] = useState(false)
  const [userId, setUserIdState] = useState<string | null>(null)
  const [userSwitchError, setUserSwitchError] = useState<ApiError | null>(null)
  const [accessNotice, setAccessNotice] = useState<AccessNotice | null>(null)
  const checkAccessRef = useRef<(() => Promise<void>) | null>(null)
  const userIdRef = useRef<string | null>(null)
  useEffect(() => { userIdRef.current = userId }, [userId])
  // Gates data loads until the server-side act-as cookie has been reconciled with
  // the restored (localStorage) impersonation selection, so an admin's first load
  // after a refresh never fetches with a stale/absent cookie (which would 404
  // under enforcement). Standard users are ready immediately.
  const [impersonationSynced, setImpersonationSynced] = useState(false)
  const searchParams = useSearchParams()
  const urlProjectId = searchParams.get('project')
  const router = useRouter()
  const pathname = usePathname()
  const queryClient = useQueryClient()
  const { user: authUser, isLoading: authLoading, refresh: refreshSession } = useAuth()
  const loadReady = !authLoading && impersonationSynced
  // Acting as another account is `users:impersonate`'s (the act-as route asks it).
  const canSwitchUser = useCan('users:impersonate')
  // Permissions switch on (step 3.14): the server says whom the admin acts as (/api/auth/me
  // `actingAs`), with a time limit the browser must not outlive, so nothing is restored here.
  const rbacFlags = useRbacFlags()
  const serverOwned = rbacFlags?.permissions === true
  // Identity switch on: only a pick the signed-in admin made is remembered and restored (lib/actAsPick).
  // Then only a person's pick asks for another account here: the projects page chooses nobody (3.16c).
  const identityOn = rbacFlags?.identity === true || serverOwned
  const actingAsId = authUser?.actingAs?.id ?? null
  // The act-as dialog waiting for an answer, and who is waiting for its outcome.
  const [actAsRequest, setActAsRequest] = useState<{ target: ActAsDialogTarget; settle: (r: ApiError | null) => void } | null>(null)
  // The id, not the object: reading the session again (after a switch) must not reconcile again.
  const authUserId = authUser?.id ?? null

  // Sync userId with auth state + reconcile the server act-as cookie.
  useEffect(() => {
    if (authLoading) return
    if (!authUserId) return
    let cancelled = false

    if (serverOwned) {
      // No silent restore (IM-02): a selection a previous version remembered is dropped.
      forgetActAsPick()
      // eslint-disable-next-line react-hooks/set-state-in-effect -- syncs the user id with the auth session and the server act-as cookie, an external system
      setUserIdState(actingAsId ?? authUserId)
      setImpersonationSynced(true)
    } else if (canSwitchUser) {
      // Restore the saved impersonation target (or own id).
      const target = recallActAsPick(authUserId, identityOn)
      setUserIdState(target || authUserId)
      // Make the server-side impersonation match, THEN allow loads.
      ;(async () => {
        try {
          if (target) {
            const resp = await fetch('/api/auth/act-as', {
              method: 'POST',
              headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify({ targetUserId: target }),
            })
            // The server refuses to impersonate a user that no longer exists
            // (404 after a DB reset or a deleted account). Keeping the target
            // anyway left every user-scoped call pointed at a ghost id: reads
            // returned an innocuous empty list while the first write died on
            // the user_id foreign key as an opaque 500. Fall back to the
            // admin's own id and forget the stale selection.
            if (!resp.ok) {
              forgetActAsPick()
              if (!cancelled) setUserIdState(authUserId)
              await fetch('/api/auth/act-as', { method: 'DELETE' }).catch(() => {})
            } else {
              // The session read at load may predate the cookie: what may be used while acting differs.
              await refreshSession?.()
            }
          } else {
            await fetch('/api/auth/act-as', { method: 'DELETE' })
          }
        } catch (e) {
          console.error('act-as reconcile failed', e)
        }
        if (!cancelled) setImpersonationSynced(true)
      })()
    } else {
      // Anyone who may not act as others: always locked to own id; no impersonation cookie.
      setUserIdState(authUserId)
      // Switches off the own id is saved, as before (DV-30); with identity on a pick is an admin's.
      if (identityOn) forgetActAsPick()
      else localStorage.setItem(ACT_AS_PICK_KEY, authUserId)
      setImpersonationSynced(true)
    }
    return () => { cancelled = true }
  }, [authUserId, authLoading, canSwitchUser, refreshSession, serverOwned, identityOn, actingAsId])

  const { wantedId, heldId, picked } = selection
  // The wanted project's row, read once impersonation is reconciled. Leaving it (another project, a
  // clear, an unmount) aborts its read and its retries.
  const wanted = useProjectRow(wantedId, { enabled: loadReady })
  // The project still on screen while the wanted one reads: its cached row, never read from here.
  const held = useProjectRow(heldId !== wantedId ? heldId : null, { enabled: false })
  const wantedRow = wanted.data
  const shownId = wantedRow ? wantedId : heldId
  const shownRow = wantedRow ?? held.data
  const currentProject = useMemo<ProjectSummary | null>(() => {
    if (shownRow) {
      try {
        return toProjectSummary(shownRow as unknown as ProjectRead)
      } catch (err) {
        // A row the summary cannot be built from is a client bug, never "could not reach the server".
        console.error(err)
      }
    }
    return picked && picked.id === shownId ? picked : null
  }, [shownRow, picked, shownId])
  const currentProjectRef = useRef(currentProject)
  useEffect(() => { currentProjectRef.current = currentProject }, [currentProject])

  // The wanted row is read: it is the one opened next time.
  const hasWantedRow = wantedRow !== undefined
  useEffect(() => {
    if (wantedId && hasWantedRow) localStorage.setItem(STORAGE_KEY_PROJECT, wantedId)
  }, [wantedId, hasWantedRow])

  /** Another project wanted: the one on screen now stays there until the new one's row is read. */
  const wantProject = useCallback((projectId: string) => {
    const sel = selectionRef.current
    const shownNow = sel.wantedId && queryClient.getQueryData(projectKeys.row(sel.wantedId)) !== undefined
      ? sel.wantedId
      : sel.heldId
    commitSelection({ wantedId: projectId, heldId: shownNow, picked: shownNow === sel.heldId ? sel.picked : null })
  }, [queryClient, commitSelection])

  // Only a 404 says the project is gone. An outage (500, 503) must not wipe the saved selection, or
  // every restart forgets the project.
  const wantedError = wanted.error
  useEffect(() => {
    if (!wantedId || !wantedError) return
    const failure = toApiError(wantedError, LOAD_FAILED)
    if (failure.status === 404) {
      if (localStorage.getItem(STORAGE_KEY_PROJECT) === wantedId) localStorage.removeItem(STORAGE_KEY_PROJECT)
    } else {
      console.error(failure.message)
    }
  }, [wantedId, wantedError])

  const loadFailed = wanted.fetchStatus === 'idle' ? wantedError : null
  const projectLoadError = useMemo(() => {
    if (!loadFailed) return null
    const failure = toApiError(loadFailed, LOAD_FAILED)
    return isNoAnswer(failure) ? new ApiError({ reason: LOAD_FAILED, status: 0, code: failure.code }) : null
  }, [loadFailed])
  // Only the first project is waited for: a later one reads with the previous one still on screen.
  const isLoading = !resolved
    || (heldId === null && !shownRow && wantedId !== null && wanted.fetchStatus === 'fetching')

  /** A navigation that keeps the project reads its row again only when it is older than the Project class. */
  const refetchIfStale = useCallback((projectId: string) => {
    const key = projectKeys.row(projectId)
    const query = queryClient.getQueryCache().find({ queryKey: key, exact: true })
    if (!query || query.state.fetchStatus !== 'idle' || !query.isStaleByTime(STALE_TIME.project)) return
    void queryClient.refetchQueries({ queryKey: key, exact: true }, { cancelRefetch: false })
  }, [queryClient])

  // The project the URL names, else the saved one, once impersonation is reconciled. It runs on every
  // navigation but reads only when the row held is stale: a click between pages reads nothing. A
  // return to the tab is the query's own refetch on focus (useProjectRow).
  useEffect(() => {
    if (!loadReady) return
    const projectIdToLoad = urlProjectId || localStorage.getItem(STORAGE_KEY_PROJECT)
    // eslint-disable-next-line react-hooks/set-state-in-effect -- the first project to show is known once impersonation is reconciled
    setResolved(true)
    if (!projectIdToLoad) return
    if (selectionRef.current.wantedId !== projectIdToLoad) wantProject(projectIdToLoad)
    else refetchIfStale(projectIdToLoad)
  }, [loadReady, urlProjectId, searchParams, pathname, wantProject, refetchIfStale])

  // A write in this tab that changed project rows on the server without announcing the row
  // (lib/projectStale.ts): the project named is read again now when a page shows it; without a name
  // every row is read again at its next navigation or mount.
  useEffect(() => onProjectsStale((projectId) => {
    void queryClient.invalidateQueries(projectId
      ? { queryKey: projectKeys.row(projectId), exact: true }
      : { queryKey: projectRowFamily, refetchType: 'none' })
  }), [queryClient])

  // A write of the shown project announced with its row (a settings autosave, the RoE apply) shows at
  // once. useProjectWriteSync reads the row again instead when a read is in flight, since that read
  // may predate the write; this row is newer than whatever that read answers, which the read then
  // keeps (useProjectRow), so the header never waits a round trip for a write made in this tab.
  useEffect(() => {
    if (!shownId) return
    const key = projectKeys.row(shownId)
    return onProjectWrite(shownId, (version, row) => {
      if (!row) return
      queryClient.setQueryData<ProjectRow>(key, old => (
        old && isNewerVersion(version, versionOf(old.updatedAt)) ? { ...old, ...row } as ProjectRow : undefined
      ))
    })
  }, [shownId, queryClient])

  /**
   * A summary a caller holds that is newer than the cached row: a whole one (a save's answer, a header
   * switch's) is patched in, a list row makes the row be read again (its other columns are older).
   */
  const takeNewerSummary = useCallback((project: ProjectSummary) => {
    const key = projectKeys.row(project.id)
    const row = queryClient.getQueryData<ProjectRow>(key)
    if (!row || !isNewerVersion(project.updatedAt, versionOf(row.updatedAt))) return
    if (!isWholeRow(project)) {
      void queryClient.invalidateQueries({ queryKey: key, exact: true })
      return
    }
    const changes = rowChanges(row, project)
    if (changes) queryClient.setQueryData<ProjectRow>(key, { ...row, ...changes } as ProjectRow)
  }, [queryClient])

  const setCurrentProject = useCallback((project: ProjectSummary | null) => {
    setResolved(true)
    if (!project) {
      commitSelection(NO_SELECTION)
      localStorage.removeItem(STORAGE_KEY_PROJECT)
      syncProjectParam(null)
      return
    }
    takeNewerSummary(project)
    // A list row (the header's dropdown, the projects page) stands in until the row is read, wherever
    // the pick was made: the URL of a page outside PROJECT_URL_PAGES does not change, so nothing else would.
    const cached = queryClient.getQueryData(projectKeys.row(project.id)) !== undefined
    commitSelection({ wantedId: project.id, heldId: project.id, picked: cached ? null : project })
    // The same project picked again keeps its query: a stale row is read again as a navigation would.
    refetchIfStale(project.id)
    localStorage.setItem(STORAGE_KEY_PROJECT, project.id)
    syncProjectParam(project.id)
  }, [commitSelection, takeNewerSummary, refetchIfStale, queryClient])

  // The stale-access poll (step 4.11, SH-11): only while the open project's read carried `myAccess`,
  // which it does only with RBAC_SHARING_ENABLED on (DV-30: with it off nothing is asked).
  const pollProjectId = currentProject?.myAccess ? currentProject.id : null
  // Read through refs so a navigation does not restart the poll's timer, nor change the callbacks
  // the context hands out.
  const navigationRef = useRef({ pathname, router })
  useEffect(() => { navigationRef.current = { pathname, router } }, [pathname, router])

  /** The access the poll found, patched into the cached row; the row is not read again for it. */
  const patchAccess = useCallback((projectId: string, myAccess: MyAccess | null) => {
    const key = projectKeys.row(projectId)
    const updatedAt = queryClient.getQueryState(key)?.dataUpdatedAt
    queryClient.setQueryData<ProjectRow>(key, (old) => {
      if (!old) return undefined
      const next = { ...old }
      if (myAccess) next.myAccess = myAccess
      else delete next.myAccess
      return next
    }, { updatedAt })
  }, [queryClient])

  const applyAccessAnswer = useCallback((projectId: string, answer: AccessAnswer) => {
    const open = currentProjectRef.current
    if (!open || open.id !== projectId) return
    if (answer.kind === 'access') {
      if (sameMyAccess(open.myAccess, answer.myAccess)) return
      patchAccess(projectId, answer.myAccess)
      setAccessNotice({ kind: 'changed', projectName: open.name, myAccess: answer.myAccess })
    } else if (answer.kind === 'ownerView') {
      patchAccess(projectId, null)
    } else if (answer.kind === 'gone') {
      const sel = selectionRef.current
      if (sel.wantedId === projectId || sel.heldId === projectId) commitSelection(NO_SELECTION)
      if (localStorage.getItem(STORAGE_KEY_PROJECT) === projectId) localStorage.removeItem(STORAGE_KEY_PROJECT)
      setAccessNotice({ kind: 'ended', projectName: open.name })
      const nav = navigationRef.current
      if (nav.pathname !== '/projects') nav.router.replace('/projects')
    }
  }, [patchAccess, commitSelection])

  useEffect(() => {
    if (!pollProjectId) return
    let cancelled = false
    let inFlight = false
    let timer: ReturnType<typeof setTimeout> | null = null
    let delay = ACCESS_POLL_MS
    let lastAsked = Date.now()
    const schedule = (ms: number) => {
      if (timer) clearTimeout(timer)
      timer = setTimeout(() => { void check() }, ms)
    }
    const check = async (): Promise<void> => {
      if (cancelled || inFlight) return
      // A hidden tab asks nothing; it asks at once when shown again.
      if (document.visibilityState === 'hidden') { schedule(delay); return }
      inFlight = true
      lastAsked = Date.now()
      let answer: AccessAnswer
      try {
        answer = await readOwnAccess(pollProjectId)
      } catch {
        answer = { kind: 'retry' }
      }
      inFlight = false
      if (cancelled) return
      applyAccessAnswer(pollProjectId, answer)
      // Gone or the owner's own view: the project or its `myAccess` is cleared, which ends the poll.
      if (answer.kind === 'gone' || answer.kind === 'ownerView') return
      delay = answer.kind === 'retry' ? Math.min(delay * 2, ACCESS_POLL_MAX_MS) : ACCESS_POLL_MS
      schedule(delay)
    }
    const onVisibility = () => {
      if (document.visibilityState === 'visible' && Date.now() - lastAsked >= ACCESS_POLL_MS) schedule(0)
    }
    document.addEventListener('visibilitychange', onVisibility)
    checkAccessRef.current = check
    schedule(delay)
    return () => {
      cancelled = true
      if (timer) clearTimeout(timer)
      document.removeEventListener('visibilitychange', onVisibility)
      if (checkAccessRef.current === check) checkAccessRef.current = null
    }
  }, [pollProjectId, applyAccessAnswer])

  const checkAccessNow = useCallback(async () => {
    await checkAccessRef.current?.()
  }, [])

  const dismissAccessNotice = useCallback(() => setAccessNotice(null), [])

  const accessScope = useMemo(() => ({
    projectId: currentProject?.id ?? null,
    myAccess: currentProject?.myAccess ?? null,
  }), [currentProject?.id, currentProject?.myAccess])

  /**
   * After the act-as cookie changed whom the person acts as: the session first (what may be used),
   * then every cached query (each was read as the previous account, and most keys do not name it),
   * then the server-rendered tree.
   *
   * Reset, not cleared: by now the new account's reads have started (its user id is already set).
   * `clear()` removes a query an observer is mounted on and silently cancels its fetch, so that
   * observer stays pending, or keeps showing the previous account's rows until its component happens
   * to render again. A reset drops every query's data in place, keeps the observers attached, and
   * reads the mounted ones again as the new account.
   */
  const afterIdentitySwitch = useCallback(async () => {
    try {
      await refreshSession?.()
      queryClient.getMutationCache().clear()
      void queryClient.resetQueries()
      navigationRef.current.router.refresh()
    } catch (e) {
      // The switch itself is made: a view that failed to refresh must not read as a refused switch.
      console.error('refresh after the act-as switch failed', e)
    }
  }, [refreshSession, queryClient])

  /** Permissions switch on: start (from the dialog) or stop an impersonation; the server holds it. */
  const switchOnServer = useCallback(async (id: string | null, opts?: SetUserIdOptions): Promise<ApiError | null> => {
    if (!authUser) return null
    const other = id && id !== authUser.id ? id : null
    if (other && opts?.stepUpPassword === undefined) {
      return new Promise<ApiError | null>((settle) => {
        // A caller that does not name the account gets "this account", never its raw id.
        setActAsRequest({ target: opts?.target ?? { id: other, name: '', email: '' }, settle })
      })
    }
    try {
      const resp = other
        ? await fetch('/api/auth/act-as', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            targetUserId: other, stepUpPassword: opts?.stepUpPassword, reason: opts?.reason, durationMinutes: opts?.durationMinutes,
          }),
        })
        : await fetch('/api/auth/act-as', { method: 'DELETE' })
      if (!resp.ok) return await readApiError(resp, other ? 'Could not switch user' : 'Could not stop acting as this user')
    } catch (e) {
      return toApiError(e, other ? 'Could not switch user' : 'Could not stop acting as this user')
    }
    setUserSwitchError(null)
    // The previous account's project is not the new one's. Rendered before the cache is reset below:
    // the reset reads every mounted query again, and its read must already have left that project.
    flushSync(() => {
      setUserIdState(other ?? authUser.id)
      commitSelection(NO_SELECTION)
      setResolved(true)
    })
    localStorage.removeItem(STORAGE_KEY_PROJECT)
    // The banner, the switcher and what may be used follow the cookie (/api/auth/me answers it).
    await afterIdentitySwitch()
    return null
  }, [authUser, commitSelection, afterIdentitySwitch])

  const setUserId = useCallback(async (id: string | null, opts?: SetUserIdOptions): Promise<ApiError | null> => {
    // Only an account that may act as others switches users.
    if (!canSwitchUser && authUser) {
      setUserIdState(authUser.id)
      return null
    }
    if (serverOwned) return switchOnServer(id, opts)
    if (opts?.stepUpPassword !== undefined && id && id !== authUser?.id) {
      try {
        const resp = await fetch('/api/auth/act-as', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ targetUserId: id, stepUpPassword: opts.stepUpPassword }),
        })
        if (!resp.ok) return await readApiError(resp, 'Could not switch user')
      } catch (e) {
        return toApiError(e, 'Could not switch user')
      }
      rememberActAsPick(id, authUser?.id, identityOn)
      setUserSwitchError(null)
      const switched = id !== userIdRef.current
      setUserIdState(id)
      // What may be used follows the act-as cookie (/api/auth/me answers it).
      void (switched ? afterIdentitySwitch() : refreshSession?.())
      return null
    }
    // Persist the UI hint immediately; the localStorage value is NOT trusted for
    // authorization - the server derives the effective user from the signed
    // `redamon-act-as` cookie set below (admin-only, verified server-side).
    if (id && id !== authUser?.id) {
      rememberActAsPick(id, authUser?.id, identityOn)
    } else {
      forgetActAsPick()
    }
    // Set the server cookie FIRST, then flip the effective userId so that the data
    // fetches it triggers already carry the correct impersonation (no race / no
    // transient 404 under enforcement).
    let refusal: ApiError | null = null
    {
      let impersonated = Boolean(id && id !== authUser?.id)
      try {
        if (impersonated) {
          const resp = await fetch('/api/auth/act-as', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ targetUserId: id }),
          })
          // Same ghost-user guard as the mount-time reconcile: a rejected
          // target must never become the effective id.
          if (!resp.ok) {
            impersonated = false
            refusal = await readApiError(resp, 'Could not switch user')
            setUserSwitchError(refusal)
            forgetActAsPick()
            await fetch('/api/auth/act-as', { method: 'DELETE' }).catch(() => {})
          } else {
            setUserSwitchError(null)
          }
        } else {
          await fetch('/api/auth/act-as', { method: 'DELETE' })
          setUserSwitchError(null)
        }
      } catch (e) {
        console.error('act-as sync failed', e)
        // No answer means no act-as cookie either: stay on the admin's own id,
        // as for a refused target, instead of a half-switched session.
        if (impersonated) {
          impersonated = false
          forgetActAsPick()
          refusal = toApiError(e, 'Could not switch user')
          setUserSwitchError(refusal)
        }
      }
      const effective = impersonated ? id : (authUser?.id ?? null)
      const switched = effective !== userIdRef.current
      setUserIdState(effective)
      // What may be used follows the act-as cookie just set or cleared (/api/auth/me answers it).
      void (switched ? afterIdentitySwitch() : refreshSession?.())
    }
    return refusal
  }, [canSwitchUser, authUser, refreshSession, serverOwned, identityOn, switchOnServer, afterIdentitySwitch])

  const closeActAs = useCallback(() => {
    actAsRequest?.settle(null)
    setActAsRequest(null)
  }, [actAsRequest])

  // About 33 components read this context: a navigation that changes none of it re-renders none of them.
  const value = useMemo<ProjectContextValue>(() => ({
    currentProject,
    setCurrentProject,
    projectId: currentProject?.id || null,
    userId,
    setUserId,
    isLoading,
    projectLoadError,
    userSwitchError,
    accessNotice,
    dismissAccessNotice,
    checkAccessNow,
  }), [currentProject, setCurrentProject, userId, setUserId, isLoading, projectLoadError, userSwitchError,
    accessNotice, dismissAccessNotice, checkAccessNow])

  return (
    <ProjectContext.Provider value={value}>
      <ProjectAccessContext.Provider value={accessScope}>
        {children}
      </ProjectAccessContext.Provider>
      {serverOwned && (
        <ActAsDialog
          isOpen={actAsRequest !== null}
          target={actAsRequest?.target ?? null}
          maxMinutes={authUser?.impersonation?.maxMinutes ?? 720}
          reasonRequired={authUser?.impersonation?.reasonRequired ?? false}
          onConfirm={async ({ reason, durationMinutes, password }) => {
            if (!actAsRequest) return
            const refusal = await switchOnServer(actAsRequest.target.id, { stepUpPassword: password, reason, durationMinutes })
            if (refusal) throw refusal
          }}
          onClose={closeActAs}
        />
      )}
    </ProjectContext.Provider>
  )
}

export function useProject() {
  const context = useContext(ProjectContext)
  if (!context) {
    throw new Error('useProject must be used within ProjectProvider')
  }
  return context
}

/**
 * The context if there is one, null otherwise.
 *
 * For widgets that are merely NICER with a user in scope and must not take the
 * tree down without one - an inline credential shortcut degrades to a disabled
 * box, where `useProject()` would throw and blank the whole page it sits in.
 */
export function useOptionalProject() {
  return useContext(ProjectContext)
}
