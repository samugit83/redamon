'use client'

import { createContext, useContext, useState, useEffect, useCallback, useMemo, useRef, ReactNode } from 'react'
import { useSearchParams, useRouter, usePathname } from 'next/navigation'
import { QueryClientContext } from '@tanstack/react-query'
import { useAuth } from './AuthProvider'
import { useCan, useRbacFlags } from '@/hooks/useCan'
import { type ProjectRead, type ProjectSummary, toProjectSummary } from '@/lib/projectSummary'
import { type ApiError, readApiError, toApiError } from '@/lib/apiError'
import { readRetryingNoAnswer, isNoAnswer } from '@/lib/noAnswerRetry'
import { ActAsDialog, type ActAsDialogTarget } from '@/components/auth/ActAsDialog'
import { ACT_AS_PICK_KEY, forgetActAsPick, recallActAsPick, rememberActAsPick } from '@/lib/actAsPick'
import type { MyAccess } from '@/lib/authz/projectAccess'
import { sameMyAccess } from '@/lib/readOnlyProject'
import { isNewerVersion, onProjectWrite, versionOf } from '@/lib/projectVersion'
import { onProjectsStale } from '@/lib/projectStale'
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
 * How long a read of the open project's whole row stands in for the row (the plan's "project data:
 * 60 s"). Writes from outside this tab (MCP, another tab, a collaborator) announce nothing here, so a
 * navigation or a return to the tab after this long reads the row again; within it, nothing is read.
 */
export const PROJECT_FRESH_MS = 60_000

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

function withoutAccess(project: ProjectSummary): ProjectSummary {
  const rest = { ...project }
  delete rest.myAccess
  return rest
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
 * The read answered an older row of the project held than the summary has: a write announced with its
 * row was patched in while the read was in flight, so the answer predates it.
 */
function olderThanHeld(held: ProjectSummary | null, read: ProjectRead): boolean {
  if (!held || held.id !== read.id) return false
  const was = Date.parse(held.updatedAt ?? '')
  const answered = Date.parse(versionOf(read.updatedAt) ?? '')
  return !Number.isNaN(was) && !Number.isNaN(answered) && answered < was
}

/** A summary from a read that carries no access (a save's answer) keeps the access already known. */
function keepAccess(prev: ProjectSummary | null, next: ProjectSummary): ProjectSummary {
  if (!prev || prev.id !== next.id || !prev.myAccess) return next
  if (!next.myAccess) return { ...next, myAccess: prev.myAccess }
  // The same access as a new object would change the access scope and re-render every control under it.
  return sameMyAccess(prev.myAccess, next.myAccess) ? { ...next, myAccess: prev.myAccess } : next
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

export function ProjectProvider({ children }: { children: ReactNode }) {
  const [currentProject, setCurrentProjectState] = useState<ProjectSummary | null>(null)
  const [userId, setUserIdState] = useState<string | null>(null)
  const [isLoading, setIsLoading] = useState(true)
  const [projectLoadError, setProjectLoadError] = useState<ApiError | null>(null)
  const [userSwitchError, setUserSwitchError] = useState<ApiError | null>(null)
  const [accessNotice, setAccessNotice] = useState<AccessNotice | null>(null)
  const currentProjectRef = useRef<ProjectSummary | null>(null)
  // Every change of the held summary goes through here, so a write announced in the same tick as a
  // pick or a load compares against the summary just set, not the one a render behind.
  const commitProject = useCallback((next: ProjectSummary | null | ((prev: ProjectSummary | null) => ProjectSummary | null)) => {
    const value = typeof next === 'function' ? next(currentProjectRef.current) : next
    if (value === currentProjectRef.current) return
    currentProjectRef.current = value
    setCurrentProjectState(value)
  }, [])
  const checkAccessRef = useRef<(() => Promise<void>) | null>(null)
  // The saved-project read belongs to the view that started it. A pick (the URL may not change), a
  // clear, a switch of whom the person acts as, or a newer load supersedes it: an answer of an older
  // generation, in flight or late after a retry, changes nothing, and it stops retrying.
  const projectLoadGen = useRef(0)
  const loadAbortRef = useRef<AbortController | null>(null)
  const loadingIdRef = useRef<string | null>(null)
  // A navigation reads the row again only when the held summary is not a read of the whole row of
  // the project to show, that read is older than PROJECT_FRESH_MS, or a write announced or marked
  // since is not in it yet (its re-read got no answer, or it waits for the next navigation).
  const wholeRowIdRef = useRef<string | null>(null)
  const wholeRowAtRef = useRef(0)
  const staleRef = useRef(false)
  const holdWholeRow = useCallback((projectId: string) => {
    wholeRowIdRef.current = projectId
    wholeRowAtRef.current = Date.now()
  }, [])
  const userIdRef = useRef<string | null>(null)
  useEffect(() => { userIdRef.current = userId }, [userId])
  const supersedeProjectLoad = useCallback(() => {
    projectLoadGen.current += 1
    loadAbortRef.current?.abort()
    loadAbortRef.current = null
    loadingIdRef.current = null
    setProjectLoadError(null)
    setIsLoading(false)
  }, [])
  // Gates data loads until the server-side act-as cookie has been reconciled with
  // the restored (localStorage) impersonation selection, so an admin's first load
  // after a refresh never fetches with a stale/absent cookie (which would 404
  // under enforcement). Standard users are ready immediately.
  const [impersonationSynced, setImpersonationSynced] = useState(false)
  const searchParams = useSearchParams()
  const urlProjectId = searchParams.get('project')
  const router = useRouter()
  const pathname = usePathname()
  const queryClient = useContext(QueryClientContext)
  const { user: authUser, isLoading: authLoading, refresh: refreshSession } = useAuth()
  const loadReady = !authLoading && impersonationSynced
  const loadReadyRef = useRef(loadReady)
  useEffect(() => { loadReadyRef.current = loadReady }, [loadReady])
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

  /** Read the whole row of `projectId` and hold it; any load before it is superseded. */
  const loadProject = useCallback((projectId: string) => {
    const gen = ++projectLoadGen.current
    const current = () => projectLoadGen.current === gen
    loadAbortRef.current?.abort()
    const controller = new AbortController()
    loadAbortRef.current = controller
    loadingIdRef.current = projectId
    setProjectLoadError(null)
    readRetryingNoAnswer<ProjectRead>(`/api/projects/${projectId}`, { signal: controller.signal }, { keepTrying: current })
      .then(
        async ({ res, body }) => {
          if (!current()) return
          if (res.ok) {
            if (body) {
              // Applying it would roll back stealth, tool confirmation and the version the header saves with.
              if (olderThanHeld(currentProjectRef.current, body)) return
              commitProject(prev => keepAccess(prev, toProjectSummary(body)))
              holdWholeRow(body.id)
              staleRef.current = false
              localStorage.setItem(STORAGE_KEY_PROJECT, body.id)
            }
            return
          }
          // Only a 404 says the project is gone. An outage (500, 503) must not
          // wipe the saved selection, or every restart forgets the project.
          if (res.status === 404) localStorage.removeItem(STORAGE_KEY_PROJECT)
          else console.error((await readApiError(res, 'Could not load the saved project')).message)
        },
        err => {
          // A superseded read was aborted on purpose: nothing to report.
          if (!current()) return
          console.error(err)
          const failure = toApiError(err, 'Could not load the saved project')
          if (isNoAnswer(failure)) setProjectLoadError(failure)
        },
      )
      // Applying an answer that throws is a client bug, never "could not reach the server".
      .catch(console.error)
      .finally(() => {
        if (!current()) return
        loadingIdRef.current = null
        loadAbortRef.current = null
        setIsLoading(false)
      })
  }, [commitProject, holdWholeRow])

  // An unmount stops the read in flight and its retries.
  useEffect(() => () => {
    projectLoadGen.current += 1
    loadAbortRef.current?.abort()
    loadingIdRef.current = null
  }, [])

  /**
   * Read `projectId` unless the summary held is its whole row, read within PROJECT_FRESH_MS, with no
   * write announced or marked since. True when the summary held stands (nothing to wait for).
   */
  const readUnlessFresh = useCallback((projectId: string): boolean => {
    if (loadingIdRef.current === projectId) return false
    const held = currentProjectRef.current?.id === projectId && wholeRowIdRef.current === projectId
    if (held && !staleRef.current && Date.now() - wholeRowAtRef.current < PROJECT_FRESH_MS) return true
    loadProject(projectId)
    return false
  }, [loadProject])

  // The project the URL names, else the saved one, once impersonation is reconciled. It runs on every
  // navigation but reads only when the summary held is not fresh (readUnlessFresh): a click between
  // pages no longer reads the row again.
  useEffect(() => {
    if (!loadReady) return
    const projectIdToLoad = urlProjectId || localStorage.getItem(STORAGE_KEY_PROJECT)
    if (!projectIdToLoad) {
      // eslint-disable-next-line react-hooks/set-state-in-effect -- nothing to read: the load ends here
      setProjectLoadError(null)
      setIsLoading(false)
      return
    }
    if (readUnlessFresh(projectIdToLoad)) setIsLoading(false)
  }, [loadReady, urlProjectId, searchParams, pathname, readUnlessFresh])

  // Back to the tab after a while: the summary is read again when it is older than PROJECT_FRESH_MS
  // (another tab, MCP or a collaborator may have written the row meanwhile).
  const urlProjectIdRef = useRef(urlProjectId)
  useEffect(() => { urlProjectIdRef.current = urlProjectId }, [urlProjectId])
  useEffect(() => {
    const onVisibility = () => {
      if (document.visibilityState !== 'visible' || !loadReadyRef.current) return
      const projectId = urlProjectIdRef.current || localStorage.getItem(STORAGE_KEY_PROJECT)
      if (projectId) readUnlessFresh(projectId)
    }
    document.addEventListener('visibilitychange', onVisibility)
    return () => document.removeEventListener('visibilitychange', onVisibility)
  }, [readUnlessFresh])

  // A write in this tab that changed project rows on the server without announcing the row
  // (lib/projectStale.ts): the next navigation reads the summary again, or now when the writer named
  // the project held.
  useEffect(() => onProjectsStale((projectId) => {
    const held = currentProjectRef.current
    if (!held || (projectId && projectId !== held.id)) return
    staleRef.current = true
    const otherInFlight = loadingIdRef.current !== null && loadingIdRef.current !== held.id
    if (projectId && loadReadyRef.current && !otherInFlight) loadProject(held.id)
  }), [loadProject])

  // A write of the held project announced elsewhere in this tab (a settings autosave, an upload, an
  // RoE apply): the summary takes the row the writer answered with, or reads it again.
  const heldProjectId = currentProject?.id ?? null
  useEffect(() => {
    if (!heldProjectId) return
    return onProjectWrite(heldProjectId, (version, row) => {
      const held = currentProjectRef.current
      if (!held || held.id !== heldProjectId || !isNewerVersion(version, held.updatedAt)) return
      if (row) {
        commitProject(prev => (prev?.id === heldProjectId
          ? keepAccess(prev, toProjectSummary({ ...row, id: heldProjectId } as ProjectRead))
          : prev))
        holdWholeRow(heldProjectId)
        return
      }
      staleRef.current = true
      // A read of this project already in flight may have been answered before this write: start
      // again. A read of another one is the project the URL moved on to: it replaces this summary, and
      // aborting it would keep this project on screen while the page shows the other.
      const otherInFlight = loadingIdRef.current !== null && loadingIdRef.current !== heldProjectId
      if (loadReadyRef.current && !otherInFlight) loadProject(heldProjectId)
    })
  }, [heldProjectId, commitProject, loadProject, holdWholeRow])

  const setCurrentProject = useCallback((project: ProjectSummary | null) => {
    supersedeProjectLoad()
    // A summary of the same project derived from a stale one is still stale.
    if (!project || project.id !== currentProjectRef.current?.id) staleRef.current = false
    commitProject(prev => (project ? keepAccess(prev, project) : null))
    if (project) {
      localStorage.setItem(STORAGE_KEY_PROJECT, project.id)
      syncProjectParam(project.id)
      // A list row (the header's dropdown, the projects page) is read whole now, wherever the pick
      // was made: the URL of a page outside PROJECT_URL_PAGES does not change, so nothing else would.
      if (isWholeRow(project)) {
        holdWholeRow(project.id)
      } else {
        wholeRowIdRef.current = null
        if (loadReadyRef.current) loadProject(project.id)
      }
    } else {
      wholeRowIdRef.current = null
      localStorage.removeItem(STORAGE_KEY_PROJECT)
      syncProjectParam(null)
    }
  }, [supersedeProjectLoad, commitProject, loadProject, holdWholeRow])

  // The stale-access poll (step 4.11, SH-11): only while the open project's read carried `myAccess`,
  // which it does only with RBAC_SHARING_ENABLED on (DV-30: with it off nothing is asked).
  const pollProjectId = currentProject?.myAccess ? currentProject.id : null
  // Read through refs so a navigation does not restart the poll's timer, nor change the callbacks
  // the context hands out.
  const navigationRef = useRef({ pathname, router })
  useEffect(() => { navigationRef.current = { pathname, router } }, [pathname, router])

  const applyAccessAnswer = useCallback((projectId: string, answer: AccessAnswer) => {
    const open = currentProjectRef.current
    if (!open || open.id !== projectId) return
    if (answer.kind === 'access') {
      if (sameMyAccess(open.myAccess, answer.myAccess)) return
      commitProject(p => (p && p.id === projectId ? { ...p, myAccess: answer.myAccess } : p))
      setAccessNotice({ kind: 'changed', projectName: open.name, myAccess: answer.myAccess })
    } else if (answer.kind === 'ownerView') {
      commitProject(p => (p && p.id === projectId ? withoutAccess(p) : p))
    } else if (answer.kind === 'gone') {
      commitProject(p => (p && p.id === projectId ? null : p))
      if (localStorage.getItem(STORAGE_KEY_PROJECT) === projectId) localStorage.removeItem(STORAGE_KEY_PROJECT)
      setAccessNotice({ kind: 'ended', projectName: open.name })
      const nav = navigationRef.current
      if (nav.pathname !== '/projects') nav.router.replace('/projects')
    }
  }, [commitProject])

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
      queryClient?.getMutationCache().clear()
      void queryClient?.resetQueries()
      navigationRef.current.router.refresh()
    } catch (e) {
      // The switch itself is made: a view that failed to refresh must not read as a refused switch.
      console.error('refresh after the act-as switch failed', e)
    }
  }, [refreshSession, queryClient])

  /** Permissions off: the summary held was read as the previous account; the next navigation reads it again. */
  const projectReadAsOtherAccount = useCallback(() => {
    supersedeProjectLoad()
    if (currentProjectRef.current) staleRef.current = true
  }, [supersedeProjectLoad])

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
    setUserIdState(other ?? authUser.id)
    // The previous account's project is not the new one's.
    supersedeProjectLoad()
    commitProject(null)
    wholeRowIdRef.current = null
    staleRef.current = false
    localStorage.removeItem(STORAGE_KEY_PROJECT)
    // The banner, the switcher and what may be used follow the cookie (/api/auth/me answers it).
    await afterIdentitySwitch()
    return null
  }, [authUser, supersedeProjectLoad, commitProject, afterIdentitySwitch])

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
      if (switched) projectReadAsOtherAccount()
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
      if (switched) projectReadAsOtherAccount()
      setUserIdState(effective)
      // What may be used follows the act-as cookie just set or cleared (/api/auth/me answers it).
      void (switched ? afterIdentitySwitch() : refreshSession?.())
    }
    return refusal
  }, [canSwitchUser, authUser, refreshSession, serverOwned, identityOn, switchOnServer, projectReadAsOtherAccount, afterIdentitySwitch])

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
