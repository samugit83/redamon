/**
 * Test double for the address bar of the console pages: `useSearchParams` follows
 * `window.history.pushState/replaceState`, as Next (14.1+) does, so a page that writes its
 * filters through the history API is tested on what it reads back. Not imported by any page.
 *
 *   vi.mock('next/navigation', async () => ({
 *     ...(await import('../__testing__/addressBar')).addressBarNavigation(),
 *     useRouter: () => h.router,
 *   }))
 *   beforeEach(() => openAddress('/admin/users?status=active'))
 */
import { useMemo, useSyncExternalStore } from 'react'
import { vi } from 'vitest'

const listeners = new Set<() => void>()
let shown = ''

function subscribe(cb: () => void) {
  listeners.add(cb)
  return () => { listeners.delete(cb) }
}

function publish() {
  shown = window.location.search.replace(/^\?/, '')
  listeners.forEach((l) => l())
}

export function useAddressSearchParams(): URLSearchParams {
  const search = useSyncExternalStore(subscribe, () => shown, () => shown)
  return useMemo(() => new URLSearchParams(search), [search])
}

export function addressBarNavigation() {
  return {
    useSearchParams: useAddressSearchParams,
    usePathname: () => window.location.pathname,
  }
}

let spies: Array<{ mockRestore: () => void }> = []
let rawPush: History['pushState'] | null = null

/**
 * Puts `url` in the address and spies on the history API: each spied write updates the address
 * and what `useSearchParams` answers. Call it before rendering; each call drops the previous spies.
 */
export function openAddress(url: string) {
  spies.forEach((s) => s.mockRestore())
  const push = window.history.pushState.bind(window.history)
  const replace = window.history.replaceState.bind(window.history)
  rawPush = push
  replace(null, '', url)
  shown = window.location.search.replace(/^\?/, '')
  spies = [
    vi.spyOn(window.history, 'pushState').mockImplementation((data, unused, next) => { push(data, unused, next); publish() }),
    vi.spyOn(window.history, 'replaceState').mockImplementation((data, unused, next) => { replace(data, unused, next); publish() }),
  ]
}

/** The address changes by a navigation the page did not make (a nav link, Back): no spied write. */
export function navigateTo(url: string) {
  rawPush?.(null, '', url)
  publish()
}
