'use client'

import { useMemo, useState } from 'react'
import { useSearchParams } from 'next/navigation'

/**
 * Writes a console page's filters into the address with no navigation. Next (14.1+) syncs
 * `history.replaceState` into `useSearchParams`; `router.replace` would be an RSC request on
 * this force-dynamic tree for a change the page already holds.
 */
export function replaceFilters(path: string, query: string): void {
  window.history.replaceState(null, '', query ? `${path}?${query}` : path)
}

/**
 * The filters the address names, read on every render. Next keeps a page mounted across a
 * change of its search params, so a copy taken once would keep showing the old filters after
 * a link to the same page with other ones (the section's nav item, Back).
 */
export function useAddressFilters<F>(read: (params: URLSearchParams) => F): F {
  const params = useSearchParams()
  const search = params?.toString() ?? ''
  // `read` is a module-level parser on every page that calls this.
  // eslint-disable-next-line react-hooks/exhaustive-deps
  return useMemo(() => read(new URLSearchParams(search)), [search])
}

/**
 * A filter form's draft: the person's own input until what the address names changes (`key`),
 * which replaces it: a submitted search, Clear filters, a link with other filters.
 */
export function useAddressDraft<T>(value: T, key: string): [T, (next: T) => void] {
  const [draft, setDraft] = useState(value)
  const [seen, setSeen] = useState(key)
  if (seen !== key) {
    setSeen(key)
    setDraft(value)
  }
  return [draft, setDraft]
}
