'use client'

import { useCallback, useMemo } from 'react'
import { usePathname, useRouter, useSearchParams } from 'next/navigation'
import { applyPatch, insightsHref, parseInsightsUrl, type InsightsState, type StatePatch } from '../insightsUrl'

/**
 * Insights' state in the address bar. A view change pushes history (Back
 * returns to the previous view); a filter keystroke replaces it.
 */
export function useInsightsUrl(): [InsightsState, (patch: StatePatch, opts?: { replace?: boolean }) => void, string] {
  const params = useSearchParams()
  const router = useRouter()
  const base = usePathname() || '/insights'
  const state = useMemo(() => parseInsightsUrl(new URLSearchParams(params?.toString() ?? '')), [params])
  const set = useCallback((patch: StatePatch, opts: { replace?: boolean } = {}) => {
    const next = applyPatch(state, patch)
    const href = insightsHref(base, next)
    if (opts.replace) router.replace(href, { scroll: false })
    else router.push(href, { scroll: false })
  }, [state, base, router])
  return [state, set, base]
}
