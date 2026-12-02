'use client'

import { useCallback, useMemo } from 'react'
import { usePathname, useSearchParams } from 'next/navigation'
import { applyPatch, insightsHref, parseInsightsUrl, type InsightsState, type StatePatch } from '../insightsUrl'

/**
 * Insights' state in the address bar. A view change pushes history (Back
 * returns to the previous view); a filter keystroke replaces it.
 *
 * The address is written through `window.history`, which Next (14.1+) syncs into
 * `useSearchParams` with no server request; `router.push/replace` would fetch an
 * RSC payload per tab click and per filter. Next applies the change in a
 * transition, so a text box bound to the URL must keep its own draft
 * (useUrlTextDraft). The patch applies to the address as it is now, so two
 * writes before the first one renders both land.
 */
export function useInsightsUrl(): [InsightsState, (patch: StatePatch, opts?: { replace?: boolean }) => void, string] {
  const params = useSearchParams()
  const base = usePathname() || '/insights'
  const state = useMemo(() => parseInsightsUrl(new URLSearchParams(params?.toString() ?? '')), [params])
  const set = useCallback((patch: StatePatch, opts: { replace?: boolean } = {}) => {
    const now = parseInsightsUrl(new URLSearchParams(window.location.search))
    const href = insightsHref(base, applyPatch(now, patch))
    if (opts.replace) window.history.replaceState(null, '', href)
    else window.history.pushState(null, '', href)
  }, [base])
  return [state, set, base]
}
