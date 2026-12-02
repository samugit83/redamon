'use client'

import { useState, useCallback } from 'react'
import { useQuery } from '@tanstack/react-query'
import { isNewerVersion } from '@/lib/semver'
import type { ChangelogEntry } from '@/lib/parseChangelog'

const DISMISSED_KEY = 'redamon-dismissed-version'

/**
 * One answer for every mount (the footer, the update modal, the login and settings pages), kept
 * for the hour the server caches it upstream: a page load asks once, a navigation not at all.
 */
const VERSION_CHECK_KEY = ['version-check'] as const
const VERSION_CHECK_TTL_MS = 60 * 60_000

interface VersionCheckResult {
  current_version: string
  latest_version: string | null
  changelog: ChangelogEntry[]
}

interface VersionCheckState {
  currentVersion: string
  latestVersion: string | null
  changelog: ChangelogEntry[]
  updateAvailable: boolean
  isDismissed: boolean
  loading: boolean
  dismissUpdate: () => void
}

async function fetchVersionCheck(): Promise<VersionCheckResult> {
  const res = await fetch('/api/version/check')
  if (!res.ok) throw new Error(`version check answered HTTP ${res.status}`)
  return res.json()
}

export function useVersionCheck(): VersionCheckState {
  // A failure shows nothing: the version check has no error UI.
  const { data, isFetching } = useQuery({
    queryKey: VERSION_CHECK_KEY,
    queryFn: fetchVersionCheck,
    staleTime: VERSION_CHECK_TTL_MS,
    gcTime: VERSION_CHECK_TTL_MS,
    retry: false,
  })
  const answer = data?.current_version ? data : null
  const currentVersion = answer?.current_version ?? '0.0.0'
  const latestVersion = answer?.latest_version ?? null
  const changelog = answer?.changelog ?? []

  const [dismissedVersion, setDismissedVersion] = useState<string | null>(() => {
    if (typeof window !== 'undefined') {
      return localStorage.getItem(DISMISSED_KEY)
    }
    return null
  })

  const updateAvailable = latestVersion !== null && isNewerVersion(currentVersion, latestVersion)
  const isDismissed = latestVersion !== null && dismissedVersion === latestVersion

  const dismissUpdate = useCallback(() => {
    if (latestVersion && typeof window !== 'undefined') {
      localStorage.setItem(DISMISSED_KEY, latestVersion)
      setDismissedVersion(latestVersion)
    }
  }, [latestVersion])

  return {
    currentVersion,
    latestVersion,
    changelog,
    updateAvailable,
    isDismissed,
    loading: isFetching,
    dismissUpdate,
  }
}
