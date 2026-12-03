import { readFile } from 'fs/promises'
import { join } from 'path'
import { filterChangelog, parseChangelog, type ChangelogEntry } from '@/lib/parseChangelog'
import { isNewerVersion } from '@/lib/semver'

const GITHUB_RAW_BASE = 'https://raw.githubusercontent.com/samugit83/redamon/master'
const FETCH_TIMEOUT_MS = 5000

/**
 * How long one upstream answer serves every caller. The route is public, so without this any
 * client could make the server download and parse the whole CHANGELOG.md (~850 KB) per request.
 */
export const ANSWER_TTL_MS = 60 * 60_000

/**
 * How long a failed upstream fetch is remembered. Short so a network blip clears soon, but long
 * enough that an offline or air-gapped host does not hold every caller for the full timeout.
 */
export const FAILURE_TTL_MS = 5 * 60_000

export interface VersionCheckAnswer {
  current_version: string
  latest_version: string | null
  changelog: ChangelogEntry[]
}

/** Keyed on the local version: an answer is only true for the release that asked. */
let cached: { version: string; answer: VersionCheckAnswer; expiresAt: number } | null = null
const inflight = new Map<string, Promise<VersionCheckAnswer>>()

async function readLocalVersion(): Promise<string> {
  for (const path of [join(process.cwd(), 'VERSION'), join(process.cwd(), '..', 'VERSION')]) {
    try {
      return (await readFile(path, 'utf-8')).trim()
    } catch { /* try next */ }
  }
  return '0.0.0'
}

async function fetchGitHub(path: string): Promise<string | null> {
  const controller = new AbortController()
  // Covers the body too: every caller of the check waits on this read, and a body that stalls after
  // its headers would otherwise hold them all.
  const timer = setTimeout(() => controller.abort(), FETCH_TIMEOUT_MS)
  try {
    const res = await fetch(`${GITHUB_RAW_BASE}/${path}`, {
      signal: controller.signal,
      cache: 'no-store',
    })
    if (!res.ok) return null
    return await res.text()
  } catch {
    return null
  } finally {
    clearTimeout(timer)
  }
}

/** Never throws: every failure is an answer without what it could not get, kept for FAILURE_TTL_MS. */
async function checkUpstream(current: string): Promise<{ answer: VersionCheckAnswer; ttl: number }> {
  const versionRaw = await fetchGitHub('VERSION')
  const latest = versionRaw ? versionRaw.trim() : null
  const answer = (changelog: ChangelogEntry[]): VersionCheckAnswer =>
    ({ current_version: current, latest_version: latest, changelog })

  if (latest === null) return { answer: answer([]), ttl: FAILURE_TTL_MS }
  if (!isNewerVersion(current, latest)) return { answer: answer([]), ttl: ANSWER_TTL_MS }

  const changelogRaw = await fetchGitHub('CHANGELOG.md')
  if (changelogRaw === null) return { answer: answer([]), ttl: FAILURE_TTL_MS }
  try {
    return { answer: answer(filterChangelog(parseChangelog(changelogRaw), current)), ttl: ANSWER_TTL_MS }
  } catch {
    return { answer: answer([]), ttl: FAILURE_TTL_MS }
  }
}

/** The answer for this release: from the cache, from the check already running, or from a new one. */
export async function versionCheck(): Promise<VersionCheckAnswer> {
  const current = await readLocalVersion()
  if (cached && cached.version === current && Date.now() < cached.expiresAt) return cached.answer

  let pending = inflight.get(current)
  if (!pending) {
    pending = checkUpstream(current)
      .then(({ answer, ttl }) => {
        cached = { version: current, answer, expiresAt: Date.now() + ttl }
        return answer
      })
      .finally(() => inflight.delete(current))
    inflight.set(current, pending)
  }
  return pending
}
