/**
 * The core's side of coreHooks/features.ts, and the one place that decides whether a feature of a
 * Core plugin may start new work: Python asks through core_hooks/features.py. Server only.
 *
 * Yes only when an installed plugin declares the feature, every service runs the same copy of that
 * plugin, and its access allows new work. After a partial rebuild the services differ, and the
 * answer stays no until they agree. What can't be read counts as a difference.
 */
import { agentFetch } from '@/lib/agentFetch'
import { orchestratorFetch } from '@/lib/orchestrator'
import { safeErrorCode } from '@/lib/routeErrors'
import { accessAllowsNewWork } from './accessCondition'
import type { CoreRecord } from './entries'
import { CORE_PLUGIN_REGISTRY } from './runtime'
import { CORE_RECORD } from './server.generated'
import { CORE_PLUGIN_SERVER_REGISTRY } from './serverRuntime'

/** A name in the `features` of core-plugin.json (`name` in schemas/fields.ts). */
export const FEATURE_NAME = /^[a-z][a-z0-9_]{1,39}$/

const STATUS_TTL_MS = 30_000
const STATUS_TIMEOUT_MS = 5_000

const SERVICES = ['agent', 'orchestrator'] as const
type Service = (typeof SERVICES)[number]

interface Sources {
  record: CoreRecord | null
  /** The plugins whose webapp part was refused when this webapp started. */
  refusedHere: readonly string[]
  /** A service's answer to GET /core-hooks/status. */
  report: (service: Service) => Promise<unknown>
  access: typeof accessAllowsNewWork
}

const isObject = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v)

async function readReport(service: Service): Promise<unknown> {
  const response = service === 'agent'
    ? await agentFetch('/core-hooks/status', { cache: 'no-store' }, { timeoutMs: STATUS_TIMEOUT_MS })
    : await orchestratorFetch(
        `${process.env.RECON_ORCHESTRATOR_URL || 'http://localhost:8010'}/core-hooks/status`,
        { cache: 'no-store' }, { timeoutMs: STATUS_TIMEOUT_MS })
  if (!response.ok) throw new Error(`HTTP ${response.status}`)
  return response.json()
}

const REAL: Sources = {
  record: CORE_RECORD,
  refusedHere: [...CORE_PLUGIN_REGISTRY.refused, ...CORE_PLUGIN_SERVER_REGISTRY.refused].map((r) => r.id),
  report: readReport,
  access: accessAllowsNewWork,
}
let sources = REAL
const cache = new Map<Service, { until: number; report: Promise<unknown> }>()

export function setCoreFeatureSourcesForTests(override: Partial<Sources> | null): void {
  if (process.env.NODE_ENV !== 'test') throw new Error('only for tests')
  sources = override ? { ...REAL, ...override } : REAL
  cache.clear()
}

/** The last answer for 30 seconds, null for a failed read: a service that is down is not asked at every call. */
function report(service: Service): Promise<unknown> {
  const now = Date.now()
  const known = cache.get(service)
  if (known && now < known.until) return known.report
  const fresh = sources.report(service).catch((error: unknown) => {
    console.warn(`[core-plugins] the ${service}'s Core plugins could not be read: ${safeErrorCode(error)}`)
    return null
  })
  cache.set(service, { until: now + STATUS_TTL_MS, report: fresh })
  return fresh
}

function runs(answer: unknown, recordSha256: string, id: string, archiveSha256: string): boolean {
  return isObject(answer) && answer.recordSha256 === recordSha256
    && isObject(answer.plugins) && Object.hasOwn(answer.plugins, id) && answer.plugins[id] === archiveSha256
}

export async function featureAvailable(feature: string): Promise<boolean> {
  const { record, refusedHere, access } = sources
  const plugins = record?.plugins.filter((p) => p.features.includes(feature) && !refusedHere.includes(p.id)) ?? []
  if (!record || plugins.length === 0) return false
  try {
    const [agent, orchestrator] = await Promise.all(SERVICES.map(report))
    // The orchestrator's own copy is mounted; recon's is in its image, known by the image's label.
    if (!isObject(orchestrator) || orchestrator.reconImageRecord !== record.sha256) return false
    for (const plugin of plugins) {
      const same = [agent, orchestrator].every((r) => runs(r, record.sha256, plugin.id, plugin.archiveSha256))
      if (same && (await access(plugin))) return true
    }
  } catch (error) {
    console.warn(`[core-plugins] could not tell whether ${feature} is available: ${safeErrorCode(error)}`)
  }
  return false
}
