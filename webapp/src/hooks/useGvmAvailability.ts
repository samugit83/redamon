'use client'

import { useQuery } from '@tanstack/react-query'
import { readApiError, toApiError } from '@/lib/apiError'
import { queryClass, staticKeys } from '@/lib/queryKeys'
import { describeGvmAvailability, GVM_NOT_INSTALLED, type GvmAvailability } from '@/components/scans/scanErrors'

const UNKNOWN = 'GVM availability unknown'
// Optimistic while it loads, as before: the button does not flash disabled on every mount.
const ASSUMED: GvmAvailability = { available: true, reason: '' }

/** The orchestrator answered without knowing; the message is the tooltip describeGvmAvailability wrote. */
class GvmUnknown extends Error {}

/**
 * GET /api/gvm/available. An installed or absent GVM is an answer for the session; an orchestrator
 * that could not tell (or no answer at all) throws, so the next reader asks again instead of a
 * guess being kept.
 */
async function readGvmAvailability(signal: AbortSignal): Promise<GvmAvailability> {
  let res: Response
  try {
    res = await fetch('/api/gvm/available', { signal })
  } catch (err) {
    throw toApiError(err, UNKNOWN)
  }
  if (!res.ok) throw await readApiError(res, UNKNOWN)
  const described = describeGvmAvailability(await res.json().catch(() => null))
  if (described.available || described.reason === GVM_NOT_INSTALLED) return described
  throw new GvmUnknown(described.reason)
}

/**
 * Whether the optional GVM stack is installed (./redamon.sh install --gvm), with the disabled
 * button's tooltip. It changes only with a reinstall and a restart, so it is read once per session
 * (Static) and shared by the graph toolbar and the project form's scan cluster.
 */
export function useGvmAvailability(enabled: boolean): GvmAvailability {
  const read = useQuery({
    queryKey: staticKeys.gvmAvailable(),
    queryFn: ({ signal }) => readGvmAvailability(signal),
    enabled,
    ...queryClass.static,
  })
  if (read.data) return read.data
  if (read.isError) {
    return { available: false, reason: read.error instanceof GvmUnknown ? read.error.message : toApiError(read.error, UNKNOWN).message }
  }
  return ASSUMED
}
