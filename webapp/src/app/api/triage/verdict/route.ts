import { NextRequest, NextResponse } from 'next/server'
import { requirePermission } from '@/lib/authz/guards'
import { triageCaller, triagePerson } from '@/lib/triage/routeCaller'
import { realActorUserId } from '@/lib/triageClient'
import { readJsonBody } from '@/lib/jsonBody'
import { writeAudit } from '@/lib/audit'
import {
  APP_VERDICT_STATUSES, FINDING_ID_RE, FINDING_LABELS, recordVerdict, type AppVerdictStatus,
} from '@/lib/triage/actions'
import { actionErrorResponse, parseFindingRef } from '@/lib/triage/http'

/**
 * POST /api/triage/verdict - a person's decision on a finding.
 *
 * Body: { projectId, nodeId, status, reason?, label?, duplicateOf?, duplicateOfLabel? }
 *
 * `confirmed` (Real) sets the finding's `real` factor to 100%; `likely_noise`
 * (False positive) moves it to the false-positive section; `duplicate` ("Same
 * as", on a finding of the RedAmon agent or the Injection Point Scan only) says it is the same as the recon
 * finding `duplicateOf`, which keeps its own rank, so it moves to Resolved and
 * out of the counts; `unreviewed` is a RESET that removes the decision, so the
 * finding is ranked from its rules and review again and is no longer protected
 * from prune or Mute Rules. The agent
 * rescores the finding in the same transaction, and the answer carries the new
 * row, so the board replaces it in place without a reload.
 */
export async function POST(request: NextRequest) {
  // A plain HTML form cannot send JSON, so a cross-site page cannot drive this.
  const parsed = await readJsonBody(request)
  if (parsed instanceof NextResponse) return parsed
  const { projectId, nodeId, status, reason, label, duplicateOf, duplicateOfLabel } = parsed.body as {
    projectId?: string; nodeId?: unknown; status?: string; reason?: unknown; label?: unknown
    duplicateOf?: unknown; duplicateOfLabel?: unknown
  }

  const auth = await requirePermission(request, 'triage:verdict', { projectId })
  if (auth instanceof NextResponse) return auth
  const caller = triageCaller(auth)
  const ref = parseFindingRef(nodeId, label)
  if (ref instanceof NextResponse) {
    // This route names the id `nodeId`; a bad label keeps its own message.
    if (typeof nodeId !== 'string' || !FINDING_ID_RE.test(nodeId)) {
      return NextResponse.json({ error: 'nodeId is required' }, { status: 400 })
    }
    return ref
  }
  if (typeof status !== 'string' || !(APP_VERDICT_STATUSES as readonly string[]).includes(status)) {
    return NextResponse.json(
      { error: `status must be one of ${APP_VERDICT_STATUSES.join(', ')}` },
      { status: 400 },
    )
  }
  const duplicate = status === 'duplicate'
  if (duplicate) {
    if (typeof duplicateOf !== 'string' || !FINDING_ID_RE.test(duplicateOf)) {
      return NextResponse.json({ error: 'duplicateOf is required with status duplicate' }, { status: 400 })
    }
    if (duplicateOfLabel !== undefined && duplicateOfLabel !== null && duplicateOfLabel !== '' &&
        (typeof duplicateOfLabel !== 'string' || !(FINDING_LABELS as readonly string[]).includes(duplicateOfLabel))) {
      return NextResponse.json(
        { error: `duplicateOfLabel must be one of ${FINDING_LABELS.join(', ')}` }, { status: 400 })
    }
  } else if (duplicateOf !== undefined || duplicateOfLabel !== undefined) {
    return NextResponse.json({ error: 'duplicateOf belongs to status duplicate only' }, { status: 400 })
  }
  const target = duplicate
    ? {
        duplicateOf: duplicateOf as string,
        ...(typeof duplicateOfLabel === 'string' && duplicateOfLabel ? { duplicateOfLabel } : {}),
      }
    : {}

  // The person the decision is attributed to; the owner stays the tenant. A collaborator's verdict
  // names them (`triage_verdict_by`), so it never trains the owner's detectors, which learn from the
  // owner's own decisions only. The owner's request is the one sent before step 5.2.
  const person = triagePerson(auth)
  try {
    const result = await recordVerdict(caller, {
      findingId: ref.findingId,
      label: ref.label,
      status: status as AppVerdictStatus,
      reason: typeof reason === 'string' ? reason.slice(0, 500) : '',
      channel: 'app',
      ...(person !== caller.userId ? { verdictBy: person } : {}),
      ...target,
    })
    void writeAudit({
      actorId: person,
      action: 'triage.verdict',
      targetType: 'finding',
      targetId: ref.findingId,
      after: {
        projectId: caller.projectId,
        findingId: ref.findingId,
        status,
        label: result.label,
        ...target,
        before: result.before,
        after: result.after,
        realActorUserId: await realActorUserId(),
      },
      source: 'ui',
    })
    return NextResponse.json({ updated: true, ...result })
  } catch (err) {
    return actionErrorResponse(err)
  }
}
