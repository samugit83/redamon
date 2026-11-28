/**
 * A project's white-box source settings in a project export (Project Settings > Source Code):
 * where the code comes from (a workspace folder or a GitHub repository at a ref), the excludes and
 * the label, never the code. No snapshot, file, brief, index or GitHub token is exported: the code
 * stays on the instance that fetched it, and the importer takes a fresh snapshot when they want one.
 *
 * The import re-validates the settings with the attach route's own parser (`parseSource`), so a
 * hand-edited archive cannot store a path outside the workspace or a malformed repository, and
 * creates the row with no current snapshot: nothing is fetched, and no session can bind code until
 * a person attaches (Refresh) from the Source Code tab. Neither direction starts a snapshot job,
 * whether or not WHITE_BOX_ENABLED is on.
 */
import prisma from '@/lib/prisma'
import { parseSource } from '@/lib/sourceCode/server'

export const CODE_SOURCE_BUNDLE_PATH = 'source-code/source.json'

export const CODE_SOURCE_EXPORT_NOTE =
  'Source code settings only: the code, its snapshots and briefs never leave the instance.'

export interface ExportedCodeSource {
  kind: string
  sourceRef: Record<string, unknown>
  excludes: string[]
  label: string
}

export async function exportCodeSource(projectId: string): Promise<ExportedCodeSource | null> {
  const row = await prisma.projectCodeSource.findUnique({
    where: { projectId },
    select: { kind: true, sourceRef: true, excludes: true, label: true },
  })
  if (!row) return null
  const sourceRef = row.sourceRef && typeof row.sourceRef === 'object' && !Array.isArray(row.sourceRef)
    ? row.sourceRef as Record<string, unknown> : {}
  const excludes = Array.isArray(row.excludes) ? row.excludes.filter((e): e is string => typeof e === 'string') : []
  return { kind: row.kind, sourceRef, excludes, label: row.label }
}

/** The attach parser's body for a stored source: the same fields a person types in the tab. */
function asAttachBody(raw: unknown): Record<string, unknown> | null {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null
  const r = raw as Record<string, unknown>
  const ref = r.sourceRef && typeof r.sourceRef === 'object' && !Array.isArray(r.sourceRef)
    ? r.sourceRef as Record<string, unknown> : {}
  return { kind: r.kind, excludes: r.excludes, path: ref.path, owner: ref.owner, repo: ref.repo, ref: ref.ref, subpath: ref.subpath }
}

/**
 * Store the archive's source settings on the imported project, or say why not. `actorId` is the
 * importer, recorded as the row's last editor.
 */
export async function importCodeSource(
  projectId: string, raw: unknown, actorId: string,
): Promise<{ imported: true } | { imported: false; reason: string }> {
  const body = asAttachBody(raw)
  if (!body) return { imported: false, reason: 'not an object' }
  const source = parseSource(body)
  if ('error' in source) return { imported: false, reason: source.error }
  await prisma.projectCodeSource.create({
    data: {
      projectId, kind: source.kind, sourceRef: source.sourceRef as object, excludes: source.excludes,
      label: source.label, currentSnapshotId: null, updatedById: actorId,
    },
  })
  return { imported: true }
}
