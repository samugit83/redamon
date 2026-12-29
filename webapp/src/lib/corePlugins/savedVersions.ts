import { MUTED_LABEL } from '@/lib/graphMute'
import prisma from '@/lib/prisma'
import { deserializeSnapshot, functionalLabel, serializeSnapshot, withSnapshotSlot, type SnapshotPayload } from '@/lib/scanSnapshot'

/**
 * The same graph without a plugin's labels, or null when it has none. As in the live graph, a node
 * that is also somebody else's only loses the plugin's.
 */
export function withoutLabels(saved: SnapshotPayload, labels: ReadonlySet<string>): SnapshotPayload | null {
  if (!saved.nodes.some((n) => n.labels.some((l) => labels.has(l)))) return null
  const nodes = saved.nodes
    .map((n) => ({ ...n, labels: n.labels.filter((l) => !labels.has(l)) }))
    .filter((n) => n.labels.some((l) => l !== MUTED_LABEL))
  const kept = new Set(nodes.map((n) => n._exportId))
  return {
    nodes,
    relationships: saved.relationships.filter((r) => kept.has(r.startExportId) && kept.has(r.endExportId)),
    ...(saved.referenceLinks ? { referenceLinks: saved.referenceLinks.filter((l) => kept.has((l.startExportId ?? l.endExportId)!)) } : {}),
  }
}

/**
 * Takes a plugin's nodes out of every saved scan version, which would otherwise bring them back when
 * it is activated. Returns how many versions had some. One at a time: a version can be large.
 */
export async function forgetInSavedVersions(labels: readonly string[]): Promise<number> {
  if (labels.length === 0) return 0
  const owned = new Set(labels)
  const versions = await prisma.scanVersion.findMany({ where: { snapshot: { not: null } }, select: { id: true } })
  let changed = 0
  for (const { id } of versions) {
    await withSnapshotSlot(async () => {
      const row = await prisma.scanVersion.findUnique({ where: { id }, select: { snapshot: true } })
      const rest = row?.snapshot ? withoutLabels(deserializeSnapshot(row.snapshot), owned) : null
      if (!rest) return
      const summary: Record<string, number> = {}
      for (const { labels: of } of rest.nodes) summary[functionalLabel(of)] = (summary[functionalLabel(of)] ?? 0) + 1
      // updateMany: the version can have been deleted since.
      await prisma.scanVersion.updateMany({
        where: { id },
        data: { snapshot: new Uint8Array(serializeSnapshot(rest)), nodeCount: rest.nodes.length, linkCount: rest.relationships.length, summary },
      })
      changed++
    })
  }
  return changed
}
