import { CORE_PLUGINS } from '@/lib/corePlugins/index.generated'
import { pluginAccessFor } from '@/lib/plugins/accessRules'
import prisma from '@/lib/prisma'
import { requireScope } from '../mcpAuth'
import { McpToolError } from './errors'
import { ownerCapabilities } from './scopePermissions'
import { enforceRate, type McpContext } from './tools'

/** What any person who may open the Plugins page sees of an installed plugin, and nothing of its access, its source or its state. */
export interface InstalledPluginRow {
  id: string
  displayName: string
  version: string
  runtime: 'core' | 'sandboxed'
  access: 'public' | 'private'
}

const accessOf = (row: { access: string } | undefined): InstalledPluginRow['access'] => (row?.access === 'private' ? 'private' : 'public')

export async function listPlugins(ctx: McpContext): Promise<{ plugins: InstalledPluginRow[] }> {
  requireScope(ctx.token, 'recon:read')
  enforceRate(ctx, 'read')
  const { userId } = ctx.token
  // The page's own permission, which no token scope stands for.
  if (!(await ownerCapabilities(userId)).has('plugins:use')) {
    throw new McpToolError('The owner of this token may not use plugins.', 'forbidden')
  }
  const [core, sandboxed, allowed] = await Promise.all([
    prisma.corePluginInstall.findMany({ select: { pluginId: true, access: true } }),
    prisma.pluginInstall.findMany({
      where: { status: { not: 'available' }, activeVersion: { not: null } },
      select: { pluginId: true, activeVersion: true, access: true, manifest: true },
    }),
    pluginAccessFor(userId),
  ])
  const plugins: InstalledPluginRow[] = [
    ...CORE_PLUGINS.map(({ id, displayName, version }) => (
      { id, displayName, version, runtime: 'core' as const, access: accessOf(core.find((r) => r.pluginId === id)) })),
    ...sandboxed.filter((r) => allowed.allows(r.pluginId)).map((r) => ({
      id: r.pluginId, displayName: (r.manifest as { displayName?: string } | null)?.displayName ?? r.pluginId,
      version: r.activeVersion!, runtime: 'sandboxed' as const, access: accessOf(r),
    })),
  ]
  return { plugins: plugins.sort((a, b) => a.displayName.localeCompare(b.displayName)) }
}
