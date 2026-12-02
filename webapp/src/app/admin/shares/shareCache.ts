'use client'

import type { QueryClient } from '@tanstack/react-query'
import type { AdminProjectRow } from '@/lib/authz/adminProjects'
import type { AdminShareRow, SharesOverview } from '@/lib/authz/adminShares'
import { adminKeys, editRows } from '../consoleList'

const sameShare = (a: AdminShareRow, b: AdminShareRow) => a.project.id === b.project.id && a.collaborator.id === b.collaborator.id

/**
 * A revoked share leaves every cached list that holds it (the Shares section, a project's open
 * share list) and its project's share count drops, in place: every page "Load more" reached stays.
 * The count is of live shares, so an expired one leaves it as it was.
 */
export function dropShare(client: QueryClient, share: AdminShareRow): void {
  editRows<AdminShareRow>(client, adminKeys.shares(), 'shares', (rows) => rows.filter((s) => !sameShare(s, share)))
  client.setQueryData<SharesOverview>(adminKeys.projectShares(share.project.id), (view) => view && {
    ...view,
    shares: view.shares.filter((s) => !sameShare(s, share)),
    total: Math.max(0, view.total - 1),
  })
  if (share.expired) return
  editRows<AdminProjectRow>(client, adminKeys.projects(), 'projects', (rows) => rows.map((p) =>
    p.id === share.project.id && typeof p.collaborators === 'number' ? { ...p, collaborators: Math.max(0, p.collaborators - 1) } : p))
}

/** A deleted project leaves the projects lists, and its shares go with it. */
export function dropProject(client: QueryClient, projectId: string): void {
  editRows<AdminProjectRow>(client, adminKeys.projects(), 'projects', (rows) => rows.filter((p) => p.id !== projectId))
  editRows<AdminShareRow>(client, adminKeys.shares(), 'shares', (rows) => rows.filter((s) => s.project.id !== projectId))
  client.removeQueries({ queryKey: adminKeys.projectShares(projectId) })
}
