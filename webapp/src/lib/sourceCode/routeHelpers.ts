/**
 * What the source-code routes share: the second permission a source kind needs, the person's own
 * GitHub token, and the project's agent model (named in the audit row: where the code will be sent).
 *
 * Server-side only.
 */
import { NextResponse } from 'next/server'
import prisma from '@/lib/prisma'
import { requireAlso, type PermissionContext } from '@/lib/authz/guards'
import { githubTokenForImport } from '@/lib/workspaceImport/githubToken'
import { isGithubRef, type ParsedSource } from './server'

/** workspace:read for a workspace folder, workspace:import for GitHub (asked after project:source_code). */
export function sourcePermissionRefusal(auth: PermissionContext, source: Pick<ParsedSource, 'kind'>): NextResponse | null {
  return requireAlso(auth, source.kind === 'github' ? 'workspace:import' : 'workspace:read')
}

/** The person's own GitHub token for a GitHub source; none under act-as (public repositories only). */
export async function githubTokenFor(auth: PermissionContext, source: Pick<ParsedSource, 'kind' | 'sourceRef'>): Promise<string> {
  if (source.kind !== 'github' || auth.actingAs || !isGithubRef(source.sourceRef)) return ''
  return githubTokenForImport(auth.effective.userId, `https://github.com/${source.sourceRef.owner}/${source.sourceRef.repo}`)
}

export async function projectModel(projectId: string): Promise<string> {
  const p = await prisma.project.findUnique({ where: { id: projectId }, select: { agentOpenaiModel: true } })
  return p?.agentOpenaiModel ?? ''
}

export const whiteBoxDisabled = () => NextResponse.json(
  { error: 'White-box mode is turned off on this deployment.', code: 'white_box_disabled' }, { status: 404 })
