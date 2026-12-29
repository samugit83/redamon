import { z } from 'zod'
import { callPluginRoute, readPluginJob } from '@/lib/coreHooks/orchestrator'
import type { ServerHooks } from '@/lib/coreHooks/server'

const ID = 'example-core-plugin'

const escaped = (text: string) => text.replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`)

async function note(projectId: string): Promise<string | null> {
  const answer = await callPluginRoute(ID, 'GET', `/notes/${projectId}`)
  return answer.ok ? ((await answer.json()) as { text: string | null }).text : null
}

export default function register(hooks: ServerHooks): void {
  hooks.addMcpTool({
    name: 'example_status',
    title: 'Example plugin status',
    description: 'Says that the example Core plugin is installed, which project it was asked about and how its job is.',
    scopes: ['recon:read'],
    level: 'R',
    effect: 'read',
    run: async (_args, { projectId }) => {
      const job = await readPluginJob({ pluginId: ID, kind: 'example_job', projectId })
      return { installed: true, projectId, job: job.ok ? ((await job.json()) as { status: string }).status : 'unknown' }
    },
  })
  hooks.addMcpTool({
    name: 'example_write_note',
    title: 'Write the example note',
    description: 'Keeps a short text for the project, in the memory of the orchestrator, until the note is cleared.',
    scopes: ['recon:settings'],
    level: 'W',
    effect: 'write',
    input: { text: z.string().min(1).max(200).describe('The text to keep') },
    run: async ({ text }, { projectId, actorId }) => {
      const answer = await callPluginRoute(ID, 'PUT', `/notes/${projectId}`, { text })
      return { written: answer.ok, by: actorId }
    },
  })
  hooks.addMcpTool({
    name: 'example_clear_note',
    title: 'Clear the example note',
    description: 'Takes away the text that example_write_note kept for the project. The text cannot be brought back.',
    scopes: ['recon:settings'],
    level: 'W',
    effect: 'destructive',
    action: 'delete',
    run: async (_args, { projectId }) => ({ cleared: (await callPluginRoute(ID, 'POST', `/notes/${projectId}/clear`)).ok }),
  })
  hooks.addReportSection({
    id: 'example-core-plugin:example-note',
    title: 'Example note',
    render: async ({ projectId }) => {
      const text = await note(projectId)
      return text === null ? null : `<p>${escaped(text)}</p>`
    },
  })
}
