import type { ServerHooks } from '@/lib/coreHooks/server'

export default function register(hooks: ServerHooks): void {
  hooks.addMcpTool({
    name: 'example_status',
    title: 'Example plugin status',
    description: 'Says that the example Core plugin is installed and which project it was asked about. It reads nothing.',
    scopes: ['recon:read'],
    level: 'R',
    effect: 'read',
    run: async (_args, { projectId }) => ({ installed: true, projectId }),
  })
}
