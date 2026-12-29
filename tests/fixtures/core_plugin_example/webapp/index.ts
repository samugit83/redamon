import type { WebappHooks } from '@/lib/coreHooks/webapp'

export default function register(hooks: WebappHooks): void {
  hooks.addSlotEntry({
    slot: 'graph.tabs',
    id: 'example-core-plugin:example-tab',
    label: 'Example tab',
    load: () => import('./ExampleTab'),
    docsPage: 'Example-Feature',
  })
  hooks.addSlotEntry({
    slot: 'project.settings.sections',
    id: 'example-core-plugin:example-section',
    label: 'Example section',
    load: () => import('./ExampleSection'),
  })
  hooks.addAgentTool({
    name: 'example_echo',
    phases: ['informational', 'exploitation', 'post_exploitation'],
    dangerous: false,
  })
}
