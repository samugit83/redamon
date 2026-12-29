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
    slot: 'redZone.sections',
    id: 'example-core-plugin:example-table',
    label: 'Example table',
    load: () => import('./ExampleTable'),
  })
  hooks.addSlotEntry({
    slot: 'insights.sections',
    id: 'example-core-plugin:example-card',
    label: 'Example card',
    load: () => import('./ExampleCard'),
  })
  hooks.addSlotEntry({
    slot: 'project.settings.sections',
    id: 'example-core-plugin:example-section',
    label: 'Example section',
    load: () => import('./ExampleSection'),
  })
  // The other half of the orchestrator part's log group, and of the agent part's skill and tools.
  hooks.addLogGroup({ group: 'example_core_plugin', label: 'Example plugin' })
  hooks.addAttackSkill({
    id: 'example_skill',
    name: 'Example skill',
    description: 'Repeats what the person says. It reaches no target.',
    shortLabel: 'EXAMPLE',
  })
  hooks.addAgentTool({
    name: 'example_echo',
    phases: ['informational', 'exploitation', 'post_exploitation'],
    dangerous: false,
  })
  hooks.addAgentTool({ name: 'example_touch', phases: ['exploitation', 'post_exploitation'], dangerous: true })
}
