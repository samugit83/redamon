/** The log groups of this instance: the core's ten, then those of the installed Core plugins. */
import { CORE_PLUGIN_REGISTRY } from '@/lib/corePlugins/runtime'
import { LOG_GROUPS, SCAN_LOG_GROUPS, type CoreLogGroup, type LogGroup } from './types'

const CORE_LABELS: Readonly<Record<CoreLogGroup, string>> = {
  recon: 'Recon',
  partial_recon: 'Partial recon',
  gvm: 'GVM',
  github_hunt: 'GitHub hunt',
  trufflehog: 'TruffleHog',
  supply_chain: 'Supply chain',
  ai_attack: 'AI attack',
  agent: 'Agent',
  triage: 'Triage',
  codefix: 'CodeFix',
}

const LABELS: ReadonlyMap<string, string> = new Map([
  ...LOG_GROUPS.map((g) => [g, CORE_LABELS[g]] as const),
  ...CORE_PLUGIN_REGISTRY.logGroups.map((g) => [g.group, g.label] as const),
])

/** In the order the tab lists them. */
export const ALL_LOG_GROUPS: readonly LogGroup[] = [...LABELS.keys()]

export function isLogGroup(value: unknown): value is LogGroup {
  return typeof value === 'string' && LABELS.has(value)
}

export function logGroupLabel(group: LogGroup): string {
  return LABELS.get(group) ?? group
}

/** Whether the orchestrator's archive writes the group, one container run per entry: every plugin's is. */
export function isScanLogGroup(group: LogGroup): boolean {
  return (SCAN_LOG_GROUPS as readonly string[]).includes(group) || !(LOG_GROUPS as readonly string[]).includes(group)
}
