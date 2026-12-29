/**
 * An installed Core plugin's log group is one of the instance's: listed after the core's, named,
 * read and deleted by the same ids.
 *
 * @vitest-environment node
 */
import { expect, test, vi } from 'vitest'

vi.mock('@/lib/corePlugins/index.generated', () => ({
  CORE_PLUGINS: [{ id: 'demo', version: '1.0.0', displayName: 'Demo' }],
  CORE_PLUGIN_ENTRIES: [{
    id: 'demo',
    register: (hooks: import('@/lib/coreHooks/webapp').WebappHooks) => hooks.addLogGroup({ group: 'demo_scan', label: 'Demo scan' }),
  }],
}))

import { parseLogParam } from '@/app/graph/components/LogsView/logsDisplay'
import { ALL_LOG_GROUPS, isLogGroup, isScanLogGroup, logGroupLabel } from './groups'
import { parseLogId } from './ids'
import { LOG_GROUPS } from './types'

test('the plugin’s group comes after the core’s ten, with its label', () => {
  expect(ALL_LOG_GROUPS).toEqual([...LOG_GROUPS, 'demo_scan'])
  expect(logGroupLabel('demo_scan')).toBe('Demo scan')
  expect(logGroupLabel('ai_attack')).toBe('AI attack')
})

test('its entries have ids like any other, and a group no plugin has does not', () => {
  expect(parseLogId('demo_scan/run-1')).toEqual({ group: 'demo_scan', stem: 'run-1', id: 'demo_scan/run-1' })
  expect(parseLogParam('demo_scan/run-1')).toBe('demo_scan/run-1')
  expect(isLogGroup('gone_scan')).toBe(false)
  expect(parseLogId('gone_scan/run-1')).toBeNull()
})

test('the archive writes it, as it does the core’s scans and not the agent’s logs', () => {
  expect(ALL_LOG_GROUPS.filter((g) => !isScanLogGroup(g))).toEqual(['agent', 'triage', 'codefix'])
})
