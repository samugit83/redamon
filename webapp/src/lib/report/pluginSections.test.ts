/**
 * Core plugins' report sections: in the table of contents and before the recommendations; one
 * with nothing to say is left out, and one that fails says so in the report.
 *
 * @vitest-environment node
 */
import { afterEach, expect, test, vi } from 'vitest'

const h = vi.hoisted(() => ({ render: vi.fn() }))
vi.mock('@/lib/prisma', () => ({ default: {} }))
vi.mock('@/lib/corePlugins/index.generated', () => ({
  CORE_PLUGINS: [{ id: 'demo', version: '1.0.0', displayName: 'Demo' }], CORE_PLUGIN_ENTRIES: [],
}))
vi.mock('@/lib/corePlugins/server.generated', () => ({
  CORE_RECORD: null,
  CORE_PLUGIN_SERVER_ENTRIES: [{
    id: 'demo',
    register: (hooks: import('@/lib/coreHooks/server').ServerHooks) => {
      hooks.addReportSection({ id: 'demo:first', title: 'Demo <first>', render: h.render })
      hooks.addReportSection({ id: 'demo:empty', title: 'Demo empty', render: async () => null })
    },
  }],
}))

import { renderPluginReportSections } from './pluginSections'

const project = { projectId: 'p1', userId: 'alice' }
afterEach(() => { vi.restoreAllMocks(); vi.useRealTimers() })

test('a section with nothing to say is left out', async () => {
  h.render.mockResolvedValue('<p>found</p>')
  expect(await renderPluginReportSections(project)).toEqual([{ id: 'demo:first', title: 'Demo <first>', html: '<p>found</p>' }])
  expect(h.render).toHaveBeenCalledWith(project)
})

test.each([
  ['that throws', () => Promise.reject(new Error('SECRET-MARKER'))],
  ['that gives no text', async () => undefined],
  ['that never answers', () => new Promise(() => {})],
])('a section %s stays, and says its results are missing', async (_case, render) => {
  vi.useFakeTimers()
  vi.spyOn(console, 'error').mockImplementation(() => {})
  h.render.mockImplementation(render)
  const rendered = renderPluginReportSections(project)
  await vi.advanceTimersByTimeAsync(30_000)
  const [section] = await rendered
  expect(section.html).toContain('missing from this report')
  expect(section.html).not.toContain('SECRET-MARKER')
})
