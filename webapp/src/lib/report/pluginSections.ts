/** The installed Core plugins' sections of one project's report. */
import type { PluginProject } from '@/lib/coreHooks/server'
import { CORE_PLUGIN_SERVER_REGISTRY } from '@/lib/corePlugins/serverRuntime'

export interface PluginReportSection {
  id: string
  title: string
  html: string
}

const RENDER_TIMEOUT_MS = 30_000

function withTimeout<T>(work: Promise<T>): Promise<T> {
  let timer: ReturnType<typeof setTimeout>
  const late = new Promise<never>((_, reject) => {
    timer = setTimeout(() => reject(new Error(`no answer in ${RENDER_TIMEOUT_MS / 1000} seconds`)), RENDER_TIMEOUT_MS)
  })
  return Promise.race([work, late]).finally(() => clearTimeout(timer))
}

/**
 * Every section that has something to say. One that fails stays in the report and says so: left
 * out, the report would read as if the plugin had found nothing.
 */
export async function renderPluginReportSections(project: PluginProject): Promise<PluginReportSection[]> {
  const sections = await Promise.all(CORE_PLUGIN_SERVER_REGISTRY.reportSections.map(async ({ id, title, render }) => {
    try {
      const html: unknown = await withTimeout(render(project))
      if (html !== null && typeof html !== 'string') throw new Error(`render returned ${typeof html}, not text or null`)
      return html === null ? null : { id, title, html }
    } catch (error) {
      console.error(`[core-plugins] the report section ${id} failed:`, error)
      return { id, title, html: '<p><strong>This section could not be generated, so its results are missing from this report.</strong></p>' }
    }
  }))
  return sections.filter((s) => s !== null)
}
