/** The installed Core plugins' sections of one project's report. */
import type { PluginProject } from '@/lib/coreHooks/server'
import { CORE_PLUGIN_SERVER_REGISTRY } from '@/lib/corePlugins/serverRuntime'

export interface PluginReportSection {
  id: string
  title: string
  html: string
}

/**
 * Every section that has something to say. One that fails stays in the report and says so: left
 * out, the report would read as if the plugin had found nothing.
 */
export async function renderPluginReportSections(project: PluginProject): Promise<PluginReportSection[]> {
  const sections = await Promise.all(CORE_PLUGIN_SERVER_REGISTRY.reportSections.map(async ({ id, title, render }) => {
    try {
      const html = await render(project)
      return html === null ? null : { id, title, html }
    } catch (error) {
      console.error(`[core-plugins] the report section ${id} failed:`, error)
      return { id, title, html: '<p><strong>This section could not be generated, so its results are missing from this report.</strong></p>' }
    }
  }))
  return sections.filter((s) => s !== null)
}
