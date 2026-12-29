/**
 * Whether the access of an installed Core plugin lets new work start. A plugin that came from a
 * private distribution repository needs a valid access key, and nothing here can read one, so it
 * may not.
 */
export async function accessAllowsNewWork(plugin: { id: string; source: string | null }): Promise<boolean> {
  return plugin.source === null
}
