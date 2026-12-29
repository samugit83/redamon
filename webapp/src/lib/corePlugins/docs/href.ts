/** The address of a page of a Core plugin's docs. Nothing else in RedAmon writes one down (noPluginPageInPublicCode.static.test.ts). */
export function pluginDocsHref(pluginId: string, page?: string, anchor?: string): string {
  return `/plugin-docs/${pluginId}${page ? `/${page}` : ''}${anchor ? `#${anchor}` : ''}`
}

/** Where a book button already has the whole address (WikiInfoButton). */
export const isPluginDocsHref = (target: string) => target.startsWith('/plugin-docs/')

export const pluginDocsImage = (pluginId: string, file: string) => `/api/plugin-docs/${pluginId}/images/${encodeURIComponent(file)}`
