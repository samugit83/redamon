import { notFound } from 'next/navigation'
import { DocsViewer } from '@/components/corePlugins/docs/DocsViewer'

// Nothing of it may be made at build time: whoever asks has to be signed in.
export const dynamic = 'force-dynamic'

/** /plugin-docs/<plugin>[/<Page>]: the docs of an installed Core plugin. */
export default async function PluginDocsPage({ params }: { params: Promise<{ pluginId: string; page?: string[] }> }) {
  const { pluginId, page = [] } = await params
  if (page.length > 1) notFound()
  return <DocsViewer pluginId={pluginId} page={page[0] ?? null} />
}
