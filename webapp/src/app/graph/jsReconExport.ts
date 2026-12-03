import type { JsReconData } from './components/JsReconTable'

export type JsReconExportFormat = 'csv' | 'json' | 'md'

type JsReconExports = Pick<
  typeof import('./components/JsReconTable/JsReconTable'),
  'exportJsReconCsv' | 'exportJsReconJson' | 'exportJsReconMarkdown'
>

const FORMAT_LABELS: Record<JsReconExportFormat, string> = { csv: 'CSV', json: 'JSON', md: 'Markdown' }

/**
 * One JS Recon export, through the table's module loaded on demand (the JS Recon tab has loaded it
 * already, so the page never carries it). Never rejects: a failure, a chunk that does not load
 * included, goes to `onError` in the words of the page's other exports.
 */
export async function exportJsRecon(
  format: JsReconExportFormat,
  data: JsReconData,
  onError: (message: string) => void,
  load: () => Promise<JsReconExports> = () => import('./components/JsReconTable/JsReconTable'),
): Promise<void> {
  try {
    const { exportJsReconCsv, exportJsReconJson, exportJsReconMarkdown } = await load()
    await (format === 'csv' ? exportJsReconCsv : format === 'json' ? exportJsReconJson : exportJsReconMarkdown)(data)
  } catch (err) {
    console.error(`Failed to export JS Recon ${FORMAT_LABELS[format]}:`, err)
    onError(`Failed to export ${FORMAT_LABELS[format]}`)
  }
}
