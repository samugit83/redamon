/**
 * The graph page's JS Recon export loads the table's module on demand. A chunk that does not load,
 * or an export that throws, is a toast in the words of the page's other exports, never an unhandled
 * rejection, and the page's spinner is cleared after it.
 *
 * Run: npx vitest run --no-file-parallelism src/app/graph/jsReconExport.test.ts
 */
import { describe, test, expect, vi, afterEach } from 'vitest'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import type { JsReconData } from './components/JsReconTable'

const table = vi.hoisted(() => ({
  exportJsReconCsv: vi.fn(async () => {}),
  exportJsReconJson: vi.fn(async () => {}),
  exportJsReconMarkdown: vi.fn(async () => {}),
}))
vi.mock('./components/JsReconTable/JsReconTable', () => table)

const { exportJsRecon } = await import('./jsReconExport')

const DATA = { projectId: 'p1' } as unknown as JsReconData

afterEach(() => { vi.clearAllMocks() })

describe('exportJsRecon', () => {
  test("each format runs its own export from the table's module", async () => {
    const onError = vi.fn()
    await exportJsRecon('csv', DATA, onError)
    await exportJsRecon('json', DATA, onError)
    await exportJsRecon('md', DATA, onError)
    expect(table.exportJsReconCsv).toHaveBeenCalledWith(DATA)
    expect(table.exportJsReconJson).toHaveBeenCalledWith(DATA)
    expect(table.exportJsReconMarkdown).toHaveBeenCalledWith(DATA)
    expect(onError).not.toHaveBeenCalled()
  })

  test('a chunk that does not load is reported, and the call resolves', async () => {
    const logged = vi.spyOn(console, 'error').mockImplementation(() => {})
    const onError = vi.fn()
    const failed = new TypeError('Failed to fetch dynamically imported module')
    await expect(exportJsRecon('json', DATA, onError, () => Promise.reject(failed))).resolves.toBeUndefined()
    expect(onError).toHaveBeenCalledWith('Failed to export JSON')
    expect(logged).toHaveBeenCalledWith('Failed to export JS Recon JSON:', failed)
  })

  test('an export that throws is reported in its format', async () => {
    vi.spyOn(console, 'error').mockImplementation(() => {})
    table.exportJsReconMarkdown.mockRejectedValueOnce(new Error('disk full'))
    const onError = vi.fn()
    await exportJsRecon('md', DATA, onError)
    expect(onError).toHaveBeenCalledWith('Failed to export Markdown')
  })
})

describe('the page', () => {
  const page = readFileSync(join(process.cwd(), 'src/app/graph/page.tsx'), 'utf8')

  test('exports through it, with a toast, and clears its spinner in a finally', () => {
    const at = page.indexOf('const runJsReconExport = useCallback(')
    expect(at).toBeGreaterThan(-1)
    const body = page.slice(at, page.indexOf('}, [jsReconExporting, jsReconData, toast])', at))
    expect(body).toContain('await exportJsRecon(format, jsReconData, message => toast.error(message))')
    expect(body).toMatch(/finally \{\n\s+setJsReconExporting\(null\)/)
    expect(page).not.toContain("await import('./components/JsReconTable/JsReconTable')")
  })
})
