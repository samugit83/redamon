/**
 * The Graph page's toast after a node delete: a warning the route sent on its
 * 200 is shown, never replaced by plain success.
 *
 * @vitest-environment node
 */
import { describe, test, expect } from 'vitest'
import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { nodeDeleteNotice, readNodeDeleteNotice } from './nodeDeleteNotice'

const WARNING = "The node was deleted, but the RedAmon agent's findings attached to it could not be re-attached " +
  'to the graph (reanchor_failed). They are kept; the next recon run or triage run re-attaches them.'

describe('nodeDeleteNotice', () => {
  test('a warning on the answer is the notice', () => {
    expect(nodeDeleteNotice({ success: true, deleted: 1, warnings: [WARNING] }))
      .toEqual({ kind: 'warning', message: WARNING })
  })

  test('the first readable warning wins', () => {
    expect(nodeDeleteNotice({ warnings: [42, '  ', 'second', 'third'] }))
      .toEqual({ kind: 'warning', message: 'second' })
  })

  test('no warnings, an empty list, or no body is plain success', () => {
    for (const body of [{ success: true, deleted: 1 }, { warnings: [] }, { warnings: 'x' }, null, undefined, 'text']) {
      expect(nodeDeleteNotice(body)).toEqual({ kind: 'success' })
    }
  })

  test('it reads the answer itself, and a body that is not JSON is plain success', async () => {
    const answer = (body: string) => new Response(body, { status: 200 })
    expect(await readNodeDeleteNotice(answer(JSON.stringify({ success: true, deleted: 1, warnings: [WARNING] }))))
      .toEqual({ kind: 'warning', message: WARNING })
    expect(await readNodeDeleteNotice(answer(JSON.stringify({ success: true, deleted: 1 }))))
      .toEqual({ kind: 'success' })
    expect(await readNodeDeleteNotice(answer('<html>proxy page</html>'))).toEqual({ kind: 'success' })
    expect(await readNodeDeleteNotice(answer(''))).toEqual({ kind: 'success' })
  })

  test("the Graph page's delete handler shows it as a warning toast", () => {
    // page.tsx is a whole screen; the handler's wiring is pinned by its text.
    const page = readFileSync(resolve(__dirname, '../page.tsx'), 'utf8')
    const handler = page.slice(page.indexOf('const handleDeleteNode'), page.indexOf('const viewMutedNodes'))
    expect(handler).toContain('const notice = await readNodeDeleteNotice(res)')
    expect(handler).toContain("toast.warning(notice.message, 'Node deleted')")
    expect(handler).toContain("else toast.success('Node deleted')")
    // scanErrorWiring.test.ts forbids reading the body in the handler itself.
    expect(handler).not.toContain('await res.json()')
  })
})
