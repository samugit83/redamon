/**
 * The Tool Matrix note for `wordlists`: the read-only catalog search has no row
 * of its own, since it follows any tool that reads wordlists; its note sits on the kali_shell row.
 */
import { describe, test, expect, vi, beforeEach, afterEach } from 'vitest'
import { screen, cleanup } from '@testing-library/react'
import { render } from '@/hooks/__testing__/queryRender'

vi.mock('@/providers/ProjectProvider', () => ({ useProject: () => ({ userId: 'u1' }) }))
vi.mock('@/components/ui/WikiInfoButton', () => ({ WikiInfoButton: () => null }))

import { TOOL_ROW_NOTES, ToolMatrixSection } from './ToolMatrixSection'

beforeEach(() => {
  vi.stubGlobal('fetch', vi.fn(async (url: string) => new Response(JSON.stringify(
    url.endsWith('/mcp') ? { servers: [] } : {},
  ), { status: 200 })))
})
afterEach(() => { cleanup(); vi.unstubAllGlobals() })

describe('the wordlists note of the Tool Matrix', () => {
  test('it renders on the kali_shell row and names wordlists', async () => {
    render(<ToolMatrixSection data={{ agentToolPhaseMap: { kali_shell: ['informational'] } } as never} updateField={vi.fn()} />)
    const note = await screen.findByTestId('tool-row-note-kali_shell')
    expect(note).toHaveTextContent(TOOL_ROW_NOTES.kali_shell)
    expect(note).toHaveTextContent('wordlists')
    expect(note).toHaveTextContent('any tool that reads wordlists')
  })

  test('wordlists gets no row, and no other row carries its note', async () => {
    render(<ToolMatrixSection data={{ agentToolPhaseMap: {} } as never} updateField={vi.fn()} />)
    await screen.findByTestId('tool-row-note-kali_shell')
    expect(screen.queryByTestId('tool-row-note-wordlists')).toBeNull()
    const withWordlists = [...document.querySelectorAll('[data-testid^="tool-row-note-"]')]
      .filter(r => /wordlists/.test(r.textContent ?? ''))
    expect(withWordlists.map(r => r.getAttribute('data-testid'))).toEqual(['tool-row-note-kali_shell'])
  })
})
